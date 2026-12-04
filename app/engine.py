"""Core execution engine, live log buffer, and deadline-based scheduler."""

from __future__ import annotations

import logging
import secrets
import threading
import time
from collections import deque
from datetime import datetime
from typing import Any

from app.cfst_runner import run_cfst
from app.config_store import Store, target_domains_from_config, url_origin_key
from app.targets.mr import MrClient
from app.targets.wb import WbClient

LOG = logging.getLogger("cfst-sync")
MAX_LOG_ENTRIES = 300
MAX_LOG_MESSAGE = 1000


def _now_ts() -> int:
    return int(time.time())


def _fmt_dt(ts: int) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def _fmt_hms(ts: int) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


class SyncEngine:
    def __init__(self, store: Store, cfst_executor=None) -> None:
        self.store = store
        self.instance_id = secrets.token_hex(6)
        self._cfst_executor = cfst_executor or run_cfst
        self._meta_lock = threading.Lock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._run_done_event = threading.Event()
        self._run_done_event.set()
        self._scheduler_thread: threading.Thread | None = None

        self._running = False
        self._progress = 0
        self._step = ""
        self._mode = ""
        self._next_run_at = 0

        self._log_seq = 0
        self._logs: deque[dict[str, Any]] = deque(maxlen=MAX_LOG_ENTRIES)

        self._schedule_next_run()
        self.add_log("INFO", "CFST Sync 服务已初始化，支持 Match-Router 与 WispBoo 双目标同步")

    def add_log(self, level: str, message: str) -> None:
        lv = level.upper()
        text = str(message)
        if len(text) > MAX_LOG_MESSAGE:
            text = text[: MAX_LOG_MESSAGE - 3] + "..."
        now = _now_ts()
        with self._meta_lock:
            self._log_seq += 1
            entry = {
                "id": self._log_seq,
                "ts": _fmt_hms(now),
                "epoch": now,
                "level": lv,
                "message": text,
            }
            self._logs.append(entry)
        py_level = {
            "INFO": logging.INFO,
            "OK": logging.INFO,
            "WARN": logging.WARNING,
            "ERR": logging.ERROR,
        }.get(lv, logging.INFO)
        LOG.log(py_level, "[%s] %s", lv, text)

    def clear_logs(self) -> None:
        with self._meta_lock:
            self._logs.clear()

    def get_logs(self, since_id: int = 0) -> list[dict[str, Any]]:
        with self._meta_lock:
            if since_id <= 0:
                return list(self._logs)
            return [entry for entry in self._logs if entry["id"] > since_id]

    def _set_progress(self, pct: int, step: str) -> None:
        with self._meta_lock:
            self._progress = max(0, min(100, int(pct)))
            self._step = step

    def runtime_status(self) -> dict[str, Any]:
        with self._meta_lock:
            return {
                "instance_id": self.instance_id,
                "running": self._running,
                "progress": self._progress,
                "step": self._step,
                "mode": self._mode,
                "next_run_at": self._next_run_at,
                "server_time": _now_ts(),
            }

    def _schedule_next_run(self, after_run: bool = False) -> int:
        """Compute and persist a fixed deadline (never pushed forward on wakeups)."""
        cfg = self.store.get_config()
        interval = int(cfg["schedule"].get("interval_seconds", 0))
        if interval <= 0:
            with self._meta_lock:
                self._next_run_at = 0
            return 0
        state = self.store.get_state()
        last_run = int(state.get("last_run_at", 0))
        now = _now_ts()
        if after_run:
            nxt = now + interval
        elif last_run <= 0:
            nxt = now + 5 if cfg["schedule"].get("run_on_startup", True) else now + interval
        else:
            nxt = last_run + interval
            if nxt <= now:
                nxt = now + 2
        with self._meta_lock:
            self._next_run_at = nxt
        return nxt

    def notify_schedule_changed(self) -> None:
        self._schedule_next_run(after_run=False)
        self._wake_event.set()

    def start_scheduler(self) -> None:
        if self._scheduler_thread and self._scheduler_thread.is_alive():
            return
        self._scheduler_thread = threading.Thread(target=self._scheduler_loop, name="cfst-scheduler", daemon=True)
        self._scheduler_thread.start()

    def stop_scheduler(self, wait_inflight_sec: float = 15.0) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._scheduler_thread and self._scheduler_thread.is_alive():
            self._scheduler_thread.join(timeout=3)
        self._run_done_event.wait(timeout=wait_inflight_sec)

    def _scheduler_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._meta_lock:
                nxt = self._next_run_at
            if nxt <= 0:
                self._wake_event.wait(timeout=30)
                self._wake_event.clear()
                continue

            wait_sec = nxt - _now_ts()
            if wait_sec > 0:
                self._wake_event.wait(timeout=min(wait_sec, 30))
                self._wake_event.clear()
                continue

            cfg = self.store.get_config()
            dry = bool(cfg["schedule"].get("dry_run_default", False))
            self.run_sync(mode="dry" if dry else "sync", trigger_label="定时任务")

    def _try_acquire_run(self, mode: str) -> bool:
        with self._meta_lock:
            if self._running or self._stop_event.is_set():
                return False
            self._running = True
            self._progress = 5
            self._mode = mode
            self._step = "正在准备任务..."
            self._run_done_event.clear()
            return True

    def trigger_async(
        self,
        mode: str = "sync",
        trigger_label: str = "手动触发",
        override_records: list[dict[str, Any]] | None = None,
    ) -> bool:
        """Atomically reserve execution slot before returning HTTP 202."""
        if not self._try_acquire_run(mode):
            return False

        def _worker() -> None:
            self._execute_reserved(mode=mode, trigger_label=trigger_label, override_records=override_records)

        thread = threading.Thread(target=_worker, name="cfst-manual-run", daemon=True)
        thread.start()
        return True

    def test_target(self, kind: str, override: dict[str, Any] | None = None) -> dict[str, Any]:
        cfg = self.store.get_config()
        if kind not in {"mr", "wb"}:
            raise ValueError(f"Unsupported target: {kind}")
        saved_cfg = dict(cfg["targets"][kind])
        target_cfg = dict(saved_cfg)

        if override:
            override_url = str(override.get("url", "")).strip().rstrip("/")
            origin_changed = bool(override_url) and (url_origin_key(override_url) != url_origin_key(saved_cfg.get("url", "")))
            if origin_changed:
                # Never leak saved credentials to a different host/port/scheme during test
                if kind == "mr":
                    target_cfg["token"] = ""
                    target_cfg["origin"] = override_url
                else:
                    target_cfg["bearer_key"] = ""
                    target_cfg["password"] = ""

            for k, v in override.items():
                if k in {"token", "bearer_key", "password"}:
                    if str(v or "").strip():
                        target_cfg[k] = str(v).strip()
                    continue
                if v is not None and str(v).strip() != "":
                    target_cfg[k] = v

            if origin_changed:
                if kind == "mr" and saved_cfg.get("token") and not target_cfg.get("token"):
                    raise ValueError("已修改 MR 地址，出于安全原因不会复用旧主机的 Token，请先填入新地址的 Token 再测试")
                if kind == "wb":
                    mode = str(target_cfg.get("auth_mode", "bearer")).lower()
                    if mode == "bearer" and saved_cfg.get("bearer_key") and not target_cfg.get("bearer_key"):
                        raise ValueError("已修改 WispBoo 地址，出于安全原因不会复用旧主机的 Bearer Key，请先填入新 Key 再测试")
                    if mode == "login" and saved_cfg.get("password") and not target_cfg.get("password"):
                        raise ValueError("已修改 WispBoo 地址，出于安全原因不会复用旧主机的登录密码，请先填入新密码再测试")

        if kind == "mr":
            res = MrClient(target_cfg).test_connection()
            self.add_log("OK", f"[MR] 连接测试通过：{res['message']}")
            return res
        domains = target_domains_from_config(cfg, "wb")
        res = WbClient(target_cfg).test_connection(domains)
        self.add_log("OK", f"[WB] 连接测试通过：{res['message']}")
        return res

    def run_sync(
        self,
        mode: str = "sync",
        trigger_label: str = "手动触发",
        override_records: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not self._try_acquire_run(mode):
            return {"ok": False, "error": "已有任务正在运行中"}
        return self._execute_reserved(mode=mode, trigger_label=trigger_label, override_records=override_records)

    def _execute_reserved(
        self,
        mode: str,
        trigger_label: str,
        override_records: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        started_epoch = _now_ts()
        started_mono = time.monotonic()
        run_id = f"run-{started_epoch}-{secrets.token_hex(3)}"

        try:
            # Single immutable config snapshot for the entire run
            cfg = self.store.get_config()
            dry_run = mode == "dry"
            repush_only = mode == "repush"
            is_rollback = override_records is not None

            self.add_log(
                "INFO",
                f"========== 开始{trigger_label}（模式={mode}，协议栈={cfg['cfst']['ip_stack']}）==========",
            )

            records: list[dict[str, Any]]
            if is_rollback:
                records = list(override_records or [])
                self._set_progress(35, "准备下发历史批次优选 IP...")
                self.add_log("WARN", f"回滚批次 IP：{[r['ip'] for r in records]}")
            elif repush_only:
                records = self.store.get_state().get("active_ips", [])
                if not records:
                    raise RuntimeError("当前尚无已生效的优选 IP，请先执行一次优选测速")
                self._set_progress(35, "跳过测速，准备重推当前生效 IP...")
                self.add_log("INFO", f"仅重推当前 IP：{[r['ip'] for r in records]}")
            else:
                records = self._cfst_executor(cfg["cfst"], self.add_log, self._set_progress)

            ip_list = [r["ip"] for r in records]
            avg_lat = round(sum(float(r.get("latency_ms", 0)) for r in records) / max(1, len(records)), 1)
            peak_spd = round(max((float(r.get("speed_mbps", 0)) for r in records), default=0.0), 2)

            mr_summary = "已禁用"
            wb_summary = "已禁用"
            enabled_targets = 0
            applied_targets = 0
            any_target_failed = False

            if dry_run:
                self._set_progress(100, "Dry-Run 试跑完成，未写入任何网关")
                self.add_log("WARN", "DRY_RUN 模式：候选 IP 校验达标，已跳过写入 MR 与 WispBoo")
                mr_summary = "跳过 (Dry-Run)"
                wb_summary = "跳过 (Dry-Run)"
                self.store.save_state(lambda s: s.__setitem__("last_run_at", _now_ts()))
            else:
                mr_cfg = cfg["targets"]["mr"]
                wb_cfg = cfg["targets"]["wb"]
                mr_domains = target_domains_from_config(cfg, "mr")
                wb_domains = target_domains_from_config(cfg, "wb")

                if not mr_cfg.get("enabled") and not wb_cfg.get("enabled"):
                    self.add_log("WARN", "MR 与 WispBoo 均未启用，仅保存优选结果")

                if mr_cfg.get("enabled"):
                    enabled_targets += 1
                    self._set_progress(62, f"正在同步 Match-Router ({len(mr_domains)} 域名)...")
                    prev_pending = bool(self.store.get_state()["targets"]["mr"].get("pending_apply", False))

                    def _set_pending(flag: bool) -> None:
                        self.store.save_state(lambda s: s["targets"]["mr"].__setitem__("pending_apply", flag))

                    try:
                        mr_res = MrClient(mr_cfg).sync(
                            mr_domains,
                            ip_list,
                            self.add_log,
                            pending_apply=prev_pending,
                            on_pending_apply=_set_pending,
                        )
                        if not mr_res.get("skipped"):
                            applied_targets += 1
                        mr_summary = "跳过 (无域名)" if mr_res.get("skipped") else f"OK ({mr_res['total']})"
                        self.store.save_state(
                            lambda s: s["targets"]["mr"].update(
                                {
                                    "status": "idle" if mr_res.get("skipped") else "ok",
                                    "message": mr_res["message"],
                                    "updated_at": _now_ts(),
                                    "domain_count": mr_res["total"],
                                    **({"applied_ips": ip_list, "pending_apply": False} if not mr_res.get("skipped") else {}),
                                }
                            )
                        )
                    except Exception as exc:
                        any_target_failed = True
                        mr_summary = "失败"
                        self.add_log("ERR", f"[MR] 同步失败：{exc}")
                        self.store.save_state(
                            lambda s: s["targets"]["mr"].update(
                                {
                                    "status": "error",
                                    "message": str(exc)[:200],
                                    "updated_at": _now_ts(),
                                    "domain_count": len(mr_domains),
                                }
                            )
                        )

                if wb_cfg.get("enabled"):
                    enabled_targets += 1
                    self._set_progress(84, f"正在同步 WispBoo ({len(wb_domains)} 域名)...")
                    try:
                        wb_res = WbClient(wb_cfg).sync(wb_domains, ip_list, self.add_log)
                        if not wb_res.get("skipped"):
                            applied_targets += 1
                        wb_summary = "跳过 (无域名)" if wb_res.get("skipped") else f"OK ({wb_res['total']})"
                        self.store.save_state(
                            lambda s: s["targets"]["wb"].update(
                                {
                                    "status": "idle" if wb_res.get("skipped") else "ok",
                                    "message": wb_res["message"],
                                    "updated_at": _now_ts(),
                                    "domain_count": wb_res["total"],
                                    "protected_count": wb_res.get("protected_count", 0),
                                    **({"applied_ips": ip_list} if not wb_res.get("skipped") else {}),
                                }
                            )
                        )
                    except Exception as exc:
                        any_target_failed = True
                        wb_summary = "失败"
                        self.add_log("ERR", f"[WB] 同步失败：{exc}")
                        self.store.save_state(
                            lambda s: s["targets"]["wb"].update(
                                {
                                    "status": "error",
                                    "message": str(exc)[:200],
                                    "updated_at": _now_ts(),
                                    "domain_count": len(wb_domains),
                                }
                            )
                        )

                now_done = _now_ts()
                # Only update active_ips & last_sync_at when at least one target actually applied (or no targets enabled)
                if enabled_targets == 0 or applied_targets > 0:
                    self.store.save_state(
                        lambda s: s.update(
                            {
                                "active_ips": records,
                                "last_run_at": now_done,
                                "last_sync_at": now_done,
                            }
                        )
                    )
                else:
                    self.store.save_state(lambda s: s.__setitem__("last_run_at", now_done))
                    self.add_log("WARN", "未向任何目标成功下发新 IP，已保留上一轮生效的优选 IP")

                self._set_progress(100, "任务完成" if not any_target_failed else "部分或全部目标同步失败，请查看日志")

            duration = round(time.monotonic() - started_mono, 1)
            hist_record = {
                "id": run_id,
                "epoch": started_epoch,
                "time": _fmt_dt(started_epoch),
                "trigger": trigger_label,
                "mode": "dry" if dry_run else ("rollback" if is_rollback else "sync"),
                "ok": not any_target_failed,
                "duration_sec": duration,
                "avg_latency_ms": avg_lat,
                "peak_speed_mbps": peak_spd,
                "ips": ip_list,
                "records": records,
                "mr": mr_summary,
                "wb": wb_summary,
            }
            self.store.append_history(hist_record)
            self.add_log(
                "WARN" if any_target_failed else "OK",
                f"========== 本轮任务结束（耗时 {duration}s，MR={mr_summary}，WB={wb_summary}）==========",
            )
            return {"ok": not any_target_failed, "record": hist_record}
        except Exception as exc:
            self.add_log("ERR", f"任务中止：{exc}")
            try:
                self.store.save_state(lambda s: s.__setitem__("last_run_at", _now_ts()))
            except Exception:
                pass
            return {"ok": False, "error": str(exc)}
        finally:
            with self._meta_lock:
                self._running = False
                self._progress = 0
                self._step = ""
                self._mode = ""
            self._schedule_next_run(after_run=True)
            self._run_done_event.set()
