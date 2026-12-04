"""Zero-dependency HTTP server for CFST Sync WebUI and REST API."""

from __future__ import annotations

import json
import os
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.config_store import Store, env_bool
from app.engine import SyncEngine

STATIC_DIR = Path(__file__).resolve().parent / "static"
COOKIE_NAME = "cfst_session"
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB


def create_server(host: str, port: int, store: Store, engine: SyncEngine) -> ThreadingHTTPServer:
    index_path = STATIC_DIR / "index.html"
    force_secure_cookie = env_bool("UI_COOKIE_SECURE", default=False)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _cookie_header(self, value: str, max_age: int) -> str:
            proto = (self.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
            secure = "; Secure" if (force_secure_cookie or proto == "https") else ""
            return f"{COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"

        def _send_bytes(
            self,
            status: int,
            data: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

        def _check_same_origin(self) -> bool:
            """Block cross-site browser CSRF on mutating requests."""
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if not host_hdr:
                return True
            origin = (self.headers.get("Origin") or "").strip()
            referer = (self.headers.get("Referer") or "").strip()
            for candidate in (origin, referer):
                if not candidate:
                    continue
                parsed = urlparse(candidate)
                cand_host = (parsed.netloc or "").lower()
                if cand_host and cand_host != host_hdr:
                    self._send_json(403, {"ok": False, "error": "拒绝跨站写请求（Origin/Referer 不匹配）"})
                    return False
            return True

        def _read_json(self, required: bool = False) -> dict[str, Any]:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("Request body too large")
            if length == 0:
                if required:
                    raise ValueError("JSON request body is required")
                return {}
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def _session_cookie_value(self) -> str:
            raw = self.headers.get("Cookie", "")
            if not raw:
                return ""
            cookie = SimpleCookie()
            try:
                cookie.load(raw)
            except Exception:
                return ""
            morsel = cookie.get(COOKIE_NAME)
            return morsel.value if morsel else ""

        def _is_authenticated(self) -> bool:
            if not store.password_enabled():
                return True
            return store.verify_session_token(self._session_cookie_value())

        def _require_auth(self) -> bool:
            if self._is_authenticated():
                return True
            self._send_json(401, {"ok": False, "error": "需要输入 WebUI 访问密码"})
            return False

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path in {"/", "/index.html"}:
                if not index_path.is_file():
                    self._send_json(500, {"ok": False, "error": "UI index.html missing"})
                    return
                self._send_bytes(200, index_path.read_bytes(), "text/html; charset=utf-8")
                return

            if path == "/api/health":
                rt = engine.runtime_status()
                self._send_json(
                    200,
                    {"ok": True, "running": rt["running"], "instance_id": engine.instance_id, "version": "2.0.0"},
                )
                return

            if path == "/api/auth/status":
                self._send_json(
                    200,
                    {
                        "enabled": store.password_enabled(),
                        "authenticated": self._is_authenticated(),
                    },
                )
                return

            if path == "/api/overview":
                if not self._require_auth():
                    return
                qs = parse_qs(parsed.query)
                try:
                    since_id = int(qs.get("since_id", ["0"])[0])
                except ValueError:
                    since_id = 0
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "instance_id": engine.instance_id,
                        "config": store.get_public_config(),
                        "state": store.get_state(),
                        "history": store.get_history(),
                        "runtime": engine.runtime_status(),
                        "logs": engine.get_logs(since_id=since_id),
                    },
                )
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_same_origin():
                return
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/auth/login":
                if not store.password_enabled():
                    self._send_json(400, {"ok": False, "error": "当前未开启密码保护，无需登录"})
                    return
                try:
                    body = self._read_json(required=True)
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                pwd = str(body.get("password", ""))
                token = store.authenticate_and_issue_session(pwd)
                if token is None:
                    self._send_json(400, {"ok": False, "error": "当前未开启密码保护，无需登录"})
                    return
                if not token:
                    self._send_json(401, {"ok": False, "error": "密码错误"})
                    return
                self._send_json(
                    200,
                    {"ok": True, "authenticated": True},
                    extra_headers={"Set-Cookie": self._cookie_header(token, 604800)},
                )
                return

            if path == "/api/auth/logout":
                self._send_json(
                    200,
                    {"ok": True},
                    extra_headers={"Set-Cookie": self._cookie_header("", 0)},
                )
                return

            if not self._require_auth():
                return

            if path == "/api/logs/clear":
                engine.clear_logs()
                self._send_json(200, {"ok": True})
                return

            try:
                body = self._read_json(required=path in {"/api/run", "/api/rollback"})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if path == "/api/run":
                mode = str(body.get("mode", "")).strip().lower()
                if mode not in {"sync", "dry", "repush"}:
                    self._send_json(400, {"ok": False, "error": f"不支持的运行模式: {mode}"})
                    return
                label = {"sync": "手动优选", "dry": "手动试跑", "repush": "仅重推 IP"}[mode]
                started = engine.trigger_async(mode=mode, trigger_label=label)
                if not started:
                    self._send_json(409, {"ok": False, "error": "已有任务正在运行中，请稍候"})
                    return
                self._send_json(202, {"ok": True, "started": True, "mode": mode})
                return

            if path == "/api/rollback":
                history_id = str(body.get("history_id", "")).strip()
                item = store.find_history(history_id)
                if not item:
                    self._send_json(404, {"ok": False, "error": "未找到对应的历史记录"})
                    return
                records = item.get("records") or [
                    {
                        "ip": ip,
                        "family": "v6" if ":" in ip else "v4",
                        "latency_ms": 0.0,
                        "loss_rate": 0.0,
                        "speed_mbps": 0.0,
                    }
                    for ip in item.get("ips", [])
                ]
                if not records:
                    self._send_json(400, {"ok": False, "error": "该历史批次不包含有效 IP"})
                    return
                started = engine.trigger_async(
                    mode="rollback",
                    trigger_label=f"回滚 ({item.get('time', history_id)})",
                    override_records=records,
                )
                if not started:
                    self._send_json(409, {"ok": False, "error": "已有任务正在运行中，请稍候"})
                    return
                self._send_json(202, {"ok": True, "started": True})
                return

            if path in {"/api/targets/mr/test", "/api/targets/wb/test"}:
                kind = "mr" if path.endswith("/mr/test") else "wb"
                try:
                    res = engine.test_target(kind, override=body if body else None)
                    self._send_json(200, res)
                except Exception as exc:
                    engine.add_log("ERR", f"[{kind.upper()}] 连接测试失败：{exc}")
                    self._send_json(200, {"ok": False, "error": str(exc), "message": str(exc)})
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_PUT(self) -> None:
            if not self._check_same_origin():
                return
            if not self._require_auth():
                return
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json(required=True)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return

            try:
                if path == "/api/domains":
                    domains, skipped = store.update_domains(body)
                    engine.add_log(
                        "INFO",
                        f"域名清单已保存：公共 {len(domains['shared'])} / MR专属 {len(domains['mr_only'])} / WB专属 {len(domains['wb_only'])}",
                    )
                    if skipped:
                        engine.add_log("WARN", f"已跳过 {len(skipped)} 条非法或通配符域名：{', '.join(skipped[:8])}")
                    self._send_json(200, {"ok": True, "domains": domains, "skipped": skipped})
                    return

                if path in {"/api/targets/mr", "/api/targets/wb"}:
                    kind = "mr" if path.endswith("/mr") else "wb"
                    updated = store.update_target(kind, body)
                    engine.add_log(
                        "INFO",
                        f"[{kind.upper()}] 目标配置已保存（启用={updated['enabled']}，地址={updated['url']}）",
                    )
                    self._send_json(200, {"ok": True, "target": updated})
                    return

                if path == "/api/policy":
                    updated_cfg, rotated = store.update_policy(body)
                    engine.notify_schedule_changed()
                    engine.add_log(
                        "INFO",
                        f"策略已保存：周期={updated_cfg['schedule']['interval_seconds']}s，"
                        f"协议栈={updated_cfg['cfst']['ip_stack']}，TOP_N={updated_cfg['cfst']['top_n']}，MIN_IPS={updated_cfg['cfst']['min_ips']}",
                    )
                    extra: dict[str, str] | None = None
                    if rotated:
                        if store.password_enabled():
                            extra = {"Set-Cookie": self._cookie_header(store.make_session_token(), 604800)}
                            engine.add_log("INFO", "WebUI 密码已更新，所有旧会话已失效")
                        else:
                            extra = {"Set-Cookie": self._cookie_header("", 0)}
                            engine.add_log("INFO", "WebUI 密码已取消，所有旧会话已撤销")
                    self._send_json(200, {"ok": True, "config": updated_cfg}, extra_headers=extra)
                    return
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

    return ThreadingHTTPServer((host, port), Handler)
