"""Match-Router (MR) DNS hosts target adapter with safe compensation and retry."""

from __future__ import annotations

import ipaddress
import json
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app.config_store import normalize_domain, url_origin_key


class MrApiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if url_origin_key(req.full_url) != url_origin_key(newurl):
            raise MrApiError(f"拒绝将含认证信息的请求跨源重定向至 {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = build_opener(_SameOriginRedirectHandler())


def normalize_ips(values: list[Any] | tuple[Any, ...]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values or []:
        text = str(value).strip()
        try:
            ip_str = str(ipaddress.ip_address(text))
        except ValueError:
            continue
        if ip_str not in seen:
            seen.add(ip_str)
            result.append(ip_str)
    return result


def extract_hosts_list(value: Any) -> list[dict[str, Any]]:
    """Extract MR hosts list while rejecting malformed 200 JSON payloads."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("data", "items", "hosts", "results"):
            if key in value:
                nested = value[key]
                if isinstance(nested, list):
                    return nested
                if isinstance(nested, dict):
                    return extract_hosts_list(nested)
    raise MrApiError("MR /api/v1/dns/hosts 返回了非预期的数据结构（缺少 hosts 列表）")


def extract_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        nested = value.get("data")
        if isinstance(nested, dict):
            return {**value, **nested}
        return value
    return {}


def generation_value(status: dict[str, Any], kind: str) -> Any:
    keys = (
        f"{kind}Generation",
        f"{kind}_generation",
        f"{kind}GenerationId",
        f"{kind}_generation_id",
    )
    containers = [status]
    if isinstance(status.get("generations"), dict):
        containers.append(status["generations"])
    for container in containers:
        for key in keys:
            if key in container:
                return container[key]
    return None


def find_host(hosts: list[dict[str, Any]], domain: str) -> dict[str, Any] | None:
    wanted = normalize_domain(domain)
    for host in hosts:
        if normalize_domain(host.get("domain")) == wanted:
            return host
    return None


def build_host_payload(
    domain: str,
    ips: list[str],
    existing: dict[str, Any] | None = None,
    comment: str = "CFST auto",
) -> dict[str, Any]:
    return {
        "domain": domain,
        "ips": ips,
        "comment": comment,
        "enabled": bool(existing.get("enabled", True)) if existing else True,
    }


def _old_payload(host: dict[str, Any]) -> dict[str, Any]:
    return build_host_payload(
        str(host.get("domain", "")),
        normalize_ips(host.get("ips", [])),
        existing=host,
        comment=str(host.get("comment", "")),
    )


class MrClient:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.url = str(cfg.get("url", "")).strip().rstrip("/")
        self.origin = str(cfg.get("origin", "") or self.url).strip().rstrip("/")
        self.token = str(cfg.get("token", "")).strip()
        self.comment = str(cfg.get("comment", "CFST auto")).strip() or "CFST auto"
        self.api_timeout = max(5, int(cfg.get("api_timeout", 15)))
        self.status_timeout = max(10, int(cfg.get("status_timeout", 60)))
        self.rollback_on_error = bool(cfg.get("rollback_on_error", True))
        if not self.url:
            raise MrApiError("MR_URL 未配置")

    def request(self, method: str, path: str, payload: Any = None) -> Any:
        data = None
        headers = {
            "Accept": "application/json",
            "Origin": self.origin,
            "User-Agent": "cfst-sync/2.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = Request(f"{self.url}{path}", data=data, headers=headers, method=method)
        try:
            with _OPENER.open(req, timeout=self.api_timeout) as resp:
                body = resp.read().decode("utf-8").strip()
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise MrApiError(f"{method} {path}: HTTP {exc.code}: {detail}", exc.code) from exc
        except URLError as exc:
            raise MrApiError(f"{method} {path}: {exc.reason}") from exc
        except TimeoutError as exc:
            raise MrApiError(f"{method} {path}: timeout") from exc

        if not body:
            return {}
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise MrApiError(f"{method} {path}: invalid JSON response") from exc

    def hosts(self) -> list[dict[str, Any]]:
        return extract_hosts_list(self.request("GET", "/api/v1/dns/hosts"))

    def save_host(self, existing: dict[str, Any] | None, payload: dict[str, Any]) -> dict[str, Any]:
        if existing is None:
            res = self.request("POST", "/api/v1/dns/hosts", payload)
            return extract_dict(res)
        host_id = existing.get("id")
        if host_id is None:
            raise MrApiError("MR 已有记录缺少 id 字段")
        res = self.request("PUT", f"/api/v1/dns/hosts/{host_id}", payload)
        return extract_dict(res)

    def delete_host_by_id(self, host_id: Any) -> None:
        if host_id is not None:
            self.request("DELETE", f"/api/v1/dns/hosts/{host_id}")

    def clear_cache(self) -> None:
        self.request("DELETE", "/api/v1/dns/cache")

    def reload_and_wait(self, log_cb: Callable[[str, str], None]) -> None:
        log_cb("INFO", "[MR] 正在请求代理服务重载...")
        try:
            self.request("POST", "/api/v1/proxy/service/reload")
        except MrApiError as exc:
            if exc.status != 503:
                raise
            log_cb("WARN", "[MR] reload 返回 503，继续轮询服务状态...")

        deadline = time.monotonic() + self.status_timeout
        last_err: str = ""
        while time.monotonic() < deadline:
            try:
                status = extract_dict(self.request("GET", "/api/v1/proxy/service/status"))
                phase = str(status.get("phase", "")).lower()
                applied = generation_value(status, "applied")
                desired = generation_value(status, "desired")
                generations_ready = applied is None or desired is None or applied == desired
                if phase == "running" and generations_ready:
                    log_cb("OK", "[MR] 代理服务已恢复正常：phase=running")
                    return
                last_err = f"phase={phase}, applied={applied}, desired={desired}"
            except MrApiError as exc:
                # Transient errors during proxy restart stay within retry budget
                if exc.status in {401, 403, 404}:
                    raise
                last_err = str(exc)
            time.sleep(2)
        raise MrApiError(f"MR 代理服务未在超时内恢复 phase=running（最后状态：{last_err or 'unknown'}）")

    def test_connection(self) -> dict[str, Any]:
        started = time.monotonic()
        hosts = self.hosts()
        elapsed_ms = round((time.monotonic() - started) * 1000)
        return {
            "ok": True,
            "latency_ms": elapsed_ms,
            "host_count": len(hosts),
            "message": f"连接正常 ({elapsed_ms} ms · 当前 {len(hosts)} 条 DNS Hosts)",
        }

    def sync(
        self,
        target_domains: list[str],
        ips: list[str],
        log_cb: Callable[[str, str], None],
        pending_apply: bool = False,
        on_pending_apply: Callable[[bool], None] | None = None,
    ) -> dict[str, Any]:
        if not target_domains:
            log_cb("WARN", "[MR] 未配置目标域名，跳过写入")
            return {"ok": True, "skipped": True, "changed": 0, "total": 0, "message": "无目标域名"}

        norm_ips = normalize_ips(ips)
        if not norm_ips:
            raise MrApiError("没有可写入的有效 IP")

        hosts = self.hosts()
        log_cb("INFO", f"[MR] 已读取当前 DNS Hosts {len(hosts)} 条，准备核对 {len(target_domains)} 个目标域名")

        changes: list[dict[str, Any]] = []
        for domain in target_domains:
            target = find_host(hosts, domain)
            prev_ips = normalize_ips(target.get("ips", [])) if target else []
            if set(prev_ips) == set(norm_ips):
                continue
            changes.append(
                {
                    "domain": domain,
                    "target": target,
                    "previous_ips": prev_ips,
                    "created_id": None,
                    "payload": build_host_payload(domain, norm_ips, existing=target, comment=self.comment),
                }
            )

        if not changes and not pending_apply:
            log_cb("OK", f"[MR] {len(target_domains)} 个域名已是最新优选 IP，无需改动")
            return {"ok": True, "changed": 0, "total": len(target_domains), "message": "已是最新"}

        if not changes and pending_apply:
            log_cb("WARN", "[MR] 检测到上次缓存清理/重载未完成，补执行清缓存与代理重载...")
            self.clear_cache()
            self.reload_and_wait(log_cb)
            if on_pending_apply:
                on_pending_apply(False)
            return {"ok": True, "changed": 0, "total": len(target_domains), "message": "已补完重载校验"}

        attempted: list[dict[str, Any]] = []
        # Persist pending_apply BEFORE first mutation so timed-out writes still trigger cache/reload on retry
        if on_pending_apply:
            on_pending_apply(True)
        try:
            for idx, change in enumerate(changes, start=1):
                # Record intent BEFORE sending write so timed-out writes are also reconciled on rollback
                attempted.append(change)
                resp = self.save_host(change["target"], change["payload"])
                if change["target"] is None and isinstance(resp, dict) and resp.get("id") is not None:
                    change["created_id"] = resp.get("id")
                if idx == len(changes) or idx % 10 == 0:
                    log_cb("INFO", f"[MR] 已写入 [{idx}/{len(changes)}] {change['domain']}")

            self.clear_cache()
            log_cb("INFO", f"[MR] {len(changes)} 个域名写入完成，DNS 缓存已清理")
            self.reload_and_wait(log_cb)

            refreshed_hosts = self.hosts()
            for change in changes:
                refreshed = find_host(refreshed_hosts, change["domain"])
                refreshed_ips = normalize_ips(refreshed.get("ips", [])) if refreshed else []
                if set(refreshed_ips) != set(norm_ips):
                    raise MrApiError(f"MR 回读校验不一致：{change['domain']} -> {refreshed_ips}")

            if on_pending_apply:
                on_pending_apply(False)
            log_cb("OK", f"[MR] 同步并校验通过：更新 {len(changes)}/{len(target_domains)} 个域名")
            return {
                "ok": True,
                "changed": len(changes),
                "total": len(target_domains),
                "message": f"已更新 {len(changes)}/{len(target_domains)} 个域名",
            }
        except Exception:
            if self.rollback_on_error and attempted:
                log_cb("WARN", f"[MR] 写入或校验失败，开始对已尝试的 {len(attempted)} 个域名逐项对账回滚...")
                rollback_errors: list[str] = []
                current_hosts: list[dict[str, Any]] | None = None
                try:
                    current_hosts = self.hosts()
                except Exception as exc:
                    rollback_errors.append(f"回读当前 hosts 失败，跳过盲目回滚: {exc}")

                if current_hosts is not None:
                    for change in reversed(attempted):
                        domain = change["domain"]
                        try:
                            target = change["target"]
                            if target is not None:
                                cur = next((h for h in current_hosts if h.get("id") == target.get("id")), None)
                                if cur is not None and set(normalize_ips(cur.get("ips", []))) == set(norm_ips):
                                    self.save_host(target, _old_payload(target))
                            else:
                                cid = change.get("created_id")
                                if cid is not None:
                                    cur = next((h for h in current_hosts if h.get("id") == cid), None)
                                    if cur is not None and set(normalize_ips(cur.get("ips", []))) == set(norm_ips):
                                        self.delete_host_by_id(cid)
                                else:
                                    cur = find_host(current_hosts, domain)
                                    if cur is not None and set(normalize_ips(cur.get("ips", []))) == set(norm_ips):
                                        self.delete_host_by_id(cur.get("id"))
                        except Exception as item_exc:
                            rollback_errors.append(f"{domain}: {item_exc}")

                try:
                    self.clear_cache()
                    self.reload_and_wait(log_cb)
                    if not rollback_errors and on_pending_apply:
                        on_pending_apply(False)
                except Exception as reload_exc:
                    rollback_errors.append(f"回滚后重载失败: {reload_exc}")

                if rollback_errors:
                    log_cb("ERR", f"[MR] 回滚存在未完成项：{'; '.join(rollback_errors[:5])}")
                else:
                    log_cb("WARN", "[MR] 自动回滚完成")
            raise
