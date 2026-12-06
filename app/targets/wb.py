"""WispBoo (WB) /api/v1/wispboo/rewrite target adapter with strict rule protection."""

from __future__ import annotations

import ipaddress
import json
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app.config_store import MAX_WB_MULTI_IPS, normalize_domain, url_origin_key


class WbApiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if url_origin_key(req.full_url) != url_origin_key(newurl):
            raise WbApiError(f"拒绝将含认证信息的请求跨源重定向至 {newurl}")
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


def parse_rewrite_line(line: str) -> tuple[str | None, str | None, str | None]:
    """Parse one WispBoo rewrite line into (kind, pattern, target)."""
    stripped = str(line or "").strip()
    if not stripped or stripped.startswith("#"):
        return None, None, None
    parts = stripped.split()
    if len(parts) != 2:
        return None, None, None
    lhs, rhs = parts[0], parts[1]
    if ":" in lhs:
        kind, pattern = lhs.split(":", 1)
        kind = kind.strip().lower()
    else:
        kind, pattern = "full", lhs
    if kind != "regexp":
        pattern = normalize_domain(pattern)
    return kind, pattern, rhs


def merge_rewrite_entries(
    existing_entries: list[str],
    target_domains: list[str],
    ips: list[str],
    dedup_existing: bool = True,
) -> dict[str, Any]:
    """Read-Modify-Write merge for WispBoo /rewrite entries.

    - Strictly preserves all non-target entries (content & order).
    - When dedup_existing=True, keeps the first matching line per target domain and drops duplicates.
    - When dedup_existing=False, updates ALL matching lines for a target domain so the last-wins
      rule in WispBoo rewrite.rs always resolves to the new IPs.
    - Appends missing target domains at the end in order.
    """
    norm_targets = [normalize_domain(d) for d in target_domains if normalize_domain(d)]
    target_set = set(norm_targets)
    norm_ips = normalize_ips(ips)
    if len(norm_ips) > MAX_WB_MULTI_IPS:
        raise WbApiError(f"单条 WispBoo 重写规则最多支持 {MAX_WB_MULTI_IPS} 个 IP，当前有 {len(norm_ips)} 个")
    ip_csv = ",".join(norm_ips)

    new_entries: list[str] = []
    protected_entries: list[str] = []
    placed: set[str] = set()
    updated_count = 0
    deduped_count = 0

    for raw_line in existing_entries:
        kind, pattern, _rhs = parse_rewrite_line(raw_line)
        if kind == "full" and pattern and pattern in target_set:
            replacement = f"full:{pattern} {ip_csv}"
            if pattern in placed:
                if dedup_existing:
                    deduped_count += 1
                    continue
                if raw_line.strip() != replacement:
                    updated_count += 1
                new_entries.append(replacement)
                continue
            placed.add(pattern)
            if raw_line.strip() != replacement:
                updated_count += 1
            new_entries.append(replacement)
        else:
            if kind is not None:
                protected_entries.append(raw_line.strip())
            new_entries.append(raw_line)

    added_count = 0
    for domain in norm_targets:
        if domain not in placed:
            placed.add(domain)
            added_count += 1
            new_entries.append(f"full:{domain} {ip_csv}")

    # Verify effective final values on existing entries too (never short-circuit if effective differs)
    cur_info = inspect_entries(existing_entries, norm_targets)
    effective_matches = all(
        set(cur_info["effective_targets"].get(d, [])) == set(norm_ips) for d in norm_targets
    )
    changed = (new_entries != list(existing_entries)) or (not effective_matches)
    return {
        "entries": new_entries,
        "changed": changed,
        "updated_count": updated_count,
        "added_count": added_count,
        "protected_count": len(protected_entries),
        "protected_entries": protected_entries,
        "deduped_count": deduped_count,
    }


def inspect_entries(entries: list[str], target_domains: list[str]) -> dict[str, Any]:
    """Analyze rewrite entries for verification (including exact protected sequence)."""
    target_set = {normalize_domain(d) for d in target_domains if normalize_domain(d)}
    effective_targets: dict[str, list[str]] = {}
    protected_entries: list[str] = []
    total_rules = 0

    for line in entries:
        kind, pattern, rhs = parse_rewrite_line(line)
        if kind is None:
            continue
        total_rules += 1
        if kind == "full" and pattern and pattern in target_set:
            effective_targets[pattern] = normalize_ips((rhs or "").split(","))
        else:
            protected_entries.append(line.strip())

    return {
        "total_rules": total_rules,
        "matched_targets": len(effective_targets),
        "protected_count": len(protected_entries),
        "protected_entries": protected_entries,
        "effective_targets": effective_targets,
    }


class WbClient:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.url = str(cfg.get("url", "")).strip().rstrip("/")
        self.auth_mode = str(cfg.get("auth_mode", "bearer")).strip().lower()
        self.bearer_key = str(cfg.get("bearer_key", "")).strip()
        self.username = str(cfg.get("username", "")).strip()
        self.password = str(cfg.get("password", "")).strip()
        self.api_timeout = max(5, int(cfg.get("api_timeout", 15)))
        self.dedup_existing = bool(cfg.get("dedup_existing", True))
        self.rollback_on_error = bool(cfg.get("rollback_on_error", True))
        self._session_cookie: str = ""
        if not self.url:
            raise WbApiError("WB_URL 未配置")

    def _login_cookie(self) -> str:
        if not self.username or not self.password:
            raise WbApiError("WispBoo 账号密码模式未填写用户名或密码")
        data = json.dumps({"username": self.username, "password": self.password}).encode("utf-8")
        req = Request(
            f"{self.url}/api/v1/wispboo/auth/login",
            data=data,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "cfst-sync/2.0",
            },
            method="POST",
        )
        try:
            with _OPENER.open(req, timeout=self.api_timeout) as resp:
                cookies = resp.headers.get_all("Set-Cookie") or []
                for raw in cookies:
                    token_part = raw.split(";", 1)[0].strip()
                    if token_part.startswith("atom_session="):
                        self._session_cookie = token_part
                        return self._session_cookie
                raise WbApiError("WispBoo 登录成功但未返回 atom_session Cookie")
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise WbApiError(f"POST /api/v1/wispboo/auth/login: HTTP {exc.code}: {detail}", exc.code) from exc
        except URLError as exc:
            raise WbApiError(f"POST /api/v1/wispboo/auth/login: {exc.reason}") from exc
        except TimeoutError as exc:
            raise WbApiError("POST /api/v1/wispboo/auth/login: timeout") from exc

    def _build_headers(self, has_body: bool) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "cfst-sync/2.0",
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        if self.auth_mode == "bearer":
            if not self.bearer_key:
                raise WbApiError("WispBoo Bearer 模式未填写 Bearer Key（atom_auth.json 中的 key）")
            headers["Authorization"] = f"Bearer {self.bearer_key}"
        elif self.auth_mode == "login":
            if not self._session_cookie:
                self._login_cookie()
            headers["Cookie"] = self._session_cookie
        return headers

    def request(self, method: str, path: str, payload: Any = None, retry_auth: bool = True) -> Any:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = self._build_headers(has_body=payload is not None)
        req = Request(f"{self.url}{path}", data=data, headers=headers, method=method)
        try:
            with _OPENER.open(req, timeout=self.api_timeout) as resp:
                body = resp.read().decode("utf-8").strip()
        except HTTPError as exc:
            if exc.code == 401 and self.auth_mode == "login" and retry_auth:
                self._session_cookie = ""
                return self.request(method, path, payload=payload, retry_auth=False)
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise WbApiError(f"{method} {path}: HTTP {exc.code}: {detail}", exc.code) from exc
        except URLError as exc:
            raise WbApiError(f"{method} {path}: {exc.reason}") from exc
        except TimeoutError as exc:
            raise WbApiError(f"{method} {path}: timeout") from exc

        if not body:
            return {}
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise WbApiError(f"{method} {path}: invalid JSON response") from exc

    def get_rewrite(self) -> list[str]:
        res = self.request("GET", "/api/v1/wispboo/rewrite")
        entries = res.get("entries")
        if not isinstance(entries, list):
            raise WbApiError("WispBoo /rewrite 响应缺少 entries 数组")
        return [str(x) for x in entries]

    def put_rewrite(self, entries: list[str]) -> list[str]:
        res = self.request("PUT", "/api/v1/wispboo/rewrite", {"entries": entries})
        stored = res.get("entries")
        if isinstance(stored, list):
            return [str(x) for x in stored]
        return entries

    def test_connection(self, target_domains: list[str]) -> dict[str, Any]:
        started = time.monotonic()
        entries = self.get_rewrite()
        elapsed_ms = round((time.monotonic() - started) * 1000)
        info = inspect_entries(entries, target_domains)
        return {
            "ok": True,
            "latency_ms": elapsed_ms,
            "total_rules": info["total_rules"],
            "matched_targets": info["matched_targets"],
            "protected_count": info["protected_count"],
            "message": (
                f"连接正常 ({elapsed_ms} ms · 共 {info['total_rules']} 条规则，"
                f"其中 {info['protected_count']} 条非目标规则受保护)"
            ),
        }

    def sync(
        self,
        target_domains: list[str],
        ips: list[str],
        log_cb: Callable[[str, str], None],
    ) -> dict[str, Any]:
        if not target_domains:
            log_cb("WARN", "[WB] 未配置目标域名，跳过写入")
            return {"ok": True, "skipped": True, "changed": 0, "total": 0, "protected_count": 0, "message": "无目标域名"}

        norm_ips = normalize_ips(ips)
        if not norm_ips:
            raise WbApiError("没有可写入的有效 IP")

        existing = self.get_rewrite()
        merged = merge_rewrite_entries(
            existing,
            target_domains,
            norm_ips,
            dedup_existing=self.dedup_existing,
        )
        protected_count = merged["protected_count"]
        expected_protected = merged["protected_entries"]

        if not merged["changed"]:
            log_cb(
                "OK",
                f"[WB] {len(target_domains)} 个域名已是最新优选 IP（保留 {protected_count} 条非目标规则），无需改动",
            )
            return {
                "ok": True,
                "changed": 0,
                "total": len(target_domains),
                "protected_count": protected_count,
                "message": f"已是最新 · 保留 {protected_count} 条原规则",
            }

        log_cb(
            "INFO",
            f"[WB] 读取到 {len(existing)} 条规则，保留 {protected_count} 条非目标规则，"
            f"准备原子更新 {merged['updated_count']} 条 / 新增 {merged['added_count']} 条"
            + (f" / 去重 {merged['deduped_count']} 条" if merged["deduped_count"] else ""),
        )

        # Quick re-read right before PUT to narrow concurrent-editor window
        latest_before_put = self.get_rewrite()
        if latest_before_put != existing:
            log_cb("WARN", "[WB] 检测到写入前规则表发生了外部变更，基于最新版本重新合并...")
            existing = latest_before_put
            merged = merge_rewrite_entries(
                existing,
                target_domains,
                norm_ips,
                dedup_existing=self.dedup_existing,
            )
            protected_count = merged["protected_count"]
            expected_protected = merged["protected_entries"]
            if not merged["changed"]:
                return {
                    "ok": True,
                    "changed": 0,
                    "total": len(target_domains),
                    "protected_count": protected_count,
                    "message": f"已是最新 · 保留 {protected_count} 条原规则",
                }

        put_succeeded = False
        try:
            self.put_rewrite(merged["entries"])
            put_succeeded = True
            refreshed = self.get_rewrite()
            verify = inspect_entries(refreshed, target_domains)

            # Verify exact protected non-target rules (content & order)
            if verify["protected_entries"] != expected_protected:
                raise WbApiError("受保护的非目标规则内容或顺序校验不一致")

            expected_set = set(norm_ips)
            for d in target_domains:
                actual = set(verify["effective_targets"].get(normalize_domain(d), []))
                if actual != expected_set:
                    raise WbApiError(f"WB 回读校验不一致：{d} -> {sorted(actual)}")

            changed_total = merged["updated_count"] + merged["added_count"] + merged["deduped_count"]
            log_cb(
                "OK",
                f"[WB] PUT /api/v1/wispboo/rewrite 原子热生效完成（自动清空全局 DNS 缓存，保留 {protected_count} 条原规则）",
            )
            return {
                "ok": True,
                "changed": changed_total,
                "total": len(target_domains),
                "protected_count": protected_count,
                "message": f"原子热更新完成 · 保留 {protected_count} 条原规则",
            }
        except Exception:
            if self.rollback_on_error and put_succeeded:
                log_cb("WARN", "[WB] 写入后校验失败，检查当前表状态以安全回滚...")
                try:
                    cur_after = self.get_rewrite()
                    # Only rollback full table if server state still exactly matches what this run wrote
                    if [x.strip() for x in cur_after] == [x.strip() for x in merged["entries"]]:
                        self.put_rewrite(existing)
                        log_cb("WARN", "[WB] 已使用写入前快照完成自动回滚")
                    else:
                        log_cb("ERR", "[WB] 当前规则表与本轮写入内容不一致（可能存在外部修改），已中止整表回滚以防覆盖")
                except Exception as rb_exc:
                    log_cb("ERR", f"[WB] 自动回滚失败：{rb_exc}")
            raise
