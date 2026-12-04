"""Persistent configuration, state, history, and legacy env migration."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
MAX_HISTORY = 30
MAX_WB_MULTI_IPS = 16


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def read_env_secret(value_env: str, file_env: str) -> str:
    val = os.getenv(value_env, "").strip()
    if val:
        return val
    file_path = os.getenv(file_env, "").strip()
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"{file_env} points to missing file: {file_path}")
        return path.read_text(encoding="utf-8").strip()
    return ""


def normalize_domain(value: Any) -> str:
    return str(value or "").strip().rstrip(".").lower()


def url_origin_key(url: str) -> tuple[str, str, int]:
    """Return canonical (scheme, host, port) tuple to bind credentials to target origin."""
    parsed = urlparse(str(url or "").strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    if parsed.port is not None:
        port = parsed.port
    else:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def clean_domains(values: list[Any] | tuple[Any, ...] | None) -> tuple[list[str], list[str]]:
    """Return (valid_unique_domains, skipped_invalid_or_wildcard)."""
    valid: list[str] = []
    seen: set[str] = set()
    skipped: list[str] = []
    for raw in values or []:
        text = str(raw or "").strip()
        if not text:
            continue
        domain = normalize_domain(text)
        if "*" in domain or not DOMAIN_RE.match(domain):
            skipped.append(text)
            continue
        if domain not in seen:
            seen.add(domain)
            valid.append(domain)
    return valid, skipped


def mask_secret(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 6:
        return "•" * len(value)
    return f"{value[:4]}{'•' * 8}{value[-3:]}"


def hash_password(password: str, salt: str | None = None) -> str:
    if not password:
        return ""
    used_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), used_salt.encode("utf-8"), 120_000).hex()
    return f"pbkdf2_sha256${used_salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    if not stored:
        return False
    if not password:
        return False
    parts = stored.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return hmac.compare_digest(password, stored)
    candidate = hash_password(password, salt=parts[1])
    return hmac.compare_digest(candidate, stored)


def default_config() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "domains": {
            "shared": [],
            "mr_only": [],
            "wb_only": [],
        },
        "targets": {
            "mr": {
                "enabled": False,
                "url": "http://192.168.1.3",
                "origin": "http://192.168.1.3",
                "token": "",
                "comment": "CFST auto",
                "api_timeout": 15,
                "status_timeout": 60,
                "rollback_on_error": True,
            },
            "wb": {
                "enabled": False,
                "url": "http://192.168.1.2",
                "auth_mode": "bearer",  # none | bearer | login
                "bearer_key": "",
                "username": "",
                "password": "",
                "api_timeout": 15,
                "dedup_existing": True,
                "rollback_on_error": True,
            },
        },
        "cfst": {
            "bin": "/opt/CloudflareST",
            "ip_file_v4": "/opt/ip.txt",
            "ip_file_v6": "/opt/ipv6.txt",
            "ip_stack": "v4",  # v4 | v6 | dual
            "top_n": 3,
            "min_ips": 2,
            "test_mode": "default",  # default | custom
            "test_url": "",
            "httping": True,
            "httping_code": "200",
            "timeout": 900,
        },
        "schedule": {
            "interval_seconds": 604800,
            "dry_run_default": False,
            "run_on_startup": True,
        },
        "ui": {
            "password_hash": "",
            "session_secret": secrets.token_hex(32),
        },
    }


def _load_env_domains(env_list_name: str, env_file_name: str = "") -> list[str]:
    values: list[Any] = []
    file_path = os.getenv(env_file_name, "").strip() if env_file_name else ""
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"{env_file_name} points to missing file: {file_path}")
        loaded = json.loads(path.read_text(encoding="utf-8"))
        values = list(loaded.keys()) if isinstance(loaded, dict) else list(loaded)
    else:
        raw = os.getenv(env_list_name, "").strip()
        if raw:
            values = re.split(r"[\s,;]+", raw)
    valid, _ = clean_domains(values)
    return valid


def seed_config_from_env() -> dict[str, Any]:
    """Build initial configuration from legacy mr-cfst and new wb-cfst env vars."""
    cfg = default_config()

    shared = _load_env_domains("TARGET_DOMAINS", "TARGET_DOMAINS_FILE")
    if not shared:
        shared = _load_env_domains("TARGET_DOMAIN")
    cfg["domains"]["shared"] = shared
    cfg["domains"]["mr_only"] = _load_env_domains("MR_ONLY_DOMAINS")
    cfg["domains"]["wb_only"] = _load_env_domains("WB_ONLY_DOMAINS")

    # MR settings (read MR_ORIGIN independently of MR_URL)
    mr_url = os.getenv("MR_URL", "").strip().rstrip("/")
    mr_origin = os.getenv("MR_ORIGIN", "").strip().rstrip("/")
    mr_token = read_env_secret("MR_TOKEN", "MR_TOKEN_FILE")
    if mr_url:
        cfg["targets"]["mr"]["url"] = mr_url
    if mr_origin:
        cfg["targets"]["mr"]["origin"] = mr_origin
    elif mr_url:
        cfg["targets"]["mr"]["origin"] = mr_url
    if mr_token:
        cfg["targets"]["mr"]["token"] = mr_token
    cfg["targets"]["mr"]["enabled"] = env_bool("MR_ENABLED", default=bool(mr_url or mr_token))
    cfg["targets"]["mr"]["comment"] = os.getenv("MR_COMMENT", "CFST auto").strip() or "CFST auto"
    cfg["targets"]["mr"]["api_timeout"] = max(5, env_int("MR_API_TIMEOUT", 15))
    cfg["targets"]["mr"]["status_timeout"] = max(5, env_int("MR_STATUS_TIMEOUT", 60))

    # WB settings
    wb_url = os.getenv("WB_URL", "").strip().rstrip("/")
    wb_key = read_env_secret("WB_BEARER_KEY", "WB_BEARER_KEY_FILE")
    wb_user = os.getenv("WB_USERNAME", "").strip()
    wb_pass = read_env_secret("WB_PASSWORD", "WB_PASSWORD_FILE")
    if wb_url:
        cfg["targets"]["wb"]["url"] = wb_url
    if wb_key:
        cfg["targets"]["wb"]["bearer_key"] = wb_key
        cfg["targets"]["wb"]["auth_mode"] = "bearer"
    elif wb_user or wb_pass:
        cfg["targets"]["wb"]["username"] = wb_user
        cfg["targets"]["wb"]["password"] = wb_pass
        cfg["targets"]["wb"]["auth_mode"] = "login"
    else:
        auth_mode = os.getenv("WB_AUTH_MODE", "").strip().lower()
        if auth_mode in {"none", "bearer", "login"}:
            cfg["targets"]["wb"]["auth_mode"] = auth_mode
    cfg["targets"]["wb"]["enabled"] = env_bool("WB_ENABLED", default=bool(wb_url))
    cfg["targets"]["wb"]["api_timeout"] = max(5, env_int("WB_API_TIMEOUT", 15))

    # CFST settings
    stack = os.getenv("IP_STACK", "").strip().lower()
    if stack not in {"v4", "v6", "dual"}:
        stack = "v6" if env_bool("ENABLE_IPV6", default=False) else "v4"
    cfg["cfst"]["ip_stack"] = stack
    cfg["cfst"]["bin"] = os.getenv("CFST_BIN", "/opt/CloudflareST").strip() or "/opt/CloudflareST"
    custom_ip_file = os.getenv("CFST_IP_FILE", "").strip()
    if custom_ip_file:
        if stack == "v6":
            cfg["cfst"]["ip_file_v6"] = custom_ip_file
        else:
            cfg["cfst"]["ip_file_v4"] = custom_ip_file
    max_top = MAX_WB_MULTI_IPS // 2 if stack == "dual" else 10
    cfg["cfst"]["top_n"] = max(1, min(max_top, env_int("TOP_N", 3)))
    cfg["cfst"]["min_ips"] = max(1, min(cfg["cfst"]["top_n"], env_int("MIN_IPS", 2)))
    test_url = os.getenv("TEST_URL", "").strip()
    if test_url:
        cfg["cfst"]["test_mode"] = "custom"
        cfg["cfst"]["test_url"] = test_url
    cfg["cfst"]["httping"] = env_bool("CFST_HTTPING", default=True)
    cfg["cfst"]["httping_code"] = os.getenv("CFST_HTTPING_CODE", "200").strip() or "200"
    cfg["cfst"]["timeout"] = max(30, env_int("CFST_TIMEOUT", 900))

    # Schedule & UI
    cfg["schedule"]["interval_seconds"] = max(0, env_int("INTERVAL_SECONDS", 604800))
    cfg["schedule"]["dry_run_default"] = env_bool("DRY_RUN", default=False)
    cfg["schedule"]["run_on_startup"] = env_bool("RUN_ON_STARTUP", default=True)

    ui_pwd = os.getenv("UI_PASSWORD", "").strip()
    if ui_pwd:
        cfg["ui"]["password_hash"] = hash_password(ui_pwd)
    return cfg


def deep_merge_defaults(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for k, v in (incoming or {}).items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = deep_merge_defaults(merged[k], v)
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def atomic_write_json(path: Path, payload: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_name, mode)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def target_domains_from_config(cfg: dict[str, Any], kind: str) -> list[str]:
    shared = list(cfg["domains"]["shared"])
    extra = list(cfg["domains"]["mr_only" if kind == "mr" else "wb_only"])
    merged, _ = clean_domains(shared + extra)
    return merged


class Store:
    """Thread-safe persistent store; disk writes commit before in-memory swap."""

    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = self.data_dir / "config.json"
        self.state_path = self.data_dir / "state.json"
        self.history_path = self.data_dir / "history.json"
        self._lock = threading.RLock()

        self._config: dict[str, Any] = self._load_or_init_config()
        self._state: dict[str, Any] = self._load_state()
        self._history: list[dict[str, Any]] = self._load_history()

    def _load_or_init_config(self) -> dict[str, Any]:
        if self.config_path.is_file():
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            cfg = deep_merge_defaults(default_config(), raw)
            if not cfg["ui"].get("session_secret"):
                cfg["ui"]["session_secret"] = secrets.token_hex(32)
                atomic_write_json(self.config_path, cfg)
            return cfg
        cfg = seed_config_from_env()
        atomic_write_json(self.config_path, cfg)
        return cfg

    def _load_state(self) -> dict[str, Any]:
        base = {
            "active_ips": [],
            "last_run_at": 0,
            "last_sync_at": 0,
            "targets": {
                "mr": {
                    "status": "idle",
                    "message": "尚未执行",
                    "updated_at": 0,
                    "domain_count": 0,
                    "applied_ips": [],
                    "pending_apply": False,
                },
                "wb": {
                    "status": "idle",
                    "message": "尚未执行",
                    "updated_at": 0,
                    "domain_count": 0,
                    "protected_count": 0,
                    "applied_ips": [],
                },
            },
        }
        if self.state_path.is_file():
            try:
                loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
                return deep_merge_defaults(base, loaded)
            except Exception:
                return base
        return base

    def _load_history(self) -> list[dict[str, Any]]:
        if self.history_path.is_file():
            try:
                loaded = json.loads(self.history_path.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    return loaded[:MAX_HISTORY]
            except Exception:
                return []
        return []

    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._config)

    def _public_from(self, cfg_raw: dict[str, Any]) -> dict[str, Any]:
        cfg = copy.deepcopy(cfg_raw)
        mr = cfg["targets"]["mr"]
        mr_token = mr.pop("token", "")
        mr["has_token"] = bool(mr_token)
        mr["token_masked"] = mask_secret(mr_token)

        wb = cfg["targets"]["wb"]
        wb_key = wb.pop("bearer_key", "")
        wb_pwd = wb.pop("password", "")
        wb["has_bearer_key"] = bool(wb_key)
        wb["bearer_key_masked"] = mask_secret(wb_key)
        wb["has_password"] = bool(wb_pwd)

        ui = cfg["ui"]
        pwd_hash = ui.pop("password_hash", "")
        ui.pop("session_secret", None)
        ui["password_enabled"] = bool(pwd_hash)
        return cfg

    def get_public_config(self) -> dict[str, Any]:
        with self._lock:
            return self._public_from(self._config)

    def update_domains(self, payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        with self._lock:
            candidate = copy.deepcopy(self._config)
            skipped_all: list[str] = []
            for key in ("shared", "mr_only", "wb_only"):
                if key in payload:
                    if not isinstance(payload[key], list):
                        raise ValueError(f"{key} must be a list")
                    valid, skipped = clean_domains(payload[key])
                    candidate["domains"][key] = valid
                    skipped_all.extend(skipped)
            atomic_write_json(self.config_path, candidate)
            self._config = candidate
            return copy.deepcopy(self._config["domains"]), skipped_all

    def update_target(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        if kind not in {"mr", "wb"}:
            raise ValueError(f"Unsupported target: {kind}")
        with self._lock:
            candidate = copy.deepcopy(self._config)
            cur = candidate["targets"][kind]
            old_origin = url_origin_key(cur.get("url", ""))

            if kind == "mr":
                if "enabled" in payload:
                    cur["enabled"] = bool(payload["enabled"])
                if "url" in payload:
                    url = str(payload["url"] or "").strip().rstrip("/")
                    if url:
                        cur["url"] = url
                new_origin = url_origin_key(cur.get("url", ""))
                origin_changed = new_origin != old_origin

                if "origin" in payload:
                    origin = str(payload["origin"] or "").strip().rstrip("/")
                    cur["origin"] = origin or cur["url"]
                elif origin_changed:
                    cur["origin"] = cur["url"]

                new_token = str(payload.get("token", "")).strip()
                if payload.get("clear_token"):
                    cur["token"] = ""
                elif new_token:
                    cur["token"] = new_token
                elif origin_changed and cur.get("token"):
                    raise ValueError("修改 MR 地址时出于安全原因不复用旧 Token，请重新输入新地址的 Token 或先清除旧 Token")

                if "comment" in payload:
                    cur["comment"] = str(payload["comment"] or "").strip() or "CFST auto"
                if "api_timeout" in payload:
                    cur["api_timeout"] = max(5, min(120, int(payload["api_timeout"])))
                if "status_timeout" in payload:
                    cur["status_timeout"] = max(10, min(300, int(payload["status_timeout"])))
                if "rollback_on_error" in payload:
                    cur["rollback_on_error"] = bool(payload["rollback_on_error"])
            else:
                if "enabled" in payload:
                    cur["enabled"] = bool(payload["enabled"])
                if "url" in payload:
                    url = str(payload["url"] or "").strip().rstrip("/")
                    if url:
                        cur["url"] = url
                new_origin = url_origin_key(cur.get("url", ""))
                origin_changed = new_origin != old_origin

                if "auth_mode" in payload:
                    mode = str(payload["auth_mode"]).strip().lower()
                    if mode not in {"none", "bearer", "login"}:
                        raise ValueError(f"Unsupported auth_mode: {mode}")
                    cur["auth_mode"] = mode

                new_key = str(payload.get("bearer_key", "")).strip()
                if payload.get("clear_bearer_key"):
                    cur["bearer_key"] = ""
                elif new_key:
                    cur["bearer_key"] = new_key
                elif origin_changed and cur.get("auth_mode") == "bearer" and cur.get("bearer_key"):
                    raise ValueError("修改 WispBoo 地址时出于安全原因不复用旧 Bearer Key，请重新输入新地址的 Key 或先清除")

                if "username" in payload:
                    cur["username"] = str(payload["username"] or "").strip()

                new_pwd = str(payload.get("password", "")).strip()
                if payload.get("clear_password"):
                    cur["password"] = ""
                elif new_pwd:
                    cur["password"] = new_pwd
                elif origin_changed and cur.get("auth_mode") == "login" and cur.get("password"):
                    raise ValueError("修改 WispBoo 地址时出于安全原因不复用旧登录密码，请重新输入新地址的密码")

                if origin_changed:
                    # Also scrub unused secret types bound to old host
                    if cur.get("auth_mode") != "bearer" and not new_key:
                        cur["bearer_key"] = ""
                    if cur.get("auth_mode") != "login" and not new_pwd:
                        cur["password"] = ""

                if "api_timeout" in payload:
                    cur["api_timeout"] = max(5, min(120, int(payload["api_timeout"])))
                if "dedup_existing" in payload:
                    cur["dedup_existing"] = bool(payload["dedup_existing"])
                if "rollback_on_error" in payload:
                    cur["rollback_on_error"] = bool(payload["rollback_on_error"])

            atomic_write_json(self.config_path, candidate)
            self._config = candidate
            return self._public_from(self._config)["targets"][kind]

    def update_policy(self, payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Update policy atomically. Returns (public_config, password_rotated)."""
        with self._lock:
            candidate = copy.deepcopy(self._config)
            cfst = candidate["cfst"]
            sched = candidate["schedule"]
            ui = candidate["ui"]
            password_rotated = False

            if "interval_seconds" in payload:
                sched["interval_seconds"] = max(0, int(payload["interval_seconds"]))
            if "dry_run_default" in payload:
                sched["dry_run_default"] = bool(payload["dry_run_default"])
            if "run_on_startup" in payload:
                sched["run_on_startup"] = bool(payload["run_on_startup"])

            if "ip_stack" in payload:
                stack = str(payload["ip_stack"]).strip().lower()
                if stack not in {"v4", "v6", "dual"}:
                    raise ValueError(f"Unsupported ip_stack: {stack}")
                cfst["ip_stack"] = stack

            max_top = MAX_WB_MULTI_IPS // 2 if cfst["ip_stack"] == "dual" else 10
            if "top_n" in payload:
                cfst["top_n"] = max(1, min(max_top, int(payload["top_n"])))
            else:
                cfst["top_n"] = min(cfst["top_n"], max_top)

            if "min_ips" in payload:
                cfst["min_ips"] = max(1, min(cfst["top_n"], int(payload["min_ips"])))
            else:
                cfst["min_ips"] = min(cfst["min_ips"], cfst["top_n"])

            if "test_mode" in payload:
                tmode = str(payload["test_mode"]).strip().lower()
                if tmode not in {"default", "custom"}:
                    raise ValueError(f"Unsupported test_mode: {tmode}")
                cfst["test_mode"] = tmode
            if "test_url" in payload:
                cfst["test_url"] = str(payload["test_url"] or "").strip()
            if "httping" in payload:
                cfst["httping"] = bool(payload["httping"])
            if "httping_code" in payload:
                cfst["httping_code"] = str(payload["httping_code"] or "200").strip() or "200"
            if "timeout" in payload:
                cfst["timeout"] = max(30, min(3600, int(payload["timeout"])))

            if payload.get("clear_ui_password"):
                ui["password_hash"] = ""
                ui["session_secret"] = secrets.token_hex(32)
                password_rotated = True
            elif str(payload.get("ui_password", "")).strip():
                ui["password_hash"] = hash_password(str(payload["ui_password"]).strip())
                ui["session_secret"] = secrets.token_hex(32)
                password_rotated = True

            atomic_write_json(self.config_path, candidate)
            self._config = candidate
            return self._public_from(self._config), password_rotated

    def target_domains_for(self, kind: str) -> list[str]:
        with self._lock:
            return target_domains_from_config(self._config, kind)

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state)

    def save_state(self, updater) -> dict[str, Any]:
        with self._lock:
            candidate = copy.deepcopy(self._state)
            updater(candidate)
            atomic_write_json(self.state_path, candidate, mode=0o644)
            self._state = candidate
            return copy.deepcopy(self._state)

    def get_history(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._history)

    def find_history(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            for item in self._history:
                if item.get("id") == run_id:
                    return copy.deepcopy(item)
            return None

    def append_history(self, record: dict[str, Any]) -> None:
        with self._lock:
            candidate = [copy.deepcopy(record), *copy.deepcopy(self._history)][:MAX_HISTORY]
            atomic_write_json(self.history_path, candidate, mode=0o644)
            self._history = candidate

    def password_enabled(self) -> bool:
        with self._lock:
            return bool(self._config["ui"].get("password_hash"))

    def check_ui_password(self, password: str) -> bool:
        with self._lock:
            return verify_password(password, self._config["ui"].get("password_hash", ""))

    def authenticate_and_issue_session(self, password: str, ttl_seconds: int = 86400 * 7) -> str | None:
        """Atomically verify password and sign session token under the same lock."""
        with self._lock:
            pwd_hash = self._config["ui"].get("password_hash", "")
            if not pwd_hash:
                return None
            if not verify_password(password, pwd_hash):
                return ""
            expiry = int(time.time()) + ttl_seconds
            secret = self._config["ui"]["session_secret"].encode("utf-8")
            sig = hmac.new(secret, str(expiry).encode("utf-8"), hashlib.sha256).hexdigest()
            return f"{expiry}.{sig}"

    def make_session_token(self, ttl_seconds: int = 86400 * 7) -> str:
        with self._lock:
            expiry = int(time.time()) + ttl_seconds
            secret = self._config["ui"]["session_secret"].encode("utf-8")
            sig = hmac.new(secret, str(expiry).encode("utf-8"), hashlib.sha256).hexdigest()
            return f"{expiry}.{sig}"

    def verify_session_token(self, token: str) -> bool:
        with self._lock:
            if not self._config["ui"].get("password_hash"):
                return True
            if not token or "." not in token:
                return False
            exp_str, sig = token.split(".", 1)
            try:
                expiry = int(exp_str)
            except ValueError:
                return False
            if expiry < int(time.time()):
                return False
            secret = self._config["ui"]["session_secret"].encode("utf-8")
            expected = hmac.new(secret, exp_str.encode("utf-8"), hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, sig)
