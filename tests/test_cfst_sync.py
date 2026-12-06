"""Comprehensive unit, fault-injection, and security regression tests for CFST Sync."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from app.cfst_runner import parse_result_csv
from app.config_store import Store, clean_domains, seed_config_from_env
from app.engine import SyncEngine
from app.targets.mr import MrApiError, MrClient
from app.targets.wb import WbApiError, WbClient, inspect_entries, merge_rewrite_entries
from app.web_server import create_server


class TestDomainsAndStore(unittest.TestCase):
    def test_clean_domains_dedup_and_reject_wildcards(self) -> None:
        valid, skipped = clean_domains(
            [
                "CDN.Example.COM.",
                "cdn.example.com",
                "*.internal.example.test",
                "bad domain!",
                "tracker-a.demo.local",
                "",
            ]
        )
        self.assertEqual(valid, ["cdn.example.com", "tracker-a.demo.local"])
        self.assertEqual(skipped, ["*.internal.example.test", "bad domain!"])

    def test_env_migration_secret_masking_and_origin_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_env = dict(os.environ)
            try:
                os.environ["MR_URL"] = "http://192.168.1.3"
                os.environ["MR_ORIGIN"] = "http://192.168.1.3:8080"
                os.environ["MR_TOKEN"] = "mr_pat_secret_123456"
                os.environ["WB_URL"] = "http://192.168.1.2"
                os.environ["WB_BEARER_KEY"] = "wb_key_secret_654321"
                os.environ["TARGET_DOMAINS"] = "a.example.com,*.bad.example.com,b.example.test"
                os.environ["WB_ONLY_DOMAINS"] = "wb.example.test"

                store = Store(td)
                cfg = store.get_config()
                self.assertEqual(cfg["targets"]["mr"]["origin"], "http://192.168.1.3:8080")
                self.assertTrue(cfg["targets"]["mr"]["enabled"])
                self.assertTrue(cfg["targets"]["wb"]["enabled"])

                # Same origin keeps secret when token left blank
                store.update_target("mr", {"comment": "updated", "token": ""})
                self.assertEqual(store.get_config()["targets"]["mr"]["token"], "mr_pat_secret_123456")

                # Changing MR host without providing new token MUST be rejected
                with self.assertRaises(ValueError):
                    store.update_target("mr", {"url": "http://192.168.1.99", "token": ""})
                self.assertEqual(store.get_config()["targets"]["mr"]["url"], "http://192.168.1.3")

                # Changing WB host without providing new key MUST be rejected
                with self.assertRaises(ValueError):
                    store.update_target("wb", {"url": "http://192.168.1.88", "bearer_key": ""})
                self.assertEqual(store.get_config()["targets"]["wb"]["url"], "http://192.168.1.2")

                # Disk write failure MUST NOT mutate in-memory config
                with mock.patch("app.config_store.atomic_write_json", side_effect=OSError("read-only fs")):
                    with self.assertRaises(OSError):
                        store.update_policy({"interval_seconds": 0, "ui_password": "abc"})
                self.assertEqual(store.get_config()["schedule"]["interval_seconds"], 604800)
                self.assertFalse(store.password_enabled())
            finally:
                os.environ.clear()
                os.environ.update(old_env)

    def test_missing_explicit_secret_file_raises(self) -> None:
        old_env = dict(os.environ)
        try:
            os.environ["MR_TOKEN_FILE"] = "/nonexistent/path/mr_token"
            with self.assertRaises(FileNotFoundError):
                seed_config_from_env()
        finally:
            os.environ.clear()
            os.environ.update(old_env)


class TestCsvParser(unittest.TestCase):
    def test_parse_result_csv_metrics_and_family_filter(self) -> None:
        csv_text = (
            "IP 地址,已发送,已接收,丢包率,平均延迟,下载速度 (MB/s)\n"
            "198.51.100.14,4,4,0.00,125.43,38.62\n"
            "198.51.100.14,4,4,0.00,128.10,36.00\n"
            "not-an-ip,4,4,0.00,10.00,99.00\n"
            "198.51.100.42,4,3,0.25,134.80,31.50\n"
            "2001:db8::1,4,4,0.00,140.00,25.10\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "result.csv"
            p.write_text(csv_text, encoding="utf-8-sig")
            v4_rows = parse_result_csv(p, limit=3, expected_family="v4")
            self.assertEqual([r["ip"] for r in v4_rows], ["198.51.100.14", "198.51.100.42"])
            self.assertEqual(v4_rows[1]["loss_rate"], 25.0)
            v6_rows = parse_result_csv(p, limit=3, expected_family="v6")
            self.assertEqual([r["ip"] for r in v6_rows], ["2001:db8::1"])


class TestWbMergeRules(unittest.TestCase):
    def test_read_modify_write_dedup_and_no_dedup_both_update_effective(self) -> None:
        existing = [
            "domain:lan.example.test 192.168.1.5",
            "keyword:nas 192.168.1.10",
            "full:manual.example.test 192.168.1.20",
            "full:cdn.example.com 198.51.100.1,198.51.100.2",  # already new
            "full:cdn.example.com 192.0.2.99",  # trailing stale duplicate (wins in WispBoo!)
        ]
        # Even with dedup_existing=False, trailing stale duplicate MUST be updated so effective is new
        res_keep = merge_rewrite_entries(
            existing,
            target_domains=["cdn.example.com"],
            ips=["198.51.100.1", "198.51.100.2"],
            dedup_existing=False,
        )
        self.assertTrue(res_keep["changed"])
        self.assertEqual(
            res_keep["entries"][-2:],
            [
                "full:cdn.example.com 198.51.100.1,198.51.100.2",
                "full:cdn.example.com 198.51.100.1,198.51.100.2",
            ],
        )
        self.assertEqual(
            res_keep["protected_entries"],
            [
                "domain:lan.example.test 192.168.1.5",
                "keyword:nas 192.168.1.10",
                "full:manual.example.test 192.168.1.20",
            ],
        )

        # Exceeding WispBoo's 16 IP hard limit MUST fail
        too_many = [f"198.51.100.{i}" for i in range(1, 18)]
        with self.assertRaises(WbApiError):
            merge_rewrite_entries(existing, ["cdn.example.com"], too_many)


class TestMockTargetsAndRollback(unittest.TestCase):
    def test_wb_bearer_login_protected_order_check_and_rollback(self) -> None:
        state = {
            "entries": [
                "domain:lan.example.test 192.168.1.5",
                "full:manual.example.test 192.168.1.20",
                "full:a.example.com 192.0.2.1",
            ],
            "corrupt_after_put": False,
            "corrupt_next_read": False,
        }

        class MockWb(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def _authed(self):
                if self.headers.get("Authorization") == "Bearer valid-key":
                    return True
                if "atom_session=sess123" in (self.headers.get("Cookie") or ""):
                    return True
                return False

            def _reply(self, code, obj, extra_headers=None):
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.path == "/api/v1/wispboo/auth/login" and body.get("username") == "admin" and body.get("password") == "pass":
                    self._reply(200, {"authenticated": True}, {"Set-Cookie": "atom_session=sess123; Path=/; HttpOnly"})
                else:
                    self._reply(401, {"error": "bad credentials"})

            def do_GET(self):
                if not self._authed():
                    self._reply(401, {"error": "unauthorized"})
                    return
                if state["corrupt_next_read"]:
                    state["corrupt_next_read"] = False
                    # Same protected count, but tampered content -> must be caught!
                    self._reply(
                        200,
                        {
                            "entries": [
                                "domain:lan.example.test 192.168.1.5",
                                "full:tampered.example.test 192.168.1.99",
                                "full:a.example.com 198.51.100.8,198.51.100.9",
                                "full:b.example.com 198.51.100.8,198.51.100.9",
                            ]
                        },
                    )
                    return
                self._reply(200, {"entries": list(state["entries"])})

            def do_PUT(self):
                if not self._authed():
                    self._reply(401, {"error": "unauthorized"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                state["entries"] = list(body["entries"])
                if state["corrupt_after_put"]:
                    state["corrupt_after_put"] = False
                    state["corrupt_next_read"] = True
                self._reply(200, {"entries": list(state["entries"])})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockWb)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            wb_login = WbClient(
                {"url": f"http://127.0.0.1:{port}", "auth_mode": "login", "username": "admin", "password": "pass"}
            )
            self.assertEqual(wb_login.test_connection(["a.example.com"])["protected_count"], 2)

            wb_bearer = WbClient(
                {"url": f"http://127.0.0.1:{port}", "auth_mode": "bearer", "bearer_key": "valid-key"}
            )
            res = wb_bearer.sync(["a.example.com", "b.example.com"], ["198.51.100.1", "198.51.100.2"], lambda l, m: None)
            self.assertTrue(res["ok"])
            self.assertEqual(res["protected_count"], 2)

            # Tampered protected content after PUT must fail and trigger snapshot rollback
            before_snapshot = list(state["entries"])
            state["corrupt_after_put"] = True
            with self.assertRaises(WbApiError):
                wb_bearer.sync(["a.example.com", "b.example.com"], ["198.51.100.8", "198.51.100.9"], lambda l, m: None)
            self.assertEqual(state["entries"], before_snapshot)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_mr_transient_reload_retry_and_fault_rollback(self) -> None:
        state = {
            "hosts": [{"id": 1, "domain": "a.example.com", "ips": ["192.0.2.1"], "comment": "old", "enabled": True}],
            "next_id": 2,
            "cache_cleared": 0,
            "reloads": 0,
            "status_503_once": True,
            "fail_cache_once": False,
        }

        class MockMr(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def _reply(self, code, obj):
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.headers.get("Authorization") != "Bearer mr-tok":
                    self._reply(401, {"error": "unauthorized"})
                    return
                if self.path == "/api/v1/dns/hosts":
                    self._reply(200, {"data": state["hosts"]})
                elif self.path == "/api/v1/proxy/service/status":
                    if state["status_503_once"]:
                        state["status_503_once"] = False
                        self._reply(503, {"error": "reloading"})
                        return
                    self._reply(200, {"phase": "running", "appliedGeneration": 5, "desiredGeneration": 5})

            def do_POST(self):
                if self.path == "/api/v1/proxy/service/reload":
                    state["reloads"] += 1
                    self._reply(200, {"ok": True})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                body["id"] = state["next_id"]
                state["next_id"] += 1
                state["hosts"].append(body)
                self._reply(200, body)

            def do_PUT(self):
                hid = int(self.path.rsplit("/", 1)[1])
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                for h in state["hosts"]:
                    if h["id"] == hid:
                        h.update(body)
                self._reply(200, {"ok": True})

            def do_DELETE(self):
                if self.path == "/api/v1/dns/cache":
                    if state["fail_cache_once"]:
                        state["fail_cache_once"] = False
                        self._reply(500, {"error": "cache busy"})
                        return
                    state["cache_cleared"] += 1
                    self._reply(200, {"ok": True})
                    return
                hid = int(self.path.rsplit("/", 1)[1])
                state["hosts"] = [h for h in state["hosts"] if h["id"] != hid]
                self._reply(200, {"ok": True})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockMr)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            mr = MrClient(
                {
                    "url": f"http://127.0.0.1:{port}",
                    "origin": f"http://127.0.0.1:{port}",
                    "token": "mr-tok",
                    "status_timeout": 15,
                    "rollback_on_error": True,
                }
            )
            # 1) Normal sync survives transient 503 on status check
            res = mr.sync(["a.example.com", "b.example.com"], ["198.51.100.1", "198.51.100.2"], lambda l, m: None)
            self.assertEqual(res["changed"], 2)
            self.assertEqual(len(state["hosts"]), 2)

            # 2) Cache clear failure triggers full rollback (restores updated host + deletes newly created host)
            state["fail_cache_once"] = True
            with self.assertRaises(MrApiError):
                mr.sync(
                    ["a.example.com", "b.example.com", "c.example.com"],
                    ["198.51.100.8", "198.51.100.9"],
                    lambda l, m: None,
                )
            domains_after_rb = sorted(h["domain"] for h in state["hosts"])
            self.assertEqual(domains_after_rb, ["a.example.com", "b.example.com"])
            self.assertEqual(state["hosts"][0]["ips"], ["198.51.100.1", "198.51.100.2"])
        finally:
            srv.shutdown()
            srv.server_close()


class TestSchedulerAuthAndSecurity(unittest.TestCase):
    def test_scheduler_fires_fixed_deadline_and_failed_targets_keep_old_active_ips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Store(td)
            store.update_domains({"shared": ["cdn.example.com"]})
            store.update_target("wb", {"enabled": True, "url": "http://127.0.0.1:1", "auth_mode": "none"})
            store.save_state(
                lambda s: s.update(
                    {
                        "active_ips": [
                            {"ip": "192.0.2.1", "family": "v4", "latency_ms": 100.0, "loss_rate": 0.0, "speed_mbps": 50.0}
                        ],
                        "last_sync_at": 1000,
                    }
                )
            )

            calls = []

            def fake_cfst(cfst_cfg, log_cb, progress_cb=None):
                calls.append(time.time())
                return [
                    {"ip": "198.51.100.10", "family": "v4", "latency_ms": 120.0, "loss_rate": 0.0, "speed_mbps": 40.0},
                    {"ip": "198.51.100.20", "family": "v4", "latency_ms": 130.0, "loss_rate": 0.0, "speed_mbps": 35.0},
                ]

            engine = SyncEngine(store, cfst_executor=fake_cfst)
            # Set deadline to now+1 and verify scheduler actually fires instead of pushing deadline forever
            with engine._meta_lock:
                engine._next_run_at = int(time.time()) + 1
            engine.start_scheduler()
            try:
                for _ in range(35):
                    if calls and not engine.runtime_status()["running"]:
                        break
                    time.sleep(0.1)
                self.assertGreaterEqual(len(calls), 1)
                # Since WB failed (port 1 unreachable), old active_ips & last_sync_at MUST remain intact
                st = store.get_state()
                self.assertEqual([x["ip"] for x in st["active_ips"]], ["192.0.2.1"])
                self.assertEqual(st["last_sync_at"], 1000)
            finally:
                engine.stop_scheduler()

    def test_password_rotation_revokes_old_cookies_and_blocks_cross_origin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Store(td)
            engine = SyncEngine(store, cfst_executor=lambda c, l, p=None: [])
            srv = create_server("127.0.0.1", 0, store, engine)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1) Login while password disabled MUST return 400 and issue no cookie
                req = Request(
                    f"{base}/api/auth/login",
                    data=json.dumps({"password": ""}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(req)
                self.assertEqual(ctx.exception.code, 400)

                # 2) Cross-site Origin on write MUST be blocked with 403
                csrf_req = Request(
                    f"{base}/api/run",
                    data=json.dumps({"mode": "dry"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example.com"},
                    method="POST",
                )
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(csrf_req)
                self.assertEqual(ctx.exception.code, 403)

                # 3) Enable password -> receive cookie1
                p1_req = Request(
                    f"{base}/api/policy",
                    data=json.dumps({"ui_password": "pw1", "interval_seconds": 0}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="PUT",
                )
                with urlopen(p1_req) as r:
                    cookie1 = r.headers.get("Set-Cookie").split(";", 1)[0]
                self.assertTrue(cookie1.startswith("cfst_session="))

                # 4) Rotate password -> cookie2 issued, cookie1 immediately revoked (401)
                p2_req = Request(
                    f"{base}/api/policy",
                    data=json.dumps({"ui_password": "pw2"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Cookie": cookie1},
                    method="PUT",
                )
                with urlopen(p2_req) as r:
                    cookie2 = r.headers.get("Set-Cookie").split(";", 1)[0]
                self.assertNotEqual(cookie1, cookie2)

                with self.assertRaises(HTTPError) as ctx:
                    urlopen(Request(f"{base}/api/overview", headers={"Cookie": cookie1}))
                self.assertEqual(ctx.exception.code, 401)

                with urlopen(Request(f"{base}/api/overview", headers={"Cookie": cookie2})) as r:
                    self.assertTrue(json.loads(r.read())["ok"])

                # 5) Test target with changed host MUST NOT reuse old secret
                store.update_target("wb", {"url": "http://192.168.1.2", "auth_mode": "bearer", "bearer_key": "k1"})
                test_req = Request(
                    f"{base}/api/targets/wb/test",
                    data=json.dumps({"url": "http://192.168.1.99", "auth_mode": "bearer", "bearer_key": ""}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Cookie": cookie2},
                    method="POST",
                )
                with urlopen(test_req) as r:
                    body = json.loads(r.read())
                self.assertFalse(body["ok"])
                self.assertIn("不会复用旧主机", body["error"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
