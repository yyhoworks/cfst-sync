"""Entrypoint for CFST Sync container (WebUI + Scheduler or RUN_ONCE mode)."""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading

from app.config_store import Store, env_bool, env_int
from app.engine import SyncEngine
from app.web_server import create_server


def main() -> int:
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(message)s",
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
    )
    data_dir = os.getenv("DATA_DIR", "/data").strip() or "/data"
    store = Store(data_dir)
    engine = SyncEngine(store)

    if env_bool("RUN_ONCE", default=False):
        cfg = store.get_config()
        dry = env_bool("DRY_RUN", default=bool(cfg["schedule"].get("dry_run_default", False)))
        result = engine.run_sync(mode="dry" if dry else "sync", trigger_label="单次执行")
        return 0 if result.get("ok") else 1

    ui_host = os.getenv("UI_HOST", "0.0.0.0").strip() or "0.0.0.0"
    ui_port = env_int("UI_PORT", 8765)

    engine.start_scheduler()
    server = create_server(ui_host, ui_port, store, engine)
    engine.add_log("OK", f"WebUI 控制台已监听 http://{ui_host}:{ui_port}（数据目录：{data_dir}）")

    shutdown_started = threading.Event()

    def _shutdown(signum, _frame) -> None:
        if shutdown_started.is_set():
            return
        shutdown_started.set()

        def _async_stop() -> None:
            engine.add_log("INFO", f"收到退出信号 ({signum})，正在停止服务并等待在途任务收尾...")
            server.shutdown()
            engine.stop_scheduler(wait_inflight_sec=15.0)

        # BaseServer.shutdown() MUST be called from a separate thread to avoid deadlock
        threading.Thread(target=_async_stop, name="cfst-shutdown", daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        engine.stop_scheduler(wait_inflight_sec=15.0)
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
