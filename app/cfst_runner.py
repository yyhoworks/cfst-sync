"""CloudflareST runner and result.csv parser with bounded output streaming."""

from __future__ import annotations

import csv
import ipaddress
import subprocess
import tempfile
import threading
from collections import deque
from pathlib import Path
from typing import Any, Callable

MAX_OUTPUT_TAIL_CHARS = 2048


def _safe_float(raw: Any, default: float = 0.0) -> float:
    try:
        text = str(raw or "").strip().rstrip("%")
        return float(text)
    except (TypeError, ValueError):
        return default


def parse_result_csv(path: str | Path, limit: int, expected_family: str | None = None) -> list[dict[str, Any]]:
    """Parse CloudflareST result.csv into normalized IP metric records."""
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        next(reader, None)
        for row in reader:
            if not row:
                continue
            raw_ip = str(row[0]).strip()
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            family = "v6" if ip_obj.version == 6 else "v4"
            if expected_family and family != expected_family:
                continue
            ip_str = str(ip_obj)
            if ip_str in seen:
                continue
            seen.add(ip_str)

            raw_loss = _safe_float(row[3] if len(row) > 3 else 0.0, 0.0)
            loss_pct = round(raw_loss * 100.0 if 0.0 <= raw_loss <= 1.0 else raw_loss, 1)
            latency_ms = round(_safe_float(row[4] if len(row) > 4 else 0.0, 0.0), 1)
            speed_mbps = round(_safe_float(row[5] if len(row) > 5 else 0.0, 0.0), 2)

            records.append(
                {
                    "ip": ip_str,
                    "family": family,
                    "latency_ms": latency_ms,
                    "loss_rate": loss_pct,
                    "speed_mbps": speed_mbps,
                }
            )
            if len(records) >= limit:
                break
    return records


def _run_bounded_process(command: list[str], timeout: int) -> tuple[int, str]:
    """Run subprocess while draining stdout/stderr into a small bounded tail buffer."""
    tail: deque[str] = deque(maxlen=40)
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )

    def _drain() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            tail.append(line.rstrip("\r\n")[:240])

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.wait(timeout=5)
        reader.join(timeout=2)
        raise RuntimeError(f"CloudflareST timed out after {timeout}s") from exc
    reader.join(timeout=2)
    output_tail = "\n".join(tail)[-MAX_OUTPUT_TAIL_CHARS:]
    return returncode, output_tail


def _run_single_pass(
    cfst_cfg: dict[str, Any],
    ip_file: str,
    limit: int,
    expected_family: str,
    log_cb: Callable[[str, str], None],
) -> list[dict[str, Any]]:
    cfst_bin = str(cfst_cfg.get("bin", "/opt/CloudflareST")).strip()
    timeout = max(30, int(cfst_cfg.get("timeout", 900)))
    test_mode = cfst_cfg.get("test_mode", "default")
    test_url = str(cfst_cfg.get("test_url", "")).strip() if test_mode == "custom" else ""

    with tempfile.TemporaryDirectory(prefix="cfst-sync-") as temp_dir:
        result_path = str(Path(temp_dir) / "result.csv")
        command = [cfst_bin, "-f", ip_file, "-o", result_path]
        if test_url:
            command.extend(["-url", test_url])
            if cfst_cfg.get("httping", True):
                command.append("-httping")
                code = str(cfst_cfg.get("httping_code", "200")).strip()
                if code:
                    command.extend(["-httping-code", code])
            log_cb("INFO", f"CloudflareST 自定义测速启动（{expected_family.upper()}，IP表={ip_file}）")
        else:
            log_cb("INFO", f"CloudflareST 默认测速启动（{expected_family.upper()}，IP表={ip_file}）")

        returncode, output_tail = _run_bounded_process(command, timeout=timeout)
        if returncode != 0:
            raise RuntimeError(f"CloudflareST exited with code {returncode}: {output_tail[-500:]}")
        if not Path(result_path).is_file():
            raise RuntimeError("CloudflareST produced no result.csv")
        return parse_result_csv(result_path, limit, expected_family=expected_family)


def run_cfst(
    cfst_cfg: dict[str, Any],
    log_cb: Callable[[str, str], None],
    progress_cb: Callable[[int, str], None] | None = None,
) -> list[dict[str, Any]]:
    """Run CloudflareST according to v4/v6/dual stack policy and enforce per-family min_ips."""
    stack = cfst_cfg.get("ip_stack", "v4")
    top_n = max(1, int(cfst_cfg.get("top_n", 3)))
    min_ips = max(1, int(cfst_cfg.get("min_ips", 2)))
    v4_file = str(cfst_cfg.get("ip_file_v4", "/opt/ip.txt")).strip()
    v6_file = str(cfst_cfg.get("ip_file_v6", "/opt/ipv6.txt")).strip()

    results: list[dict[str, Any]] = []
    if stack == "v4":
        if progress_cb:
            progress_cb(20, "正在执行 CloudflareST IPv4 优选测速...")
        results = _run_single_pass(cfst_cfg, v4_file, top_n, "v4", log_cb)
        if len(results) < min_ips:
            raise RuntimeError(f"IPv4 有效 IP 不足：得到 {len(results)} 个，低于下限 {min_ips}")
    elif stack == "v6":
        if progress_cb:
            progress_cb(20, "正在执行 CloudflareST IPv6 优选测速...")
        results = _run_single_pass(cfst_cfg, v6_file, top_n, "v6", log_cb)
        if len(results) < min_ips:
            raise RuntimeError(f"IPv6 有效 IP 不足：得到 {len(results)} 个，低于下限 {min_ips}")
    elif stack == "dual":
        if progress_cb:
            progress_cb(18, "双栈模式：第 1/2 步执行 IPv4 优选测速...")
        v4_res = _run_single_pass(cfst_cfg, v4_file, top_n, "v4", log_cb)
        if len(v4_res) < min_ips:
            raise RuntimeError(f"双栈模式 IPv4 有效 IP 不足：得到 {len(v4_res)} 个，低于下限 {min_ips}")
        if progress_cb:
            progress_cb(42, "双栈模式：第 2/2 步执行 IPv6 优选测速...")
        v6_res = _run_single_pass(cfst_cfg, v6_file, top_n, "v6", log_cb)
        if len(v6_res) < min_ips:
            raise RuntimeError(f"双栈模式 IPv6 有效 IP 不足：得到 {len(v6_res)} 个，低于下限 {min_ips}，拒绝退化为单栈")
        results = v4_res + v6_res
    else:
        raise ValueError(f"Unsupported ip_stack: {stack}")

    summary = ", ".join(
        f"{r['ip']} ({r['latency_ms']}ms / {r['speed_mbps']}MB/s)" for r in results
    )
    log_cb("OK", f"CloudflareST 优选完成，获得 {len(results)} 个候选 IP：{summary or '无'}")
    return results
