#!/usr/bin/env python3
"""在客户端监控核采集 PostgreSQL 时钟锚点。每组记录完整的往返时间。"""

import os
from pathlib import Path
import signal
import subprocess
import sys
import time


from topology import parse_unix_socket_path


INTERVAL_SECONDS = 60
HEADER = "anchor,client_send_ms,db_ms,client_receive_ms\n"


PG_STRIP_VARS = (
    "PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD",
    "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE", "PGSSLMODE", "PGSSLROOTCERT",
    "PGSSLCERT", "PGSSLKEY", "PGCHANNELBINDING", "PGAPPNAME", "PGCONNECT_TIMEOUT",
    "PGOPTIONS",
)


def database_ms():
    env = {k: v for k, v in os.environ.items() if k not in PG_STRIP_VARS}
    env.update(PGCONNECT_TIMEOUT="3", PGOPTIONS="-c client_min_messages=warning")
    unix_path = os.environ.get("CPG_UNIX_PATH", "").strip()
    if unix_path:
        socket_dir, port = parse_unix_socket_path(unix_path)
        env["PGHOST"] = socket_dir
        env["PGPORT"] = str(port)
        env["PGUSER"] = os.environ["CPG_USER"]
        env["PGPASSWORD"] = os.environ["CPG_PASSWORD"]
        env["PGDATABASE"] = os.environ.get("CPG_DATABASE") or "postgres"
    else:
        for name in ("HOST", "PORT", "USER", "PASSWORD"):
            env["PG" + name] = os.environ["CPG_" + name]
        env["PGDATABASE"] = os.environ.get("CPG_DATABASE") or "postgres"
        env["PGHOSTADDR"] = os.environ["CPG_HOST"]
    try:
        result = subprocess.run(
            ["psql", "-X", "-w", "-qAt", "-c", "SELECT floor(extract(epoch from clock_timestamp()) * 1000)::bigint"],
            env=env, capture_output=True, timeout=5, check=False,
        )
    except subprocess.TimeoutExpired:
        return None
    output = result.stdout.strip()
    return int(output) if result.returncode == 0 and output.isdigit() else None


def timestamp():
    return time.time_ns() // 1_000_000


def group(probe=database_ms, now=timestamp):
    anchor = now()
    rows = []
    for _ in range(5):
        start = now()
        remote = probe()
        end = now()
        if remote is not None and remote > 0 and anchor <= start <= end:
            rows.append(f"{anchor},{start},{remote},{end}\n")
    if len(rows) < 3:
        raise ValueError("跨机时钟有效探测不足")
    return "".join(rows)


def append_group(path, probe=database_ms):
    import fcntl

    # 阶段边界、段间和业务窗口中的探测共享文件。采集前取得锁，以采集顺序追加整组。
    with path.open("a+", encoding="ascii", newline="") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        rows = group(probe)
        handle.seek(0, os.SEEK_END)
        handle.write((HEADER if handle.tell() == 0 else "") + rows)


class PeriodicClock:
    """采样器拥有探测子进程，短窗口仅检查截止时刻。"""

    def __init__(self, path):
        self.path = path
        self.process = None
        self.next = time.monotonic() + INTERVAL_SECONDS

    def poll(self):
        if self.path is None:
            return
        if self.process is not None:
            code = self.process.poll()
            if code is None:
                return
            if code:
                raise ValueError("业务窗口内的跨机时钟探测失败")
            self.process = None
        now = time.monotonic()
        if now >= self.next:
            self.process = subprocess.Popen(
                [sys.executable, "-B", __file__, str(self.path)],
                stdin=subprocess.DEVNULL, start_new_session=True,
            )
            self.next = now + INTERVAL_SECONDS

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        if self.process is None:
            return
        proc = self.process
        if proc.poll() is None:
            # 轮次结束时外层立即采边界锚点；无需等待仍在途的周期探测或写入半组。
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
        if proc.returncode not in (0, 130, -signal.SIGTERM, -signal.SIGKILL) and kind is None:
            raise ValueError("业务窗口内的跨机时钟探测失败")


if __name__ == "__main__":
    if not sys.argv[1:] or sys.argv[1] in ("-h", "--help"):
        print("用法：python3 clock_probe.py [--interval | <时钟锚点 CSV 路径>]")
        sys.exit(0)
    if sys.argv[1:] == ["--interval"]:
        print(INTERVAL_SECONDS)
        sys.exit(0)
    # 取消时令 subprocess.run 退出等待并回收可能仍在执行的 psql。
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    signal.signal(signal.SIGHUP, signal.default_int_handler)
    try:
        append_group(Path(sys.argv[1]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (KeyError, ValueError, OSError):
        sys.exit("跨机时钟探测或写入失败")
