#!/usr/bin/env python3
"""客户端进程与网卡时序采样器：按固定间隔记录目标 PID 的 CPU、RSS 内存与网卡收发字节。

用法：python3 client_monitor.py <pid> <输出 CSV> [间隔毫秒，默认 200] [--clock-file PATH]
"""

import argparse
import os
import signal
import sys
import time

from topology import cpu_list
from summarize import CLIENT_SAMPLE_MS, TS_CLIENT_HEADER
from clock_probe import PeriodicClock


class TargetEnded(Exception):
    """所跟踪的压测进程已退出或 PID 已复用。"""


class MissingProcessFields(ValueError):
    """同一活动进程的一份 /proc 快照缺少必需计数。"""


def read_text(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def net_bytes(interface: str) -> tuple[int, int]:
    if interface == "unix":
        return 0, 0
    try:
        lines = read_text("/proc/net/dev").splitlines()
    except OSError:
        raise SystemExit("客户端内网接口计数不可用") from None
    for line in lines[2:]:
        name, _, rest = line.partition(":")
        if name.strip() != interface:
            continue
        fields = rest.split()
        if len(fields) > 8:
            return int(fields[0]), int(fields[8])
    raise SystemExit("客户端内网接口计数不可用")


def proc_cpu(pid: int, ticks: int) -> tuple[int, int, int]:
    """返回 starttime 与用户态、内核态微秒计数；僵尸进程已结束业务采样。"""
    try:
        stat = read_text(f"/proc/{pid}/stat")
    except (FileNotFoundError, ProcessLookupError) as error:
        raise TargetEnded from error
    close = stat.rfind(")")
    if close < 0:
        raise ValueError("进程 stat 缺少名称边界")
    fields = stat[close + 1 :].split()
    if len(fields) < 20:
        raise ValueError("进程 stat 缺少 CPU 或创建时间")
    if fields[0] in ("Z", "X", "x"):
        raise TargetEnded
    return int(fields[19]), int(fields[11]) * 1_000_000 // ticks, int(fields[12]) * 1_000_000 // ticks


def proc_io_syscalls(pid: int) -> tuple[int, int]:
    data = dict(line.split(":", 1) for line in read_text(f"/proc/{pid}/io").splitlines())
    return int(data["syscr"]), int(data["syscw"])


def host_cpu_jiffies() -> tuple[int, int, int, int]:
    """返回整机 /proc/stat 首行的 (user, sys, iowait, softirq) jiffies。"""
    first = read_text("/proc/stat").splitlines()
    if not first:
        raise ValueError("整机 CPU 计数不可用")
    fields = first[0].split()
    if len(fields) < 8 or fields[0] != "cpu":
        raise ValueError("整机 CPU 计数不可用")
    return int(fields[1]), int(fields[3]), int(fields[5]), int(fields[7])


def proc_status_metrics(pid: int, allowed: set[int]) -> tuple[int, int, int, int] | None:
    """返回 (VmRSS KiB, VmHWM KiB, 进程全线程 voluntary_ctxt_switches, nonvoluntary_ctxt_switches)。"""
    def status(path):
        return dict(line.split(":", 1) for line in read_text(path).splitlines())

    proc = status(f"/proc/{pid}/status")
    rss, hwm = (int(proc[name].split()[0]) for name in ("VmRSS", "VmHWM"))
    vol = nonvol = 0
    task_dir = f"/proc/{pid}/task"
    tids = os.listdir(task_dir)
    if not tids:
        return None
    for tid in tids:
        try:
            if not os.sched_getaffinity(int(tid)) <= allowed:
                raise ValueError("检测到客户端线程使用指定 SMT 核以外的 CPU")
            task = status(f"{task_dir}/{tid}/status")
        except (FileNotFoundError, ProcessLookupError):
            return None
        vol += int(task["voluntary_ctxt_switches"])
        nonvol += int(task["nonvoluntary_ctxt_switches"])
    return rss, hwm, vol, nonvol


def process_sample(pid, start, ticks, allowed, iface):
    identity, user, system = proc_cpu(pid, ticks)
    if identity != start:
        raise TargetEnded
    try:
        status = proc_status_metrics(pid, allowed)
        if status is None:
            return None
        rss, hwm, vol, nonvol = status
        syscr, syscw = proc_io_syscalls(pid)
    except KeyError as error:
        if proc_cpu(pid, ticks)[0] != start:
            raise TargetEnded from None
        raise MissingProcessFields(str(error)) from None
    except (FileNotFoundError, ProcessLookupError):
        if proc_cpu(pid, ticks)[0] != start:
            raise TargetEnded from None
        raise
    rx, tx = net_bytes(iface)
    host = host_cpu_jiffies()
    if proc_cpu(pid, ticks)[0] != start:
        raise TargetEnded
    return (time.time_ns() // 1_000_000, time.monotonic_ns(), user + system, user, system,
            rss, hwm, vol, nonvol, syscr, syscw, rx, tx, *host)


def confirm_incomplete(pid, start, ticks, interval):
    # Linux 退出时可以先释放 mm，再把 stat 标为僵尸。仅在读到缺字段的快照时等待。
    if proc_cpu(pid, ticks)[0] != start:
        raise TargetEnded
    time.sleep(interval)
    if proc_cpu(pid, ticks)[0] != start:
        raise TargetEnded


def next_sample(pid, start, ticks, allowed, iface, interval):
    try:
        return process_sample(pid, start, ticks, allowed, iface)
    except MissingProcessFields:
        confirm_incomplete(pid, start, ticks, interval)
    try:
        return process_sample(pid, start, ticks, allowed, iface)
    except MissingProcessFields as error:
        raise ValueError(f"同一活动进程连续两次采样缺少必需字段 {error}") from None


def resolve_target_pid(root_pid: int) -> int:
    """若 root_pid 是 env/timeout/taskset/time/shell 包装进程，递归跟踪实际被压测子进程 PID。"""
    comm = read_text(f"/proc/{root_pid}/comm").strip()
    if comm in {"env", "timeout", "taskset", "time", "sh", "bash"}:
        children = read_text(f"/proc/{root_pid}/task/{root_pid}/children").split()
        for child in children:
            if child.isdigit():
                return resolve_target_pid(int(child))
    return root_pid


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int, help="待采样的客户端进程 PID")
    parser.add_argument("output", help="客户端时序 CSV 输出路径")
    parser.add_argument("interval_ms", type=int, nargs="?", default=CLIENT_SAMPLE_MS, help="采样间隔（毫秒，默认 200）")
    parser.add_argument("--clock-file", help="长轮次的跨机时钟锚点文件")
    args = parser.parse_args()
    root_pid = args.pid
    interval = max(0.05, args.interval_ms / 1000.0)
    iface = os.environ["CPG_INTERFACE"]
    allowed = cpu_list(os.environ["CLIENT_CPUS"])
    ticks = max(1, int(os.sysconf("SC_CLK_TCK")))
    stopping = False
    def stop(signum, frame):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    signal.signal(signal.SIGINT, stop)
    with open(args.output, "x", buffering=1, encoding="utf-8") as handle, PeriodicClock(args.clock_file) as clock:
        handle.write(",".join(TS_CLIENT_HEADER) + "\n")
        target = None
        incomplete = 0
        while not stopping and os.path.exists(f"/proc/{root_pid}"):
            clock.poll()
            try:
                if target is None:
                    try:
                        pid = resolve_target_pid(root_pid)
                        start = proc_cpu(pid, ticks)[0]
                        comm = read_text(f"/proc/{pid}/comm").strip()
                    except (FileNotFoundError, ProcessLookupError):
                        if not os.path.exists(f"/proc/{root_pid}"):
                            break
                        time.sleep(0.01)
                        continue
                    if not comm.startswith("compare-"):
                        time.sleep(min(0.01, interval))
                        continue
                    target = pid, start
                row = next_sample(*target, ticks, allowed, iface, interval)
            except TargetEnded:
                break
            if row is not None:
                handle.write(",".join(map(str, row)) + "\n")
            else:
                incomplete += 1
            time.sleep(interval)
        if incomplete:
            print(f"线程在采样期间退出，已丢弃 {incomplete} 个不完整读数", file=sys.stderr)


if __name__ == "__main__":
    main()
