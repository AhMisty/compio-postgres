#!/usr/bin/env python3
"""数据库侧采样器：在数据库机上按固定间隔记录 PostgreSQL 资源占用。

用法：python3 db_monitor.py <输出 CSV> [间隔毫秒，默认 200] [--pss] [--bottlenecks] [--data-device M:m] [--wal-device M:m] [--samples N]

每行记录 Unix 毫秒时间戳、PostgreSQL 服务 cgroup 的累计 CPU 微秒与当前 cgroup 内存、
后端进程数、数据库网卡的收发字节、1 分钟负载。客户端测量窗口由 `run-matrix.sh`
记录，汇总阶段按时间戳对齐后取差值。

CPU 和内存取自独立的 PostgreSQL 服务 cgroup v2。memory.current
包含页缓存、匿名内存等，按 cgroup 总内存报告。需通过 CPG_INTERFACE 指定数据库内网网卡。
"""

import argparse
from contextlib import ExitStack
import csv
import gzip
import os
from pathlib import Path
import signal
import time

import db_bottlenecks
import db_kernel
import db_postgres

from summarize import DB_HEADER
from topology import cpu_list, sibling_pair


def read_text(path: str | Path) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def net_bytes(interface: str) -> tuple[int, int]:
    if interface == "unix":
        return 0, 0
    for line in read_text("/proc/net/dev").splitlines()[2:]:
        name, _, rest = line.partition(":")
        if name.strip() != interface:
            continue
        fields = rest.split()
        if len(fields) > 8:
            return int(fields[0]), int(fields[8])
    raise SystemExit("数据库内网接口计数不可用")


def cgroup_directory() -> Path:
    """显式选择独立服务组，或从本机 PostgreSQL 进程发现唯一的目标组。"""
    requested = os.environ.get("CPG_DB_CGROUP")
    if requested:
        groups = {requested}
    else:
        groups = set()
        for proc in Path("/proc").iterdir():
            if proc.name.isdigit() and read_text(proc / "comm").strip() == "postgres":
                for line in read_text(proc / "cgroup").splitlines():
                    if line.startswith("0::"):
                        groups.add(line[3:])
    if len(groups) != 1:
        raise SystemExit("请通过 CPG_DB_CGROUP 指定唯一的 PostgreSQL 服务 cgroup")
    root = Path("/sys/fs/cgroup")
    directory = (root / groups.pop().lstrip("/")).resolve()
    if (not directory.is_relative_to(root) or directory == root
            or not (directory / "cgroup.controllers").is_file()):
        raise SystemExit("数据库监控需要独立的非根 cgroup v2 服务目录")
    if os.getpid() in members(directory):
        raise SystemExit("请在所测 PostgreSQL cgroup 之外启动采样器")
    return directory


def members(directory: Path) -> set[int]:
    # cpu.stat 和 memory.current 包含子组，此处使用相同的成员范围。
    files = [directory / "cgroup.procs", *directory.glob("**/*/cgroup.procs")]
    pids = set()
    for file in files:
        try:
            pids.update(int(pid) for pid in file.read_text().split())
        except FileNotFoundError:
            if file.parent == directory:
                raise
    return pids


def cpu_capacity(directory, pids, root=Path("/sys/fs/cgroup"), affinity=None):
    """进程亲和集受 cpuset 和各级 cgroup 配额共同约束。"""
    if affinity is None:
        affinity = os.sched_getaffinity
    try:
        cpuset = cpu_list((directory / "cpuset.cpus.effective").read_text().strip())
    except FileNotFoundError:
        cpuset = None
    allowed = set()
    for pid in pids:
        try:
            allowed.update(affinity(pid))
        except ProcessLookupError:
            continue
        # 最终预算使用各进程亲和集的并集与服务 cpuset 的交集。
        # 并集已覆盖整个 cpuset 时，再读其他成员无法改变结果。
        if cpuset is not None and cpuset <= allowed:
            break
    if cpuset is not None:
        allowed &= cpuset
    budget = float(len(allowed))
    current = directory
    while current.is_relative_to(root):
        quota_file = current / "cpu.max"
        if quota_file.exists():
            quota, period = quota_file.read_text().split()
            if quota != "max":
                budget = min(budget, int(quota) / int(period))
        if current == root:
            break
        current = current.parent
    if not allowed or budget <= 0:
        raise ValueError("PostgreSQL 进程亲和集或 CPU 配额为空")
    return allowed, budget


def _effective_host_cpus(
    fallback: set[int],
    database_cpus: set[int] = frozenset(),
    siblings: set[int] = frozenset(),
) -> set[int]:
    """在采样器已预绑核或处于独立监控切片时，按全局容器 cpuset 与在线 CPU 顺序回查宿主机可用核心池。"""
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                rel = line[3:].lstrip("/")
                text = (Path("/sys/fs/cgroup") / rel / "cpuset.cpus.effective").read_text().strip()
                if text:
                    pool = cpu_list(text)
                    if set(database_cpus) <= pool and len(pool - set(siblings)) >= 3:
                        return pool
                break
    except (OSError, ValueError):
        pass
    try:
        text = Path("/sys/devices/system/cpu/online").read_text().strip()
        if text:
            return cpu_list(text)
    except (OSError, ValueError):
        pass
    return fallback


def pin_sampler(database_cpus):
    siblings = set()
    excluded = set(database_cpus)
    for cpu in database_cpus:
        topology_path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
        siblings.update(cpu_list(topology_path.read_text().strip()))
    current_affinity = os.sched_getaffinity(0)
    client_spec = os.environ.get("CLIENT_CPUS", "").strip()
    if client_spec and client_spec != "auto":
        excluded.update(cpu_list(client_spec))
    elif (
        client_spec == "auto"
        or os.environ.get("CPG_UNIX_PATH", "").strip()
        or os.environ.get("CPG_INTERFACE", "").strip() == "unix"
    ):
        non_db = current_affinity - siblings
        if len(non_db) < 3:
            non_db = _effective_host_cpus(current_affinity, set(database_cpus), siblings) - siblings
        if non_db:
            excluded.update(cpu_list(sibling_pair("auto", allowed=non_db)))
    for cpu in excluded:
        topology_path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
        siblings.update(cpu_list(topology_path.read_text().strip()))
    spare = current_affinity - siblings
    if not spare:
        raise SystemExit("请为数据库采样器留出独立物理核心")
    os.sched_setaffinity(0, {min(spare)})


def resident_memory(directory: Path, pids: set[int], proportional: bool,
                    proc_root: Path = Path("/proc")) -> tuple[int | None, int | None]:
    """成员集合变化或读数不完整时整行驻留计数留空。"""
    if not pids:
        return None, None
    rss_total = pss_total = 0
    source = "smaps_rollup" if proportional else "status"
    rss_key = "Rss:" if proportional else "VmRSS:"
    required = (rss_key, "Pss:") if proportional else (rss_key,)
    for pid in pids:
        values = {}
        try:
            with (proc_root / str(pid) / source).open() as handle:
                for line in handle:
                    if not line.lstrip().startswith(required):
                        continue
                    fields = line.split()
                    if len(fields) == 3 and fields[0] in required and fields[2] == "kB":
                        values[fields[0]] = int(fields[1])
                        if len(values) == len(required):
                            break
            rss_total += values[rss_key]
            if proportional:
                pss_total += values["Pss:"]
        except (OSError, ValueError, KeyError):
            return None, None
    if members(directory) != pids:
        return None, None
    return rss_total, pss_total if proportional else None


def cgroup_cpu_usec(directory: Path) -> tuple[int, int, int] | None:
    usage = user = system = None
    for line in read_text(f"{directory}/cpu.stat").splitlines():
        key, _, value = line.partition(" ")
        try:
            num = int(value)
        except ValueError:
            continue
        if key == "usage_usec":
            usage = num
        elif key == "user_usec":
            user = num
        elif key == "system_usec":
            system = num
    if usage is None or user is None or system is None:
        return None
    return usage, user, system


def cgroup_memory_kib(directory: Path) -> int | None:
    try:
        return int(read_text(f"{directory}/memory.current").strip()) // 1024
    except ValueError:
        return None


def host_wait_softirq_jiffies() -> tuple[int, int]:
    try:
        with open("/proc/stat", encoding="ascii") as source:
            fields = source.readline().split()
    except OSError:
        raise SystemExit("数据库整机 CPU 计数不可用") from None
    if len(fields) < 8 or fields[0] != "cpu":
        raise SystemExit("数据库整机 CPU 计数不可用")
    return int(fields[5]), int(fields[7])


def device_number(value):
    if not db_kernel.device_id(value):
        raise argparse.ArgumentTypeError("块设备请使用十进制 MAJOR:MINOR")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description="采样 PostgreSQL 服务的 CPU、内存及内网接口")
    parser.add_argument("output", type=Path, help="数据库时序 CSV 输出路径")
    parser.add_argument("interval_ms", nargs="?", type=int, default=200, help="采样间隔（毫秒，默认 200）")
    parser.add_argument("--pss", action="store_true", help="配对诊断轮额外读取进程 smaps_rollup")
    parser.add_argument("--bottlenecks", action="store_true", help="附加内核和 PostgreSQL 瓶颈采样时序")
    for role in ("data", "wal"):
        parser.add_argument(f"--{role}-device", action="append", type=device_number, default=[],
                            metavar="MAJOR:MINOR", help="标注设备用途，可重复指定")
    parser.add_argument("--samples", type=int, help="在指定样本数后结束")
    args = parser.parse_args()
    if args.samples is not None and args.samples < 1:
        parser.error("样本数须为正数")
    if (args.data_device or args.wal_device) and not args.bottlenecks:
        parser.error("设备角色标注需要启用 --bottlenecks")
    if args.interval_ms <= 0:
        parser.error("间隔必须为正数")
    period = args.interval_ms * 1_000_000
    interface = os.environ.get("CPG_INTERFACE", "")
    if interface != "unix" and (not interface or interface not in os.listdir("/sys/class/net") or interface == "lo"):
        raise SystemExit("请指定数据库内网接口 CPG_INTERFACE（同机 Unix 域套接字设为 unix）")
    directory = cgroup_directory()
    initial_pids = members(directory)
    if not any(read_text(f"/proc/{pid}/comm").strip() == "postgres" for pid in initial_pids):
        raise SystemExit("所选 cgroup 没有 PostgreSQL 进程")
    initial_cpus, budget = cpu_capacity(directory, initial_pids)
    pin_sampler(initial_cpus)
    cpu_mask = format(sum(1 << cpu for cpu in initial_cpus), "x")
    devices = {"data": sorted(set(args.data_device)), "wal": sorted(set(args.wal_device))}
    clk_tck = max(1, int(os.sysconf("SC_CLK_TCK"))) if hasattr(os, "sysconf") else 100
    profile = {"format": db_bottlenecks.FORMAT, "period_ms": args.interval_ms, "cpu_mask_hex": cpu_mask,
               "clk_tck": clk_tck, "pss": args.pss, "devices": devices}
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, stop)
    with ExitStack() as stack:
        sidecar = None
        extra = []
        if args.bottlenecks:
            if args.output.exists():
                parser.error("基础时序输出文件已存在")
            sidecar = stack.enter_context(gzip.open(db_bottlenecks.archive_path(args.output), "xt",
                                                     compresslevel=1, encoding="ascii"))
            pg = stack.enter_context(db_postgres.PostgresSampler())
            db_bottlenecks.record(sidecar, profile)
            extra.append(db_bottlenecks.profile_id(profile))
        handle = stack.enter_context(args.output.open("x", buffering=1, newline="", encoding="utf-8"))
        writer = csv.writer(handle)
        writer.writerow([*DB_HEADER, *([db_bottlenecks.PROFILE_COLUMN] if sidecar else [])])
        origin = time.monotonic_ns()
        tick = count = 0
        while not stopping:
            pids = members(directory)
            if cpu_capacity(directory, pids) != (initial_cpus, budget):
                raise SystemExit("数据库 CPU 亲和集或有效配额已变动，本次采样中止")
            cpu_info = cgroup_cpu_usec(directory)
            memory_kib = cgroup_memory_kib(directory)
            if cpu_info is None or memory_kib is None:
                raise SystemExit("PostgreSQL cgroup 计数不可用")
            cpu_usec, user_usec, sys_usec = cpu_info
            rss_kib, pss_kib = resident_memory(directory, pids, args.pss)
            rx, tx = net_bytes(interface)
            load_parts = read_text("/proc/loadavg").split()
            load1 = load_parts[0] if load_parts else "0.00"
            h_iowait, h_softirq = host_wait_softirq_jiffies()
            unix_ms, monotonic = time.time_ns() // 1_000_000, time.monotonic_ns()
            # 已错过的采样时隙归在实测锚点之前，不把较长的空档算成一个连续区间。
            tick = max(tick, (monotonic - origin) // period)
            if sidecar:
                db_bottlenecks.capture(sidecar, pg, directory, initial_cpus, pids, devices, tick, unix_ms,
                                       monotonic, lambda pid: pid in members(directory))
            writer.writerow([
                unix_ms, monotonic, cpu_usec, user_usec, sys_usec,
                memory_kib, len(pids), rx, tx, load1, h_iowait, h_softirq, rss_kib, pss_kib, budget, cpu_mask, *extra,
            ])
            count += 1
            if stopping or count == args.samples:
                break
            now = time.monotonic_ns()
            tick = max(tick + 1, (now - origin + period - 1) // period)
            deadline = origin + tick * period
            while not stopping and (remaining := deadline - time.monotonic_ns()) > 0:
                time.sleep(min(remaining / 1e9, 1.0))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit(f"数据库采样失败：{exc}") from None
