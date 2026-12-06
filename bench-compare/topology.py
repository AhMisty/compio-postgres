#!/usr/bin/env python3
"""从 Linux 提供的拓扑、进程亲和性和内核路由中选择压测资源。"""

import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


def cpu_list(spec):
    cpus = set()
    for item in spec.split(","):
        first, sep, last = item.partition("-")
        begin, end = int(first), int(last if sep else first)
        if begin < 0 or end < begin:
            raise ValueError("CPU 列表非法")
        cpus.update(range(begin, end + 1))
    return cpus


def _thread_siblings(cpu):
    path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
    return cpu_list(path.read_text().strip())


def parse_unix_socket_path(raw):
    """解析 PostgreSQL 标准 Unix 域套接字完整路径（`.s.PGSQL.<port>`）为 `(目录, 端口)`。"""
    if not raw or not raw.startswith("/"):
        raise ValueError("CPG_UNIX_PATH 须为绝对路径")
    directory, _, name = raw.rpartition("/")
    if not name:
        raise ValueError("CPG_UNIX_PATH 须指向套接字文件而非目录")
    socket_dir = directory or "/"
    if not name.startswith(".s.PGSQL."):
        raise ValueError("CPG_UNIX_PATH 须使用 PostgreSQL 标准套接字名 .s.PGSQL.<port>")
    port_text = name.removeprefix(".s.PGSQL.")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("Unix 域套接字端口超出范围")
    return socket_dir, port


def validate_unix_socket(raw):
    """校验 Unix 域套接字文件真实存在且为套接字节点。"""
    socket_dir, port = parse_unix_socket_path(raw)
    info = os.stat(raw)
    if not stat.S_ISSOCK(info.st_mode):
        raise ValueError("CPG_UNIX_PATH 目标不是 Unix 域套接字")
    return socket_dir, port


def sibling_pair(requested, allowed=None, siblings_fn=_thread_siblings):
    if allowed is None:
        allowed = os.sched_getaffinity(0)
    candidates = allowed if requested == "auto" else cpu_list(requested)
    for cpu in sorted(candidates):
        pair = siblings_fn(cpu)
        if len(pair) == 2 and pair <= allowed and (requested == "auto" or candidates == pair):
            if not allowed - pair:
                raise ValueError("缺少供采样器使用的独立 CPU")
            return ",".join(str(i) for i in sorted(pair))
    raise ValueError("未找到一对可用的 SMT 兄弟核")


def same_host_plan(requested_client, db_cpus_spec, allowed=None, siblings_fn=_thread_siblings):
    """核验同机 Unix 域套接字压测的三方物理核隔离：客户端 SMT 兄弟对、独立监控核与数据库核心严格互不重叠。"""
    if allowed is None:
        allowed = os.sched_getaffinity(0)
    db_cpus = cpu_list(db_cpus_spec)
    if not db_cpus:
        raise ValueError("同机 Unix 压测必须显式指定数据库 CPU 列表")
    db_physical = set()
    for cpu in db_cpus:
        db_physical.update(siblings_fn(cpu))
    non_db = allowed - db_physical
    if not non_db:
        raise ValueError("未为客户端与监控预留独立物理核心")
    client_pair_text = sibling_pair(requested_client, allowed=non_db, siblings_fn=siblings_fn)
    client_cpus = cpu_list(client_pair_text)
    if not client_cpus.isdisjoint(db_physical):
        raise ValueError("客户端核心与数据库核心（含超线程兄弟核）重叠")
    if len(db_cpus) < len(client_cpus) * 2:
        raise ValueError("同机压测数据库核心数不足客户端的 2 倍，易导致数据库先于客户端饱和")
    monitor_pool = non_db - client_cpus
    if not monitor_pool:
        raise ValueError("缺少独立于客户端与数据库的监控核心")
    return client_pair_text, min(monitor_pool)


def select_monitor_cpu(*excluded_specs, allowed=None, siblings_fn=_thread_siblings):
    """选择严格避开排除 CPU 及其 SMT 兄弟核（sysfs 拓扑可读时）的独立监控逻辑核。"""
    if allowed is None:
        allowed = os.sched_getaffinity(0)
    excluded = set()
    for spec in excluded_specs:
        if spec:
            excluded |= cpu_list(spec)
    expanded = set(excluded)
    for cpu in excluded:
        if siblings_fn is _thread_siblings:
            if Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list").is_file():
                expanded |= _thread_siblings(cpu)
        else:
            expanded |= siblings_fn(cpu)
    outside = allowed - expanded
    if not outside:
        raise ValueError("缺少独立物理核心供监控进程使用")
    return min(outside)


def private_interface():
    try:
        address = ipaddress.IPv4Address(os.environ["CPG_HOST"])
    except (KeyError, ValueError):
        raise ValueError("CPG_HOST 需为数据库机的内网 IPv4 地址") from None
    private = [ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if not any(address in block for block in private):
        raise ValueError("数据库地址须落在 RFC 1918 网段")
    route = subprocess.run(["ip", "-j", "route", "get", str(address)],
                           capture_output=True, check=False)
    if route.returncode:
        raise ValueError("数据库路由查询失败")
    entries = json.loads(route.stdout)
    if len(entries) != 1 or entries[0].get("type") == "local" or entries[0].get("dev") == "lo":
        raise ValueError("数据库与客户端必须使用分离的主机")
    source = ipaddress.ip_address(entries[0]["prefsrc"])
    if not any(source in block for block in private):
        raise ValueError("数据库路由未选择内网源地址")
    return entries[0]["dev"]


if __name__ == "__main__":
    if not sys.argv[1:] or sys.argv[1] in ("-h", "--help"):
        print(
            "用法：python3 topology.py [--interface | --parse-unix [路径] | --unix-socket [路径] | --same-host <auto|CPU0,CPU1> <DB_CPUS> | --monitor <CPU列表> [排除CPU列表] | <auto|CPU0,CPU1>]"
        )
        sys.exit(0)
    try:
        if sys.argv[1] == "--interface":
            print(private_interface())
        elif sys.argv[1] == "--parse-unix":
            target = sys.argv[2] if len(sys.argv) > 2 else os.environ["CPG_UNIX_PATH"]
            socket_dir, port = parse_unix_socket_path(target)
            # 先输出纯数字端口再输出目录，避免目录路径含空格时被 shell read 拆断端口字段。
            print(port, socket_dir)
        elif sys.argv[1] == "--unix-socket":
            target = sys.argv[2] if len(sys.argv) > 2 else os.environ["CPG_UNIX_PATH"]
            socket_dir, port = validate_unix_socket(target)
            print(port, socket_dir)
        elif sys.argv[1] == "--same-host":
            client_cpus, monitor_cpu = same_host_plan(sys.argv[2], sys.argv[3])
            print(client_cpus, monitor_cpu)
        elif sys.argv[1] == "--monitor":
            extra = sys.argv[3] if len(sys.argv) > 3 else ""
            print("taskset -c", select_monitor_cpu(sys.argv[2], extra))
        else:
            print(sibling_pair(sys.argv[1]))
    except (OSError, ValueError, KeyError, IndexError) as error:
        sys.exit(f"拓扑或路由核验失败（{type(error).__name__}）")
