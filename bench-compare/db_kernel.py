"""采集 PostgreSQL 服务 cgroup 及其可见 Linux 内核资源的累计计数。

CPU 运行和等待来自各允许 CPU 的整机计数。块设备延迟包含同一设备的全部使用者，
io.stat 则按服务 cgroup 记账。TCP 只取数据库进程所在网络命名空间，可能含其他服务。
原始序列记录计数、设备角色及身份；缺项用 None，在相邻样本间按身份和单调性求差。
"""

import math
import os
from pathlib import Path
import re


CPU_TICKS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
DISK_FIELDS = {
    "read_ios": 0, "read_sectors": 2, "read_ms": 3, "write_ios": 4, "write_sectors": 6,
    "write_ms": 7, "inflight": 8, "io_ms": 9, "weighted_io_ms": 10,
    "discard_ios": 11, "discard_sectors": 13, "discard_ms": 14, "flush_ios": 15, "flush_ms": 16,
}
IO_FIELDS = {"read_bytes_s": "rbytes", "write_bytes_s": "wbytes", "read_iops": "rios",
             "write_iops": "wios", "discard_bytes_s": "dbytes", "discard_iops": "dios"}
TCP_FIELDS = {"in_segs_s": "InSegs", "out_segs_s": "OutSegs", "retrans_segs_s": "RetransSegs"}


def read(path):
    try:
        return path.read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None


def number(value):
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        return int(value)
    return None


def inode(path):
    try:
        return path.stat().st_ino
    except OSError:
        return None


def keyed(contents):
    values = {}
    for line in (contents or "").splitlines():
        fields = line.split()
        if len(fields) == 2:
            values[fields[0]] = number(fields[1])
    return values


def cpu_readings(proc, allowed):
    cpus = {str(cpu): {} for cpu in sorted(allowed)}
    stat = read(proc / "stat")
    boot = None
    for line in (stat or "").splitlines():
        if not line.lstrip().startswith(("cpu", "btime")):
            continue
        words = line.split()
        if words and words[0] == "btime" and len(words) == 2:
            boot = number(words[1])
        if len(words) >= 9 and words[0].startswith("cpu") and words[0][3:] in cpus:
            cpus[words[0][3:]].update(zip(CPU_TICKS, map(number, words[1:9]), strict=True))
    sched = (read(proc / "schedstat") or "").splitlines()
    version = next((number(parts[1]) for line in sched if line.lstrip().startswith("version")
                    and len(parts := line.split()) == 2 and parts[0] == "version"), None)
    if version in (15, 16, 17):
        for line in sched:
            if not line.lstrip().startswith("cpu"):
                continue
            words = line.split()
            if len(words) == 10 and words[0].startswith("cpu") and words[0][3:] in cpus:
                cpus[words[0][3:]].update(zip(("run_ns", "wait_ns", "slices"),
                                               map(number, words[7:10]), strict=True))
    return cpus, boot, version


def quota_level(directory):
    data = keyed(read(directory / "cpu.stat"))
    values = {k: data.get(k) for k in ("nr_periods", "nr_throttled", "throttled_usec")}
    values["local_throttled_usec"] = keyed(read(directory / "cpu.stat.local")).get("throttled_usec")
    values["inode"] = inode(directory)
    try:
        quota = (directory / "cpu.max").read_text(encoding="ascii").split()
    except FileNotFoundError:
        # v2 真根没有 cpu.max；非根未启用控制器时也没有该文件。
        state = "absent"
        quota = []
    except (OSError, UnicodeError):
        state = "missing"
        quota = []
    else:
        state = "invalid"
    if len(quota) == 2 and number(quota[1]) and (quota[0] == "max" or number(quota[0])):
        state = "unlimited" if quota[0] == "max" else "limited"
        values.update(quota_usec=number(quota[0]), period_usec=number(quota[1]))
    values["quota_state"] = state
    return values


def pressures(directory):
    data = {}
    if (read(directory / "cgroup.pressure") or "").strip() == "0":
        return data
    for resource in ("cpu", "io"):
        for line in (read(directory / (resource + ".pressure")) or "").splitlines():
            fields = line.split()
            if fields and fields[0] in ("some", "full"):
                data[resource + "_" + fields[0]] = next(
                    (number(item[6:]) for item in fields[1:] if item.startswith("total=")), None)
    return data


def device_id(value):
    return isinstance(value, str) and re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)", value) is not None


def device_identity(sys, key):
    link = sys / "dev" / "block" / key
    diskseq = read(link / "diskseq")
    if diskseq is None and (link / "partition").is_file():
        diskseq = read(link.resolve().parent / "diskseq")
    return inode(link), number((diskseq or "").strip())


def block_readings(directory, proc, sys, devices):
    roles = {}
    for role, identifiers in (devices or {}).items():
        if role not in ("data", "wal"):
            raise ValueError("块设备角色须为 data 或 wal")
        for key in identifiers:
            if not device_id(key):
                raise ValueError("块设备编号须为十进制 MAJOR:MINOR")
            roles.setdefault(key, set()).add(role)
    contents = read(directory / "io.stat")
    ios = {}
    status = "missing" if contents is None else "empty"
    for line in (contents or "").splitlines():
        fields = line.split()
        if not fields:
            continue
        if (not device_id(fields[0]) or fields[0] in ios or len(fields) < 2
                or any("=" not in item for item in fields[1:])):
            status = "invalid"
            break
        record = {}
        for token in fields[1:]:
            name, value = token.split("=", 1)
            if name in IO_FIELDS.values():
                if name in record or number(value) is None:
                    status = "invalid"
                    break
                record[name] = number(value)
        if status == "invalid":
            break
        ios[fields[0]] = record
        status = "ok"
    if status == "invalid":
        ios.clear()
    ids = roles.keys() | ios.keys()
    if not ids:
        return {}, status
    blocks = {}
    for key in sorted(ids):
        ident, sequence = device_identity(sys, key)
        blocks[key] = {"roles": sorted(roles.get(key, ())), "cgroup": ios.get(key),
                       "device_inode": ident, "diskseq": sequence, "disk": {}}
    for line in (read(proc / "diskstats") or "").splitlines():
        fields = line.split()
        if len(fields) >= 14 and (key := fields[0] + ":" + fields[1]) in blocks:
            blocks[key]["disk"] = {name: number(fields[3 + pos]) for name, pos in DISK_FIELDS.items()
                                   if 3 + pos < len(fields)}
    return blocks, status


def net_reading(proc, pids):
    paths = []
    ns = None
    for pid in sorted(pids):
        path = proc / str(pid)
        try:
            ident = (path / "ns/net").stat().st_ino
        except FileNotFoundError:
            if path.exists():
                return {"status": "missing"}
            continue
        except OSError:
            return {"status": "missing"}
        if ns is not None and ns != ident:
            return {"status": "mixed"}
        ns = ident
        paths.append(path)
    for path in paths:
        records = [line.split()[1:] for line in (read(path / "net/snmp") or "").splitlines()
                   if line.startswith("Tcp:")]
        if len(records) == 2 and len(records[0]) == len(records[1]) and inode(path / "ns/net") == ns:
            counters = dict(zip(*records, strict=True))
            values = {k: number(counters.get(k)) for k in TCP_FIELDS.values()}
            return {"status": "ok" if all(v is not None for v in values.values()) else "partial",
                    "inode": ns, **values}
    return {"status": "missing", "inode": ns}


def sample(directory, allowed_cpus, pids, devices=None, *, proc_root=Path("/proc"),
           cgroup_root=Path("/sys/fs/cgroup"), sys_root=Path("/sys")):
    """仅返回脱敏的累计计数与可见层级。服务为第 0 层，上级依次编号。"""
    directory, root = Path(directory).resolve(), Path(cgroup_root).resolve()
    proc, sys = Path(proc_root), Path(sys_root)
    if not directory.is_relative_to(root):
        raise ValueError("服务 cgroup 须在指定可见根目录内")
    allowed = set(allowed_cpus)
    cpus, boot, version = cpu_readings(proc, allowed)
    quota = {}
    current = directory
    while True:
        quota[str(len(quota))] = quota_level(current)
        if current == root:
            break
        current = current.parent
    block, io_status = block_readings(directory, proc, sys, devices)
    tick_hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else None
    return {"boot_time_s": boot, "tick_hz": tick_hz, "schedstat_version": version, "cpus": cpus, "levels": quota,
            "pressure_usec": pressures(directory), "io_stat_status": io_status, "block": block,
            "tcp": net_reading(proc, pids)}


def delta(first, last, key):
    a, b = first.get(key), last.get(key)
    if type(a) is int and type(b) is int and 0 <= a <= b:
        return b - a
    return None


def ratio(scope, metric, numerator, denominator, multiplier=1):
    if numerator is None or denominator is None or (denominator == 0 and numerator != 0):
        return scope, metric, None, None
    return scope, metric, numerator * multiplier, denominator


def same(first, last, key):
    return first.get(key) is not None and first.get(key) == last.get(key)


def capacity(snapshot):
    levels = snapshot.get("levels", {})
    if not levels or not snapshot.get("cpus"):
        return None
    budgets = [len(snapshot["cpus"])]
    for level in levels.values():
        state = level.get("quota_state")
        if state == "limited":
            budgets.append(level["quota_usec"] / level["period_usec"])
        elif state not in ("absent", "unlimited"):
            return None
    return min(budgets)


def check_scopes(snapshot):
    def ordinal(key):
        return isinstance(key, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)", key) is not None

    for field, valid in (("cpus", ordinal), ("levels", ordinal), ("block", device_id)):
        entries = snapshot.get(field)
        if not isinstance(entries, dict) or any(not valid(k) or not isinstance(v, dict) for k, v in entries.items()):
            raise ValueError("内核归档的 CPU、层级或设备编号无效")
    for level in snapshot["levels"].values():
        q, period, state = (level.get(k) for k in ("quota_usec", "period_usec", "quota_state"))
        if (state not in ("unlimited", "limited", "missing", "absent", "invalid")
                or (state in ("limited", "unlimited") and (type(period) is not int or period <= 0))
                or (state == "limited" and (type(q) is not int or q <= 0))
                or (state != "limited" and q is not None)):
            raise ValueError("内核归档的 CPU 配额无效")
    for device in snapshot["block"].values():
        if (not isinstance(device.get("disk"), dict)
                or (device.get("cgroup") is not None and not isinstance(device["cgroup"], dict))):
            raise ValueError("内核归档的设备计数无效")
    if not isinstance(snapshot.get("tcp"), dict) or not isinstance(snapshot.get("pressure_usec"), dict):
        raise ValueError("内核归档的压力或网络计数无效")


def indicators(previous, current, seconds):
    """每项返回分子与分母；缺测或重置均为 None，无完成事件时 0/0。"""
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("相邻内核采样的单调时长必须为正")
    check_scopes(previous)
    check_scopes(current)
    boot = same(previous, current, "boot_time_s")
    for cpu in sorted(previous.get("cpus", {}).keys() | current.get("cpus", {}).keys()):
        scope = "cpu/" + cpu
        a = previous.get("cpus", {}).get(cpu, {}) if boot else {}
        b = current.get("cpus", {}).get(cpu, {})
        ticks = {key: delta(a, b, key) for key in CPU_TICKS}
        total = sum(ticks.values()) if None not in ticks.values() else None
        for name, fields in (("busy", ("user", "nice", "system", "irq", "softirq")),
                             ("user", ("user", "nice")), *((k, (k,)) for k in CPU_TICKS[2:] if k != "idle")):
            n = sum(ticks[k] for k in fields) if total is not None else None
            yield ratio(scope, name + "_pct", n, total, 100)
        run, wait, slices = (delta(a, b, k) if same(previous, current, "schedstat_version") else None
                             for k in ("run_ns", "wait_ns", "slices"))
        yield ratio(scope, "sched_run_cores", run, seconds * 1e9)
        yield ratio(scope, "runqueue_wait_tasks", wait, seconds * 1e9)
        yield ratio(scope, "runqueue_wait_ms_per_slice", wait, slices, 1e-6)
        yield ratio(scope, "timeslices_s", slices, seconds)

    levels_a, levels_b = previous.get("levels", {}), current.get("levels", {})
    stable_service = boot and same(levels_a.get("0", {}), levels_b.get("0", {}), "inode")
    stable_budget = (boot and levels_a.keys() == levels_b.keys()
                     and previous.get("cpus", {}).keys() == current.get("cpus", {}).keys())
    for key in sorted(levels_a.keys() | levels_b.keys()):
        a, b = levels_a.get(key, {}), levels_b.get(key, {})
        scope = "service" if key == "0" else "ancestor/" + key
        stable = boot and same(a, b, "inode")
        config = stable and all(a.get(k) == b.get(k) for k in ("quota_state", "quota_usec", "period_usec"))
        stable_budget = stable_budget and config
        q = b.get("quota_usec")
        limited = config and q is not None and b.get("period_usec", 0) > 0
        yield ratio(scope, "quota_cores", seconds * q / b["period_usec"] if limited else None, seconds)
        old = a if stable else {}
        yield ratio(scope, "throttled_period_pct", delta(old, b, "nr_throttled"), delta(old, b, "nr_periods"), 100)
        for k, name in (("throttled_usec", "throttled_ms_s"), ("local_throttled_usec", "local_throttled_ms_s")):
            yield ratio(scope, name, delta(old, b, k), seconds * 1000)
    cap = capacity(current) if stable_budget else None
    yield ratio("service", "visible_capacity_cores", None if cap is None else cap * seconds, seconds)
    for key in ("cpu_some", "cpu_full", "io_some", "io_full"):
        old = previous.get("pressure_usec", {}) if stable_service else {}
        yield ratio("service", key + "_pct", delta(old, current.get("pressure_usec", {}), key), seconds * 1e6, 100)

    blocks_a, blocks_b = previous.get("block", {}), current.get("block", {})
    # 已打开但为空的 io.stat 可与不可读区分；0 个记账设备不能推论整个磁盘空闲。
    visible = (stable_service and previous.get("io_stat_status") in ("empty", "ok")
               and current.get("io_stat_status") in ("empty", "ok"))
    count_a, count_b = (sum(row.get("cgroup") is not None for row in blocks.values())
                        for blocks in (blocks_a, blocks_b))
    count = count_b * seconds if visible and count_a == count_b else None
    yield ratio("service", "io_stat_devices", count, seconds)
    for key in sorted(blocks_a.keys() | blocks_b.keys()):
        a, b = blocks_a.get(key, {}), blocks_b.get(key, {})
        # 部分虚拟块设备不公开 diskseq；可见 sysfs 对象的 inode 仍可辨认替换。
        stable_disk = boot and same(a, b, "device_inode") and a.get("diskseq") == b.get("diskseq")
        same_device = a.get("diskseq") == b.get("diskseq") and a.get("device_inode") == b.get("device_inode")
        old = (a.get("cgroup") or {}) if stable_service and same_device else {}
        for name, field in IO_FIELDS.items():
            yield ratio("cgroup-io/" + key, name, delta(old, b.get("cgroup") or {}, field), seconds)
        old = a.get("disk", {}) if stable_disk else {}
        disk = b.get("disk", {})
        scope = "device/" + key
        for name in ("read", "write", "discard", "flush"):
            ops = delta(old, disk, name + "_ios")
            yield ratio(scope, name + "_iops", ops, seconds)
            yield ratio(scope, name + "_await_ms", delta(old, disk, name + "_ms"), ops)
            if name != "flush":
                yield ratio(scope, name + "_bytes_s", delta(old, disk, name + "_sectors"), seconds, 512)
        yield ratio(scope, "busy_pct", delta(old, disk, "io_ms"), seconds * 1000, 100)
        yield ratio(scope, "avg_queue_depth", delta(old, disk, "weighted_io_ms"), seconds * 1000)

    a, b = previous.get("tcp", {}), current.get("tcp", {})
    old = a if boot and same(a, b, "inode") else {}
    for name, key in TCP_FIELDS.items():
        yield ratio("netns", name, delta(old, b, key), seconds)
