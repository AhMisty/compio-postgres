#!/usr/bin/env python3
"""记录 Linux 客户端网络命名空间内的 TCP 计数，不采集连接地址或端口明细。"""

from datetime import datetime, timezone
from pathlib import Path
import sys


# tcp(7) 的 SNMP 计数与 Linux TCP 扩展计数按内核给出的列名选择。
COUNTERS = {
    "Tcp": ("ActiveOpens", "PassiveOpens", "AttemptFails", "EstabResets", "CurrEstab", "InSegs",
            "OutSegs", "RetransSegs", "InErrs", "OutRsts"),
    "TcpExt": ("TW", "TWRecycled", "TWKilled", "TCPTimeouts", "TCPSynRetrans", "TCPAbortOnTimeout"),
}


def read_lines(path):
    try:
        return path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError):
        return []


def capture(proc=Path("/proc")):
    lines = [datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")]
    missing = []
    tcp = next((line.split()[1:] for line in read_lines(proc / "net/sockstat") if line.startswith("TCP:")), [])
    if len(tcp) % 2 == 0:
        states = dict(zip(tcp[::2], tcp[1::2]))
    else:
        states = {}
    keys = ("inuse", "orphan", "tw", "alloc", "mem")
    counts = [f"{key} {states[key]}" for key in keys if states.get(key, "").isascii() and states.get(key, "").isdecimal()]
    lines.append("TCP: " + (" ".join(counts) if counts else "unavailable"))
    missing.extend("sockstat." + key for key in keys if not (states.get(key, "").isascii() and states.get(key, "").isdecimal()))
    for name, filename in (("Tcp", "net/snmp"), ("TcpExt", "net/netstat")):
        data = [line.split()[1:] for line in read_lines(proc / filename) if line.startswith(name + ":")]
        record = dict(zip(*data)) if len(data) == 2 and len(data[0]) == len(data[1]) else {}
        selected = [key for key in COUNTERS[name] if record.get(key, "").isascii() and record.get(key, "").isdecimal()]
        if selected:
            lines.extend((name + ": " + " ".join(selected), name + ": " + " ".join(record[key] for key in selected)))
        else:
            lines.append(name + ": unavailable")
        missing.extend(name + "." + key for key in COUNTERS[name] if key not in selected)
    limits = " ".join(read_lines(proc / "sys/net/ipv4/ip_local_port_range")).split()
    if len(limits) == 2 and all(v.isascii() and v.isdecimal() for v in limits) and 0 < int(limits[0]) <= int(limits[1]) <= 65535:
        lines.append("ip_local_port_range: " + " ".join(limits))
    else:
        missing.append("ip_local_port_range")
        lines.append("ip_local_port_range: unavailable")
    status = "ok" if not missing else "missing:" + ",".join(missing)
    return "\n".join([*lines, "status: " + status]) + "\n", status


if __name__ == "__main__":
    if sys.argv[1:] in (["-h"], ["--help"]):
        print("用法：python3 tcp_snapshot.py（输出当前 Linux 网络命名空间的 TCP 计数快照）")
        sys.exit(0)
    sys.stdout.write(capture()[0])
