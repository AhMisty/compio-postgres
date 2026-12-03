#!/usr/bin/env python3
"""为单个 Linux cgroup v2 的配对诊断轮采集计数时序。"""

import argparse
import concurrent.futures
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
from uuid import UUID

import db_postgres

CGROUP_ROOT = Path("/sys/fs/cgroup")
EVENTS = {
    "syscalls": "raw_syscalls:sys_enter",
    "switches": "context-switches",
    "migrations": "cpu-migrations",
}


def leaf_group(name, root=CGROUP_ROOT):
    directory = (root / name.lstrip("/")).resolve(strict=True)
    if (directory == root or not directory.is_relative_to(root)
            or not (directory / "cgroup.controllers").is_file()
            or any(child.is_dir() for child in directory.iterdir())):
        raise ValueError("请指定已创建的专用 cgroup v2 叶子组")
    return directory


def scope_id(group):
    boot = UUID(Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip())
    return hashlib.sha256(f"{boot.hex}:{group.stat().st_ino}".encode("ascii")).hexdigest()


def database_identity(group, os_user, proc=Path("/proc")):
    command = ("runuser", "-u", os_user, "--", "psql") if os_user else ("psql",)
    with db_postgres.PostgresSampler(command=command) as pg:
        target = pg.sample().get("pg_target_id")
        if not pg.is_local or type(pg.backend_pid) is not int or not re.fullmatch(r"[a-f0-9]{64}", target or ""):
            raise ValueError("数据库探针无法核实本机 PostgreSQL 目标，请检查套接字、端口、库名和本地观察身份")
        fields = (proc / str(pg.backend_pid) / "status").read_text().splitlines()
        postmaster = next((line.split()[1] for line in fields if line.startswith("PPid:")), None)
        pids = (group / "cgroup.procs").read_text().split()
        if postmaster not in pids or str(pg.backend_pid) not in pids:
            raise ValueError("数据库探针的叶子组与业务实例的 postmaster 或本地后端不符")
        return target


def perf_sample(line):
    try:
        row = json.loads(line.strip().strip(","))
        interval = float(row["interval"])
        count = float(row["counter-value"])
        running = float(row["pcnt-running"])
        if not all(map(math.isfinite, (interval, count, running))) or interval < 0 or count < 0 or not 0 < running <= 100:
            return None
        return interval, row["counter-value"], running
    except (TypeError, ValueError, KeyError):
        return None


def allocation_program(libc, group_id, interval, duration):
    # 使用 cgroup inode 与固定符号，只汇总 size_t 实参；不读取用户内存或调用栈。
    probes = {"malloc": "arg0", "calloc": "arg0 * arg1", "realloc": "arg1"}
    parts = ['BEGIN { @allocation["calls"] = sum(0); @allocation["bytes"] = sum(0); }']
    for name, size in probes.items():
        parts.append(f'uprobe:{libc}:{name} /cgroup == {group_id}/ '
                     f'{{ @allocation["calls"] = sum(1); @allocation["bytes"] = sum((uint64)({size})); }}')
    parts.append(f'interval:ms:{interval} {{ print(@allocation); }}')
    parts.append(f'interval:s:{duration} {{ exit(); }}')
    parts.append('END { clear(@allocation); }')
    return "\n".join(parts)


def allocation_sample(line):
    try:
        row = json.loads(line)
        if row["type"] == "map":
            values = row["data"]["@allocation"]
            calls, size = values["calls"], values["bytes"]
            if type(calls) is int and type(size) is int and min(calls, size) >= 0:
                return calls, size
    except (TypeError, ValueError, KeyError):
        pass
    return None


def unparsed_sample(line, libc):
    candidate = line.lstrip().lstrip(",").lstrip()
    if not candidate.startswith("{"):
        return False
    if not libc:
        return True
    try:
        record = json.loads(candidate)
    except ValueError:
        return True
    return isinstance(record, dict) and record.get("type") in ("map", "lost_events")


def timestamp(target, prefix):
    target[prefix + "_unix_ms"] = time.time_ns() // 1_000_000
    target[prefix + "_monotonic_ns"] = time.monotonic_ns()


class StopRequest:
    """信号处理器只登记原因，主循环在登记好所有已派生子进程后进行回收。"""

    def __init__(self):
        self.reason = None
        self.timing = {}

    def request(self, reason):
        if self.reason is None:
            self.reason = reason
            timestamp(self.timing, "stop_requested")

    def signal(self, signum, frame):
        self.request(signal.Signals(signum).name)


def consume(process, name, file, stats):
    with file.open("x", newline="", buffering=1, encoding="utf-8") as handle:
        writer = csv.writer(handle)
        alloc = name == "libc"
        columns = (["entry_count_total", "requested_bytes_total"] if alloc
                   else ["perf_interval_end_seconds", "count_in_interval", "running_percent"])
        writer.writerow(["received_unix_ms", "received_monotonic_ns", *columns])
        for line in process.stdout:
            sample = allocation_sample(line) if alloc else perf_sample(line)
            if sample is not None:
                wall, mono = time.time_ns() // 1_000_000, time.monotonic_ns()
                writer.writerow([wall, mono, *sample])
                if not stats["samples"]:
                    stats.update(first_received_unix_ms=wall, first_received_monotonic_ns=mono)
                stats.update(last_received_unix_ms=wall, last_received_monotonic_ns=mono)
                stats["samples"] += 1
                if alloc and sample[0] > 0:
                    stats["observed_calls"] = True
            elif any(marker in line.lower() for marker in ("permission", "access denied", "not permitted")):
                stats["reason"] = "permission_denied"
            elif any(marker in line.lower() for marker in ("tracefs", "debugfs", "tracepoint not found")):
                stats["reason"] = stats["reason"] or "tracepoint_unavailable"
            elif "not available for your kernel" in line or "failed to find BTF" in line:
                stats["reason"] = stats["reason"] or "kernel_feature_unavailable"
            elif "ERROR:" in line:
                stats["reason"] = stats["reason"] or "probe_error"
            if sample is None and unparsed_sample(line, alloc):
                stats["invalid_samples"] += 1


def signal_group(proc, signum):
    try:
        os.killpg(proc.pid, signum)
    except ProcessLookupError:
        pass


def finish(children, readers, stop):
    active = [(proc, task, stats) for proc, task, stats in children.values() if "exit_code" not in stats]
    for proc, _, stats in active:
        stats["termination"] = stop.reason or "cleanup"
        signal_group(proc, signal.SIGTERM)
    deadline = time.monotonic() + 3
    for proc, task, stats in active:
        # 先让读取线程消费管道尾部。即使工具先于同组子进程退出，也等待 EOF 后才释放组长 PID。
        if task is not None:
            _, pending = concurrent.futures.wait([task], timeout=max(0, deadline-time.monotonic()))
            if pending:
                signal_group(proc, signal.SIGKILL)
        try:
            stats["exit_code"] = proc.wait(timeout=max(0, deadline-time.monotonic()))
        except subprocess.TimeoutExpired:
            signal_group(proc, signal.SIGKILL)
            stats["exit_code"] = proc.wait()
        timestamp(stats, "exit_observed")
    readers.shutdown(wait=True)
    for proc, task, stats in children.values():
        if task is None or task.exception() is not None:
            stats["status"] = "reader_failed"
            stats["reason"] = "reader_error"
        proc.stdout.close()


def collect(args, group, stop):
    if args.seconds <= 0 or not 100 <= args.interval_ms < args.seconds * 1000:
        raise ValueError("采样间隔须至少 100 毫秒且短于诊断轮")
    relative = group.relative_to(CGROUP_ROOT).as_posix()
    if f"0::/{relative}" in Path("/proc/self/cgroup").read_text().splitlines():
        raise ValueError("请在被测 cgroup 之外启动采样器")
    pids = (group / "cgroup.procs").read_text().split()
    names = set()
    for pid in pids:
        try:
            names.add((Path("/proc") / pid / "comm").read_text().strip())
        except FileNotFoundError:
            continue
    if args.role == "database" and "postgres" not in names:
        raise ValueError("所选数据库 cgroup 没有 PostgreSQL 进程")
    if args.role == "client" and any(not name.startswith("compare-") for name in names):
        raise ValueError("所选客户端 cgroup 含有其他进程")
    scope = scope_id(group)
    target = database_identity(group, args.db_os_user) if args.role == "database" else None
    commands = {
        name: ["perf", "stat", "-a", "-j", "-I", str(args.interval_ms), "-e", event,
               "-G", relative, "--log-fd", "1", "--", "sleep", str(args.seconds)]
        for name, event in EVENTS.items()
    }
    probes = {}
    if args.libc:
        libc = args.libc.resolve()
        if not libc.is_file() or not re.fullmatch(r"[/a-zA-Z0-9_.+-]+", str(libc)):
            probes["libc"] = {"status": "unavailable_library"}
        else:
            program = allocation_program(libc, group.stat().st_ino, args.interval_ms, args.seconds)
            commands["libc"] = ["bpftrace", "-q", "-f", "json", "-B", "line", "-e", program]

    args.output.mkdir()
    report = {"role": args.role, "interval_ms": args.interval_ms, "requested_seconds": args.seconds,
              "probes": probes}
    timestamp(report, "started")
    report["kernel"] = os.uname().release
    report["cgroup_inode"] = group.stat().st_ino
    report["scope_sha256"] = scope
    if target is not None:
        report["db_observation_target"] = target
    report["tool_versions"] = {}
    if not args.libc:
        probes["libc"] = {"status": "not_requested"}
    children = {}
    readers = concurrent.futures.ThreadPoolExecutor(max_workers=len(commands))
    try:
        for tool in {command[0] for command in commands.values()}:
            if not stop.reason and shutil.which(tool):
                try:
                    version = subprocess.run([tool, "--version"], capture_output=True, text=True,
                                             timeout=5, check=False)
                    match = re.search(r"\d+\.\d+(?:\.\d+)*", version.stdout + version.stderr)
                    report["tool_versions"][tool] = match.group() if match else None
                except (OSError, subprocess.TimeoutExpired):
                    report["tool_versions"][tool] = None
        for name, command in commands.items():
            if stop.reason:
                break
            if shutil.which(command[0]) is None:
                probes[name] = {"status": "missing_tool"}
                continue
            stats = probes[name] = {"samples": 0, "invalid_samples": 0, "reason": None}
            if name == "libc":
                stats["observed_calls"] = False
            timestamp(stats, "launch")
            try:
                proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL, start_new_session=True,
                                        text=True, encoding="utf-8", errors="replace",
                                        env={**os.environ, "LC_ALL": "C"})
            except OSError:
                stats.update(status="unavailable_or_partial", termination="launch_failed", reason="launch_failed")
                continue
            children[name] = proc, None, stats
            task = readers.submit(consume, proc, name, args.output / f"{name}.csv", stats)
            children[name] = proc, task, stats
        deadline = time.monotonic() + args.seconds + 45
        pending = dict(children)
        eof_deadlines = {}
        while pending:
            for name, (proc, task, stats) in list(pending.items()):
                if task.done():
                    if task.exception() is not None:
                        stop.request("reader_error")
                        break
                    if proc.poll() is not None:
                        stats.update(exit_code=proc.returncode, termination="exited")
                        timestamp(stats, "exit_observed")
                        del pending[name]
                    else:
                        now = time.monotonic()
                        if now >= eof_deadlines.setdefault(name, now + 3):
                            stop.request("probe_exit_timeout")
            if pending and time.monotonic() >= deadline:
                stop.request("timeout")
            if not pending or stop.reason:
                break
            time.sleep(.2)
    except KeyboardInterrupt:
        stop.request("SIGINT")
    except Exception:
        stop.request("collector_error")
        raise
    finally:
        finish(children, readers, stop)
        expected = max(1, args.seconds * 1000 // args.interval_ms - 1)
        for name, (_, _, stats) in children.items():
            if stats.get("status") == "reader_failed":
                continue
            if stats["termination"] != "exited":
                stats["status"] = "interrupted"
                stats["reason"] = stats["reason"] or stats["termination"]
            elif stats["exit_code"] or stats["samples"] < expected or stats["invalid_samples"] or stats["reason"]:
                stats["status"] = "unavailable_or_partial"
                stats["reason"] = stats["reason"] or "incomplete_sample_or_tool_exit"
            elif name == "libc" and not stats["observed_calls"]:
                stats.update(status="no_matching_calls", reason="no_matching_calls")
            else:
                stats["status"] = "ok"
        for name in commands:
            probes.setdefault(name, {"status": "not_started", "reason": stop.reason or "setup_failed"})
        try:
            group_status = None if scope_id(group) == scope else "cgroup_changed"
            if target is not None and database_identity(group, args.db_os_user) != target:
                group_status = "cgroup_changed"
        except (OSError, ValueError):
            group_status = "cgroup_unverified"
        report["scope_verified"] = group_status is None
        if group_status:
            for name in commands:
                probes[name]["status"] = group_status
        report["termination"] = stop.reason or "exited"
        report.update(stop.timing)
        timestamp(report, "finished")
        temporary = args.output / "status.json.tmp"
        temporary.write_text(json.dumps(report, indent=2) + "\n")
        temporary.replace(args.output / "status.json")
    return int(bool(stop.reason) or any(probe["status"] not in {"ok", "not_requested"} for probe in probes.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    identity = sub.add_parser("scope", help="输出当前主机启动周期内的专用叶子组摘要")
    identity.add_argument("group", help="测试使用的 cgroup v2 叶子路径")
    enter = sub.add_parser("enter", help="仅将当前进程移入指定组后执行原始基准二进制")
    enter.add_argument("group", help="目标 Linux cgroup v2 叶子路径")
    enter.add_argument("command", nargs=argparse.REMAINDER, help="待执行的 compare-* 基准二进制与参数")
    record = sub.add_parser("collect", help="在被测组外记录计数，达到指定时长后退出")
    record.add_argument("role", choices=["client", "database"], help="采集角色：client 或 database")
    record.add_argument("group", help="被测 Linux cgroup v2 叶子路径")
    record.add_argument("output", type=Path, help="探针采样输出目录")
    record.add_argument("--seconds", type=int, required=True, help="采集总时长（秒）")
    record.add_argument("--interval-ms", type=int, default=1000, help="perf/探针采样间隔（毫秒，默认 1000）")
    record.add_argument("--db-os-user", help="以指定本机用户运行 psql 核实数据库身份（需 runuser 权限）")
    record.add_argument("--libc", type=Path, help="另采集指定动态库的三类分配入口调用及请求字节")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("此采集入口需要 Linux cgroup v2")
    group = leaf_group(args.group)
    if args.mode == "scope":
        print(scope_id(group))
        return 0
    if args.mode == "enter":
        cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not cmd or not Path(cmd[0]).name.startswith("compare-"):
            parser.error("只接受 compare-* 基准二进制")
        if any(pid != str(os.getpid()) for pid in (group / "cgroup.procs").read_text().split()):
            parser.error("诊断组含有其他进程，请使用本轮的独占空组")
        (group / "cgroup.procs").write_text(str(os.getpid()))
        actual = next((line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines()
                       if line.startswith("0::")), None)
        if actual is None or scope_id(leaf_group(actual)) != os.environ.get("CPG_EXPECTED_PROBE_SCOPE"):
            parser.error("客户端实际所属 cgroup 与本轮预登记不符")
        os.execv(cmd[0], cmd)
    if args.db_os_user and args.role != "database":
        parser.error("--db-os-user 仅用于数据库探针")
    stop = StopRequest()
    previous = {sig: signal.signal(sig, stop.signal) for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
    try:
        return collect(args, group, stop)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        raise SystemExit(f"诊断失败：{exc.strerror}") from None
    except (ValueError, TimeoutError) as exc:
        raise SystemExit(f"诊断失败：{exc}") from None
