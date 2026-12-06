#!/usr/bin/env python3
"""汇总多客户端对照基准结果、校正跨机时钟偏移、检测数据库饱和并生成 Markdown 表与 summary CSV。"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import re
import json
import copy_segments
import db_bottlenecks
import build_info
import topology
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterator
from itertools import pairwise
import math
import os
import sys
import statistics
import tempfile
from pathlib import Path

CSV_HEADER = [
    "workload",
    "client",
    "connections",
    "inflight",
    "concurrency",
    "workers",
    "completed",
    "payload_bytes",
    "rate",
    "rx_bytes_per_query",
    "tx_bytes_per_query",
    "client_cores",
    "client_us_per_query",
    "p50_ns",
    "p90_ns",
    "p99_ns",
    "p999_ns",
    "p9999_ns",
    "p99999_ns",
    "p999999_ns",
    "p9999999_ns",
    "p99999999_ns",
    "max_ns",
    "mean_ns",
    "rss_kib",
    "voluntary_switches",
    "involuntary_switches",
    "user_cpu_s",
    "sys_cpu_s",
    "syscr",
    "syscw",
    "alloc_count",
    "alloc_bytes",
    "started_unix_ms",
    "finished_unix_ms",
    "latency_samples",
    "elapsed_ns",
]

DB_HEADER = [
    "unix_ms",
    "monotonic_ns",
    "cpu_usec",
    "user_usec",
    "sys_usec",
    "memory_kib",
    "processes",
    "rx_bytes",
    "tx_bytes",
    "load1",
    "host_iowait_jiffies",
    "host_softirq_jiffies",
    "rss_sum_kib",
    "pss_sum_kib",
    "cpu_budget_cores",
    "cpu_mask_hex",
]
CLIENT_SAMPLE_MS = 200
HOST_JIFFIES_HZ = float(
    os.environ.get("CPG_CLK_TCK") or (os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100.0)
)
RESIDENT_MEMORY_MIN_COVERAGE = 0.8
TS_CLIENT_HEADER = [
    "unix_ms",
    "monotonic_ns",
    "cpu_usec",
    "user_usec",
    "sys_usec",
    "rss_kib",
    "hwm_kib",
    "voluntary_switches",
    "involuntary_switches",
    "syscr",
    "syscw",
    "rx_bytes",
    "tx_bytes",
    "host_user_jiffies",
    "host_sys_jiffies",
    "host_iowait_jiffies",
    "host_softirq_jiffies",
]

PERCENTILES = [
    ("p50", 50, 100),
    ("p90", 90, 100),
    ("p99", 99, 100),
    ("p999", 999, 1_000),
    ("p9999", 9_999, 10_000),
    ("p99999", 99_999, 100_000),
    ("p999999", 999_999, 1_000_000),
    ("p9999999", 9_999_999, 10_000_000),
    ("p99999999", 99_999_999, 100_000_000),
]
EXTREME_PERCENTILES = PERCENTILES[4:]

CLIENT_ORDER = [
    "compio",
    "compio-ring",
    "compio-multishot",
    "compio-group",
    "compio-tx-pipeline",
    "compio-pool",
    "compio-pool-crate",
    "compio-service",
    "zero-compio",
    "zero-compio-group",
    "zero-compio-pool",
    "zero-compio-tx-pipeline",
    "compio-bridge",
    "compio-sync",
    "tokio",
    "tokio-tpc",
    "tokio-tpc-mux",
    "tokio-mux",
    "deadpool",
    "sqlx",
    "sqlx-pool",
    "diesel",
    "diesel-sync-copy",
    "seaorm",
    "seaorm-sqlx-copy",
    "pgx",
    "pgx-group",
    "pgx-batch",
    "pgx-tx-pipeline",
    "pgxpool",
    "pgx-mux", "pgx-mux-drain",
]

DISPLAY = {
    "diesel-sync-copy": "Diesel (libpq COPY)",
    "seaorm-sqlx-copy": "SeaORM pool (SQLx COPY)",
    "compio": "compio-postgres",
    "compio-ring": "compio-postgres (BatchRing streaming)",
    "compio-multishot": "compio-postgres (multishot requested)",
    "compio-group": "compio-postgres (SyncMode::GroupStream, 1 Sync)",
    "compio-tx-pipeline": "compio-postgres (PreparedTransaction, 1 RTT)",
    "compio-pool": "compio-postgres (LocalPool, D=1)",
    "compio-pool-crate": "compio-pool + compio-postgres (D=1)",
    "compio-service": "compio-postgres (BatchDispatcher)",
    "zero-compio": "zero-postgres (compio)",
    "zero-compio-group": "zero-postgres (compio, 1 Sync)",
    "zero-compio-pool": "zero-postgres (compio::Pool, D=1)",
    "zero-compio-tx-pipeline": "zero-postgres (compio pipeline tx, 1 RTT)",
    "compio-bridge": "compio + tokio-postgres bridge",
    "compio-sync": "compio + sync postgres",
    "tokio": "tokio-postgres",
    "tokio-tpc": "tokio-postgres (TPC)",
    "tokio-tpc-mux": "tokio-postgres (TPC Rc mux)",
    "tokio-mux": "tokio-postgres (Arc mux)",
    "deadpool": "deadpool-postgres",
    "sqlx": "sqlx (PgConnection)",
    "sqlx-pool": "sqlx (PgPool)",
    "diesel": "diesel-async",
    "seaorm": "sea-orm",
    "pgx": "pgx (Go)",
    "pgx-group": "pgx (Go, pgconn 1 Sync)",
    "pgx-batch": "pgx.Batch (Go, 1 Sync)",
    "pgx-tx-pipeline": "pgx (Go, pgconn pipeline tx, 1 RTT)",
    "pgxpool": "pgxpool (Go)",
    "pgx-mux": "pgx (Go, mux)",
    "pgx-mux-drain": "pgx (Go, mux drain)",
}


def display_name(client, workload, depth):
    if client == "pgx" and workload in ("read", "tls") and depth > 1:
        return "pgx (Go, per-stmt Sync)"
    return DISPLAY.get(client, client)


def fail(message: str) -> None:
    raise SystemExit(f"错误：{message}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="汇总基准结果、校正时钟偏移、检测数据库饱和并输出 Markdown/CSV")
    parser.add_argument("--input", required=True, help="all[-phase].csv 路径")
    parser.add_argument("--db-csv", required=True, help="数据库侧 db_monitor.py 输出 CSV")
    parser.add_argument("--raw-dir", required=True, help="包含 ts-round-*.csv 的原始日志目录")
    parser.add_argument("--phase", default="", help="阶段后缀")
    parser.add_argument("--out-dir", default=".", help="输出目录")
    parser.add_argument(
        "--clock-offset-ms",
        type=float,
        default=None,
        help="可选，核对预期的跨机时钟差是否落入各次实测范围（毫秒）",
    )
    parser.add_argument(
        "--db-cpu-budget",
        type=float,
        default=None,
        help="可选，核对数据库采样获得的有效 CPU 配额",
    )
    args = parser.parse_args()
    if args.db_cpu_budget is not None and (not math.isfinite(args.db_cpu_budget) or args.db_cpu_budget <= 0):
        fail("数据库 CPU 预算必须是正数")
    return args


class ClockAlignment:
    """在相邻跨机探测之间进行分段线性对齐，不外推至探测范围以外。"""

    def __init__(self, client, server, uncertainty):
        self.client = client
        self.server = server
        self.uncertainty = uncertainty

    @staticmethod
    def map_time(source, destination, when):
        if when < source[0] or when > source[-1]:
            fail("测量窗口缺少前后两端的时钟校准")
        pos = min(bisect_right(source, when) - 1, len(source) - 2)
        fraction = (when - source[pos]) / (source[pos+1] - source[pos])
        return destination[pos] + fraction * (destination[pos+1] - destination[pos])


def db_time(stamp, alignment):
    if isinstance(alignment, ClockAlignment):
        return alignment.map_time(alignment.client, alignment.server, stamp)
    return stamp + alignment


def client_time(stamp, alignment):
    if isinstance(alignment, ClockAlignment):
        return alignment.map_time(alignment.server, alignment.client, stamp)
    return stamp - alignment


def detect_clock_offset_ms(input_path: Path, phase: str, explicit: float | None):
    suffix = f"-{phase}" if phase else ""
    path = input_path.parent / f"clock-offset{suffix}.csv"
    groups = {}
    with path.open(encoding="ascii", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != ["anchor", "client_send_ms", "db_ms", "client_receive_ms"]:
            fail("跨机时钟探测表头不符")
        last_receive = 0
        for row in reader:
            anchor, sent, server, received = (int(row[k]) for k in reader.fieldnames)
            if sent < last_receive or not 0 < anchor <= sent <= received or server <= 0:
                fail("跨机时钟探测顺序或时间无效")
            if groups and anchor < next(reversed(groups)):
                fail("跨机时钟锚点倒退")
            groups.setdefault(anchor, []).append((sent, server, received))
            last_receive = received
    if len(groups) < 2:
        fail("跨机时钟至少需要覆盖测量前后的两组探测")
    client, server, uncertainty = [], [], []
    for probes in groups.values():
        if len(probes) < 3:
            fail("同一锚点有效时钟探测不足")
        # PostgreSQL 取时发生在发起 psql 与接收结果之间，留出整数毫秒的量化误差。
        low = max(db - received - 1 for sent, db, received in probes)
        high = min(db - sent + 1 for sent, db, received in probes)
        if low > high or (explicit is not None and not low <= explicit <= high):
            fail("跨机时钟探测范围不一致")
        midpoint = (probes[0][0] + probes[-1][2]) / 2
        mapped = midpoint + (low + high) / 2
        if client and (midpoint <= client[-1] or mapped <= server[-1]):
            fail("跨机时钟出现倒退")
        client.append(midpoint)
        server.append(mapped)
        uncertainty.append((high-low) / 2)
    note = f"{len(client)} 个实测锚点分段对齐，锚点最大半区间 {max(uncertainty):.1f} ms"
    return ClockAlignment(client, server, uncertainty), note


MIN_SAMPLES = 10_000
FULL_TAIL_SAMPLES = PERCENTILES[-1][2]


def validate_samples(row, minimum=None):
    validate_observations(row, MIN_SAMPLES if minimum is None else max(minimum, MIN_SAMPLES))


def validate_observations(row, minimum):
    try:
        samples = int(row["latency_samples"])
        completed = int(row["completed"])
        started = int(row["started_unix_ms"])
        finished = int(row["finished_unix_ms"])
        window = int(row["elapsed_ns"]) / 1_000_000_000
        quantiles = [int(row[f"{name}_ns"]) for name, _, _ in PERCENTILES]
        highest = int(row["max_ns"])
        rate = float(row["rate"])
    except (KeyError, ValueError):
        fail("观测计数、分位值或时间戳无效")
    try:
        counters = [int(row[k]) for k in ("payload_bytes", "mean_ns", "rss_kib", "voluntary_switches",
                                          "involuntary_switches", "syscr", "syscw")]
        if bool(row["alloc_count"]) != bool(row["alloc_bytes"]):
            fail("分配次数和字节数必须同时可用")
        if row["alloc_count"]:
            counters.extend((int(row["alloc_count"]), int(row["alloc_bytes"])))
        metrics = [float(row[k]) for k in ("rx_bytes_per_query", "tx_bytes_per_query", "client_cores",
                                           "client_us_per_query", "user_cpu_s", "sys_cpu_s")]
        if min(counters) < 0 or any(not math.isfinite(v) or v < 0 for v in metrics):
            fail("资源与载荷观测必须是有限非负值")
    except (KeyError, ValueError):
        fail("资源或载荷计数无效")
    if row["workload"] not in ("copy_in", "copy_out"):
        check_payload(row, 0, 0)
    if row["workload"] == "copy_in":
        if samples < 1 or completed < samples or completed % samples != 0 or completed < minimum:
            fail("COPY IN 完成行数须为直方图批数的正整数倍且达到每轮门槛")
    elif samples != completed or completed < minimum:
        fail("完成计数与直方图计数必须相等且各自达到每轮门槛")
    if started < 0 or finished < started:
        fail("业务窗口的墙钟时间戳无效")
    if window <= 0 or not math.isfinite(rate) or abs(rate - completed / window) > 0.011:
        fail("吞吐与实测完成数、窗口不符")
    if quantiles != sorted(quantiles) or quantiles[0] < 0 or highest < max(1, int(row["mean_ns"]), quantiles[-1]):
        fail("延迟分位无效")
    cpu = float(row["user_cpu_s"]) + float(row["sys_cpu_s"])
    # CPU 秒数各保留四位小数，核心数与每次微秒数分别保留两位及三位。
    if (abs(float(row["client_cores"]) - cpu / window) > 0.005001 + 0.000101 / window
            or abs(float(row["client_us_per_query"]) - cpu * 1e6 / completed) > 0.000501 + 101 / completed):
        fail("客户端 CPU 单位成本与资源计数不符")


def copy_payload(rows):
    # 每行含一位起始主键及固定的 72 字节，跨过十进制位数边界后再计额外数字。
    size = 73 * rows
    power = 10
    while power <= rows:
        size += rows - power + 1
        power *= 10
    return size


def check_payload(row, copy_in_rows, copy_out_rows):
    completed, workload = int(row["completed"]), row["workload"]
    if workload == "copy_in":
        if copy_in_rows <= 0 or completed % copy_in_rows:
            fail("COPY IN 完成行数未覆盖整数次完整批次")
        batches = completed // copy_in_rows
        if "latency_samples" in row and int(row["latency_samples"]) != batches:
            fail("COPY IN 直方图样本数须等于实际提交批数")
        cycles, rest = divmod(copy_in_rows, 100_000)
        expected = batches * (cycles * copy_payload(100_000) + copy_payload(rest))
    elif workload == "copy_out":
        if copy_out_rows <= 0 or completed % copy_out_rows:
            fail("COPY OUT 完成行数未覆盖整数次完整导出")
        expected = completed // copy_out_rows * copy_payload(copy_out_rows)
    else:
        units = {"read": 4, "tls": 4, "concurrency": 4, "write": 12, "tls_connect": 0}
        if workload not in units:
            fail("未知工作负载")
        expected = completed * units[workload]
    if int(row["payload_bytes"]) != expected:
        fail("实际业务载荷字节数与完成数和工作负载不符")


def check_limits(row, minimum_seconds, maximum_seconds, copy_in_rows, copy_out_rows):
    if not 0 < minimum_seconds <= maximum_seconds:
        fail("阶段时长参数无效")
    if not minimum_seconds * 10**9 <= int(row["elapsed_ns"]) <= maximum_seconds * 10**9:
        fail("有效计时时长超出阶段声明的最短或最长窗口")
    check_payload(row, copy_in_rows, copy_out_rows)


def checked_identity(path, expected):
    rows = load_rows(Path(path))
    if len(rows) != 1 or [rows[0][field] for field in CSV_HEADER[:6]] != expected:
        fail("测量记录数量、工作负载或并发配置不符")
    return rows[0]


def check_row(arguments):
    path, cpu_path, minimum, seconds, maximum, copy_in, copy_out, *expected = arguments
    row = checked_identity(path, expected)
    validate_samples(row, int(minimum))
    check_limits(row, int(seconds), int(maximum), int(copy_in), int(copy_out))
    if cpu_path:
        client_window(Path(cpu_path), row)


def segment_duration(arguments):
    path, cpu_path, quota, batch_rows, *expected = arguments
    row = checked_identity(path, expected)
    batches, rows = int(quota), int(batch_rows)
    expected_completed = batches * rows
    if expected[0] != "copy_in" or batches <= 0 or rows <= 0 or int(row["completed"]) != expected_completed:
        fail("COPY 计时段的完成行数与预定配额不符")
    validate_observations(row, expected_completed)
    check_payload(row, rows, 0)
    copy_segments.Histogram().add(Path(path).with_suffix(".hist.json"), row, batches, PERCENTILES)
    client_window(Path(cpu_path), row)
    print(row["elapsed_ns"])


def check_copy_warmup(arguments):
    path, histogram, cpu_path, quota, batch_rows, *expected = arguments
    row = checked_identity(path, expected)
    batches, rows = int(quota), int(batch_rows)
    expected_completed = batches * rows
    validate_observations(row, expected_completed)
    if row["workload"] != "copy_in" or int(row["completed"]) != expected_completed:
        fail("预热导入行数不符")
    check_payload(row, rows, 0)
    copy_segments.Histogram().add(Path(histogram), row, batches, PERCENTILES)
    client_window(Path(cpu_path), row)


def merge_copy(arguments):
    path, count, quota, batch_rows, wall_ns, minimum, *expected = arguments
    directory = Path(path)
    plan = dict(count=int(count), quota=int(quota), batch_rows=int(batch_rows), wall_ns=int(wall_ns))
    folded = copy_segments.Histogram()
    merged = copy_segments.combine(directory, count=plan["count"], quota=plan["quota"], wall_ns=plan["wall_ns"],
                                   header=CSV_HEADER, percentiles=PERCENTILES, expected=expected,
                                   validate_row=validate_observations, histogram=folded,
                                   batch_rows=plan["batch_rows"])
    validate_samples(merged, int(minimum))
    with (directory / "merged.csv").open("x", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=CSV_HEADER)
        writer.writeheader()
        writer.writerow(merged)
    folded.archive(directory)
    with (directory / "round.json").open("x", encoding="utf-8") as out:
        json.dump(plan, out)


def verify_rounds(rows, raw_dir, manifest):
    parameters = phase_parameters(manifest)
    rounds = Counter()
    for row in rows:
        expected = [row[k] for k in CSV_HEADER[:6]]
        key = (row["client"], row["inflight"], row["concurrency"])
        rounds[key] += 1
        tag = f"round-{rounds[key]}-{key[0]}-d{key[1]}-c{key[2]}"
        if row["workload"] != "copy_in":
            if row != checked_identity(raw_dir / f"{tag}.log", expected):
                fail("阶段汇总与客户端原始记录不符")
            continue
        directory = raw_dir / f"segments-{tag}"
        quota = int(parameters["COPY_IN_SEGMENT_BATCHES"])
        batch_rows = int(parameters["COPY_IN_ROWS"])
        expected_completed = quota * batch_rows
        def validate_part(part, minimum):
            validate_observations(part, minimum)
            check_payload(part, batch_rows, 0)
        warmup = checked_identity(directory / "warmup.csv", expected)
        validate_part(warmup, expected_completed)
        if int(warmup["completed"]) != expected_completed or int(warmup["latency_samples"]) != quota:
            fail("预热导入行数或批数不符")
        copy_segments.Histogram().add(directory / "warmup.hist.json", warmup, quota, PERCENTILES)
        plan = json.loads((directory / "round.json").read_text(encoding="utf-8"))
        if (any(type(plan.get(k)) is not int or plan[k] < 1 for k in ("count", "quota", "batch_rows", "wall_ns"))
                or plan["quota"] != quota or plan["batch_rows"] != batch_rows
                or plan["wall_ns"] > int(parameters["MAX_SECONDS"]) * 10**9):
            fail("计时段大小与整轮运行记录不符")
        copy_segments.verify_visible_rows(directory, plan["count"], expected_completed)
        folded = copy_segments.Histogram()
        merged = copy_segments.combine(directory, count=plan["count"], quota=plan["quota"], wall_ns=plan["wall_ns"],
                                       header=CSV_HEADER, percentiles=PERCENTILES, expected=expected,
                                       validate_row=validate_part, histogram=folded,
                                       batch_rows=plan["batch_rows"])
        folded.verify_archive(directory)
        if row != merged or row != checked_identity(directory / "merged.csv", expected):
            fail("整轮记录与分段原始直方图合并结果不一致")


def load_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        fail(f"找不到输入文件：{path}")
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header is None:
            fail(f"输入文件为空：{path}")
        if header != CSV_HEADER:
            fail(f"{path} 表头不匹配。\n期望：{CSV_HEADER}\n实际：{header}")
        rows = []
        for line_no, values in enumerate(reader, start=2):
            if not values or all(v == "" for v in values):
                continue
            if len(values) != len(CSV_HEADER):
                fail(f"{path}:{line_no} 列数为 {len(values)}，应为 {len(CSV_HEADER)}")
            rows.append(dict(zip(CSV_HEADER, values)))
    if not rows:
        fail(f"{path} 没有有效数据行")
    return rows


HEAP_HEADER = ["unix_ms", "monotonic_ns", "alloc_count", "alloc_bytes"]


def heap_samples(path, row):
    start, finish = int(row["started_unix_ms"]), int(row["finished_unix_ms"])
    if not path.is_file() or not row["alloc_count"] or not row["alloc_bytes"]:
        fail("缺少诊断二进制的分配计数或堆时序")
    inside = 0
    first = previous = None
    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        if next(reader, None) != HEAP_HEADER:
            fail("堆时序表头不匹配")
        for fields in reader:
            try:
                wall, mono, objects, size = map(int, fields)
            except ValueError:
                fail("堆时序含无效计数")
            current = (wall, mono, objects, size)
            if min(current) < 0 or (previous and (mono <= previous[1] or
                    any(new < old for new, old in zip(current, previous)))):
                fail("堆时序时钟或计数发生倒退")
            if first is None:
                first = current
            if start <= wall <= finish:
                inside += 1
                if previous and previous[0] >= start:
                    seconds = (mono - previous[1]) / 1e9
                    yield (wall, mono, objects, size, mono - previous[1], (objects - previous[2]) / seconds,
                           (size - previous[3]) / seconds)
            previous = current
    if first is None or first[0] > start or previous[0] < finish or inside < 2:
        fail("堆时序未覆盖整个测量窗口")


def _resource_parts(row, raw_dir, round_index):
    """给出各个独立进程的有效窗口、CPU 文件和堆文件。"""
    client, depth, tasks = (row[k] for k in ("client", "inflight", "concurrency"))
    tag = f"round-{round_index}-{client}-d{depth}-c{tasks}"
    if row["workload"] != "copy_in":
        cpu = raw_dir / f"ts-{tag}.csv" if raw_dir else None
        heap = raw_dir / f"heap-{tag}.csv" if raw_dir else None
        return None, [(None, row, cpu, heap)]
    if raw_dir is None:
        fail("COPY IN 资源报告需要各段的原始记录")
    directory = raw_dir / f"segments-{tag}"
    plan = json.loads((directory / "round.json").read_text(encoding="utf-8"))
    batch_rows = plan.get("batch_rows", 1)
    if (any(type(plan.get(k)) is not int or plan[k] < 1 for k in ("count", "quota", "wall_ns"))
            or type(batch_rows) is not int or batch_rows < 1):
        fail("COPY IN 的分段数、配额及总墙钟时长无效")
    expected = [row[k] for k in CSV_HEADER[:6]]
    segments = copy_segments.read_segments(directory, plan["count"], plan["quota"], CSV_HEADER, expected,
                                           batch_rows=batch_rows)
    parts = ((i, segment, stem.with_suffix(".cpu.csv"), stem.with_suffix(".heap.csv"))
             for i, (stem, segment) in enumerate(segments, start=1))
    return plan, parts


def diagnostic_window(part, alignment):
    start, end = (int(part[k]) for k in ("started_unix_ms", "finished_unix_ms"))
    if start >= end:
        fail("业务窗口起止时间无效")
    # 起止时间均截断到毫秒，客户端起点和数据库采样终点各保留一个毫秒余量。
    lower, upper = db_time(start + 1, alignment), db_time(end, alignment) - 1
    if isinstance(alignment, ClockAlignment):
        lower += alignment.map_time(alignment.client, alignment.uncertainty, start + 1)
        upper -= alignment.map_time(alignment.client, alignment.uncertainty, end)
    if lower >= upper:
        midpoint = db_time((start + end) / 2, alignment)
        return midpoint, midpoint
    return lower, upper


def diagnostic_rounds(rows, raw_dir, alignment):
    rounds = Counter()
    for row in rows:
        key = tuple(row[k] for k in ("workload", "client", "connections", "workers", "inflight", "concurrency"))
        rounds[key] += 1
        _, parts = _resource_parts(row, raw_dir, rounds[key])
        windows = (diagnostic_window(part, alignment) for _, part, _, _ in parts)
        yield (*key, rounds[key]), int(row["elapsed_ns"]) / 1e9, windows


def write_heap_series(rows, raw_dir, dest):
    rounds = Counter()
    fields = ["workload", "client", "inflight", "concurrency", "round", "segment", *HEAP_HEADER,
              "sample_interval_ns", "allocations_s", "allocated_bytes_s"]
    # 巨量请求只增加运行时长，归档转换逐条读写固定间隔的原始计数。
    with tempfile.TemporaryDirectory(dir=dest.parent) as temporary:
        staged = Path(temporary) / "heap.csv"
        with staged.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(fields)
            for row in rows:
                client, depth, tasks = (row[k] for k in ("client", "inflight", "concurrency"))
                key = (client, depth, tasks)
                rounds[key] += 1
                prefix = [row["workload"], *key, rounds[key]]
                _, parts = _resource_parts(row, raw_dir, rounds[key])
                for segment_id, part, _, path in parts:
                    for record in heap_samples(path, part):
                        writer.writerow([*prefix, segment_id, *record])
        staged.replace(dest)


def round_order(configs, connections, seed, phase, number):
    """同深度、同并发的配置相邻；每对轮次使用相同的排列，再完整反转。"""
    if (number < 1 or connections < 1 or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", seed)):
        fail("轮次、连接数或排序种子无效")
    domain = f"{seed}\0{phase}\0{(number-1)//2}\0"
    def priority(value):
        return hashlib.sha256((domain + value).encode("ascii")).digest()

    groups = {}
    for spec in configs.split(","):
        if not re.fullmatch(r"[a-z0-9-]+:[1-9][0-9]*(?::[1-9][0-9]*)?", spec):
            fail("比较配置格式无效")
        name, depth, *tasks = spec.split(":")
        k = int(tasks[0]) if tasks else connections * int(depth)
        block = f"{depth}:{k}"
        members = groups.setdefault(block, {})
        if name in members:
            fail("运行参数含重复配置")
        members[name] = spec
    order = []
    for block in sorted(groups, key=priority):
        group = groups[block]
        order.extend(group[name] for name in sorted(group, key=priority))
    return order if number % 2 else order[::-1]


def phase_parameters(path):
    if not path.is_file():
        fail("找不到该阶段的运行参数")
    parameters = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.isascii() and "=" in line:
            key, value = line.split("=", 1)
            if key in parameters:
                fail(f"运行参数重复：{key}")
            parameters[key] = value
    return parameters


def check_phase(rows, path):
    parameters = phase_parameters(path)
    connections = int(parameters["CONNECTIONS"])
    workers = int(parameters["WORKERS"])
    rounds = int(parameters["ROUNDS"])
    raw_min = parameters["MIN_SAMPLES"]
    minimum = None if raw_min == "auto" else int(raw_min)
    configs = parameters["CONFIGS"]
    seed = parameters.get("ORDER_SEED", "0")
    phase = parameters.get("PHASE") or parameters["workload"]
    allocation_mode = parameters.get("ALLOC_TIMESERIES", "0")
    if allocation_mode not in ("0", "1"):
        fail("运行记录的分配诊断模式无效")
    alloc_mode = allocation_mode == "1"
    if rounds < 1 or ("," in configs and rounds % 2):
        fail("多配置对照需要成对的轮次")
    expected = []
    for number in range(1, rounds + 1):
        for spec in round_order(configs, connections, seed, phase, number):
            client, depth, *tasks = spec.split(":")
            expected.append((client, int(depth), int(tasks[0]) if tasks else connections * int(depth)))
    actual = []
    copy_in_rows = int(parameters.get("COPY_IN_ROWS", 0))
    for row in rows:
        validate_samples(row, minimum)
        check_limits(row, int(parameters["SECONDS"]), int(parameters["MAX_SECONDS"]),
                     copy_in_rows, int(parameters["COPY_OUT_ROWS"]))
        if (row["workload"] != parameters["workload"] or int(row["connections"]) != connections
                or int(row["workers"]) != workers):
            fail("观测与阶段参数不符")
        actual.append((row["client"], int(row["inflight"]), int(row["concurrency"])))
    if actual != expected:
        fail("实测顺序、配置或轮数与成对计划不符")
    for row in rows:
        has_counts = alloc_mode or row["client"].startswith("pgx")
        if bool(row["alloc_count"]) != has_counts:
            fail("分配计数与客户端及阶段声明的诊断模式不符")
    return int(parameters["COPY_OUT_ROWS"]), alloc_mode


def load_db(path: Path) -> dict[str, list[float]]:
    if not path.is_file():
        fail(f"找不到数据库侧采样文件：{path}")
    opener = gzip.open if path.suffix == ".gz" else Path.open
    with opener(path, "rt", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        header = reader.fieldnames
        profile = db_bottlenecks.PROFILE_COLUMN
        if header not in (DB_HEADER, [*DB_HEADER, profile]):
            fail(f"{path} 表头不匹配：{header}")
        columns = {name: [] for name in header}
        for line_no, row in enumerate(reader, start=2):
            try:
                for name in header:
                    if name == profile:
                        values = columns[name]
                        if not re.fullmatch("[a-f0-9]{64}", row[name]) or (values and values[0] != row[name]):
                            fail("数据库诊断采集配置缺失或发生变化")
                        values.append(values[0] if values else row[name])
                    elif name == "cpu_mask_hex":
                        if not re.fullmatch("[0-9a-f]+", row[name]):
                            fail("数据库 CPU 亲和掩码无效")
                        mask = int(row[name], 16)
                        previous = columns[name]
                        if not mask or (previous and previous[0] != mask):
                            fail("数据库 CPU 亲和集为空或发生变化")
                        previous.append(previous[0] if previous else mask)
                    elif name in {"rss_sum_kib", "pss_sum_kib"} and row[name] == "":
                        columns[name].append(math.nan)
                    else:
                        value = float(row[name]) if name in {"cpu_budget_cores", "load1"} else int(row[name])
                        if not math.isfinite(value) or value < 0:
                            fail(f"{path}:{line_no} 数据库资源采样存在无效数值")
                        columns[name].append(value)
            except (TypeError, ValueError):
                fail(f"{path}:{line_no} 含非法数据库采样值")
    for name in ("unix_ms", "monotonic_ns"):
        if any(end <= start for start, end in zip(columns[name], columns[name][1:])):
            fail("数据库监控时间戳倒退或重复")
    for name in ("cpu_usec", "user_usec", "sys_usec", "rx_bytes", "tx_bytes"):
        if any(end < start for start, end in zip(columns[name], columns[name][1:])):
            fail("数据库 CPU 或内网接口计数倒退，需重新测量")
    if len(columns["unix_ms"]) < 2:
        fail(f"数据库采样不足两行：{path}")
    if measured_cpu_budget(columns) > recorded_cpu_mask(columns).bit_count():
        fail("数据库 CPU 预算超过实际进程亲和集")
    return columns


def recorded_cpu_mask(database):
    mask = database["cpu_mask_hex"][0]
    if type(mask) is not int or mask <= 0:
        fail("数据库 CPU 亲和集无效")
    return mask


def verify_db_cpu_affinity(parameters, database):
    """核验同机或声明了 CPG_DB_CPUS 的运行中，PostgreSQL 实测亲和掩码不越界且与客户端核不重叠。"""
    db_spec = parameters.get("CPG_DB_CPUS", "").strip()
    if not db_spec:
        if parameters.get("TRANSPORT", "").strip() == "unix":
            fail("同机 Unix 域套接字运行记录缺少 CPG_DB_CPUS")
        return
    try:
        declared_db = topology.cpu_list(db_spec)
    except ValueError:
        fail("CPG_DB_CPUS 格式无效")
    if not declared_db:
        fail("CPG_DB_CPUS 不能为空")
    declared_mask = sum(1 << cpu for cpu in declared_db)
    observed_mask = recorded_cpu_mask(database)
    if observed_mask & ~declared_mask:
        fail("数据库实测 CPU 亲和掩码越出声明的 CPG_DB_CPUS 范围")
    client_spec = parameters.get("CLIENT_CPUS", "").strip()
    if client_spec and client_spec != "auto":
        try:
            client_cpus = topology.cpu_list(client_spec)
        except ValueError:
            fail("CLIENT_CPUS 格式无效")
        client_mask = sum(1 << cpu for cpu in client_cpus)
        if (observed_mask & client_mask) or (declared_mask & client_mask):
            fail("客户端与数据库 CPU 亲和掩码存在重叠")


def measured_cpu_budget(database, expected=None):
    budgets = set(database["cpu_budget_cores"])
    if len(budgets) != 1:
        fail("数据库实际 CPU 预算缺失或在采样期间发生变化")
    budget = budgets.pop()
    if not math.isfinite(budget) or budget <= 0:
        fail("数据库采样中的 CPU 预算无效")
    if expected is not None and not math.isclose(expected, budget, rel_tol=1e-9):
        fail(f"预期的数据库 CPU 预算与实测不一致，实测为 {budget:g} 个逻辑核")
    return budget


def client_samples(path: Path):
    """按文件顺序验证原始计数，每次交付一个完整的客户端采样。"""
    if not path.is_file():
        fail(f"缺少客户端时序：{path.name}")
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != TS_CLIENT_HEADER:
            fail(f"{path} 客户端时序表头不符")
        previous = None
        for row in reader:
            try:
                current = {name: int(row[name]) for name in TS_CLIENT_HEADER}
            except (TypeError, ValueError):
                fail(f"{path} 含无效的客户端资源样本")
            if None in row or any(value < 0 for value in current.values()):
                fail(f"{path} 的客户端资源计数无效")
            if previous is not None:
                if any(current[key] <= previous[key] for key in ("unix_ms", "monotonic_ns")):
                    fail(f"{path} 的客户端时钟倒退或重复")
                if any(current[key] < previous[key] for key in
                       ("cpu_usec", "user_usec", "sys_usec", "rx_bytes", "tx_bytes", "syscr", "syscw")):
                    fail(f"{path} 的客户端资源计数倒退")
            yield current
            previous = current


def client_window(path, row, rss=None, host_jiffies=None):
    start, end = (int(row[key]) for key in ("started_unix_ms", "finished_unix_ms"))
    first = previous = None
    largest_gap = 0
    count = 0
    for item in client_samples(path):
        if not start <= item["unix_ms"] <= end:
            continue
        if first is None:
            first = item
        if previous is not None:
            largest_gap = max(largest_gap, item["monotonic_ns"] - previous["monotonic_ns"])
        if rss is not None:
            rss.append(item["rss_kib"])
        count += 1
        previous = item
    if count < 2:
        reason = "测量窗口短于两个名义采样周期" if end - start < 2 * CLIENT_SAMPLE_MS else "有效窗口缺少客户端采样"
        fail(f"{path.name}：{reason}，窗口内仅 {count} 个样本，无法计算配对资源差值")
    span_seconds = (previous["monotonic_ns"] - first["monotonic_ns"]) / 1e9
    if host_jiffies is not None:
        seconds = int(row["elapsed_ns"]) / 1e9
        for field in host_jiffies:
            # Linux /proc/stat 的 iowait 在罕见内核路径上可能回退 1 tick，按 0 下界截断。
            delta = max(0, previous[field] - first[field])
            host_jiffies[field] += delta * seconds / span_seconds
    return (span_seconds, largest_gap / 1e6, max(first["unix_ms"] - start, end - previous["unix_ms"]))


def interpolate(times, values, when):
    if not times[0] <= when <= times[-1]:
        fail("时序插值超出实测范围")
    high = bisect_left(times, when)
    if times[high] == when:
        return values[high]
    low = high - 1
    ratio = (when - times[low]) / (times[high] - times[low])
    return values[low] + (values[high] - values[low]) * ratio


def median(values: list[float]) -> float:
    return float(statistics.median(values)) if values else 0.0


def median_int(values: list[int]) -> int:
    ordered = sorted(values)
    n = len(ordered)
    return (ordered[(n - 1) // 2] + ordered[n // 2]) // 2 if n else 0


def percentile_resolvable(samples: int, numerator: int, denominator: int) -> bool:
    return samples * (denominator - numerator) >= denominator


def point_backend_fraction(database, lo, hi, workload, connections, budget, seconds):
    """固定主键点查的进程组 CPU 接近连接数的时间比例，仅在持续覆盖时给出。"""
    if workload not in {"read", "tls", "concurrency"} or not 0 < connections < budget or hi-lo < 3:
        return None
    mono, cpu = database["monotonic_ns"], database["cpu_usec"]
    span = mono[hi] - mono[lo]
    if span <= 0 or span < .8 * seconds * 1e9:
        return None
    near = 0
    for i in range(lo+1, hi+1):
        interval = mono[i] - mono[i-1]
        if interval * 2 > span:
            return None
        if (cpu[i] - cpu[i-1]) * 1000 >= .92 * connections * interval:
            near += interval
    return near / span


def any_backend_hint(values):
    """超过半个可观测窗口时提示。没有肯定观测且有缺测时保留未知。"""
    if any(value is not None and value >= .5 for value in values):
        return True
    return False if all(value is not None for value in values) else None


def _round_resources(
    row,
    raw_dir,
    round_index,
    database,
    offset_ms,
    saturation_threshold,
    client_hz: float | None = None,
):
    hz = float(client_hz) if client_hz and client_hz > 0 else HOST_JIFFIES_HZ
    times = database["unix_ms"]
    plan, parts = _resource_parts(row, raw_dir, round_index)
    cpu = {field: 0.0 for field in ("cpu_usec", "user_usec", "sys_usec")}
    db_net = {field: 0.0 for field in ("rx_bytes", "tx_bytes")}
    db_host = {field: 0.0 for field in ("host_iowait_jiffies", "host_softirq_jiffies")}
    client_host = {field: 0.0 for field in ("host_iowait_jiffies", "host_softirq_jiffies")}
    db_ranges = []
    client_rss = []
    client_span = client_max_gap = client_edge_gap = 0.0
    windows = []
    elapsed_ns = 0
    point_fraction = None
    observed_seconds = saturated_seconds = peak_window_cores = 0.0
    for segment, part, cpu_path, _ in parts:
        start, end = (int(part[key]) for key in ("started_unix_ms", "finished_unix_ms"))
        seconds = int(part["elapsed_ns"]) / 1e9
        lower, upper = db_time(start, offset_ms), db_time(end, offset_ms)
        if end <= start or seconds <= 0 or lower < times[0] or upper > times[-1]:
            fail("测量窗口无效或超出数据库采样范围")
        lo, stop = bisect_left(times, lower), bisect_right(times, upper)
        if stop - lo < 2:
            fail("有效窗口内缺少数据库资源采样")
        db_ranges.append(range(lo, stop))
        last = stop - 1
        span = (database["monotonic_ns"][last] - database["monotonic_ns"][lo]) / 1e9
        if plan is None:
            point_fraction = point_backend_fraction(database, lo, last, row["workload"], int(row["connections"]),
                                                    database["cpu_budget_cores"][0], seconds)
        observed_seconds += span
        for i in range(lo + 1, stop):
            interval = (database["monotonic_ns"][i] - database["monotonic_ns"][i - 1]) / 1e9
            used = (database["cpu_usec"][i] - database["cpu_usec"][i - 1]) / 1e6
            if interval <= 0 or used < 0:
                fail("数据库采样时钟或 CPU 计数倒退")
            if used >= saturation_threshold * interval:
                saturated_seconds += interval
        for field in cpu:
            delta = database[field][last] - database[field][lo]
            if delta < 0:
                fail("数据库 CPU 计数倒退")
            # 以窗口内部观测速率估计两端不足一个采样间隔的部分。
            cpu[field] += delta * seconds / span
        for field in db_net:
            delta = database[field][last] - database[field][lo]
            if delta < 0:
                fail("数据库网卡计数倒退")
            db_net[field] += delta * seconds / span
        for field in db_host:
            delta = max(0, database[field][last] - database[field][lo])
            db_host[field] += delta * seconds / span
        window_cores = (database["cpu_usec"][last] - database["cpu_usec"][lo]) / 1e6 / span
        peak_window_cores = max(peak_window_cores, window_cores)
        if cpu_path:
            span_seconds, gap_ms, edge_ms = client_window(cpu_path, part, client_rss, client_host)
            client_span += span_seconds
            client_max_gap = max(client_max_gap, gap_ms)
            client_edge_gap = max(client_edge_gap, edge_ms)
            windows.append((segment, start, end, cpu_path))
        elapsed_ns += int(part["elapsed_ns"])
    if elapsed_ns != int(row["elapsed_ns"]):
        fail("有效段时长与整轮业务计时不符")
    seconds = elapsed_ns / 1e9
    def db_median(key):
        return median([database[key][i] for indices in db_ranges for i in indices])
    result = {
        "client_host_iowait_cores": client_host["host_iowait_jiffies"] / hz / seconds if windows else None,
        "client_host_softirq_cores": client_host["host_softirq_jiffies"] / hz / seconds if windows else None,
        "db_cores": cpu["cpu_usec"] / 1e6 / seconds,
        "db_user_cores": cpu["user_usec"] / 1e6 / seconds,
        "db_sys_cores": cpu["sys_usec"] / 1e6 / seconds,
        "db_host_iowait_cores": db_host["host_iowait_jiffies"] / HOST_JIFFIES_HZ / seconds,
        "db_host_softirq_cores": db_host["host_softirq_jiffies"] / HOST_JIFFIES_HZ / seconds,
        "db_us": cpu["cpu_usec"] / int(row["completed"]),
        "db_rx_bytes_per_query": db_net["rx_bytes"] / int(row["completed"]),
        "db_tx_bytes_per_query": db_net["tx_bytes"] / int(row["completed"]),
        "db_processes": db_median("processes"),
        "db_load1": db_median("load1"),
        "db_memory_mib": db_median("memory_kib") / 1024,
        "steady_rss_mib": (median(client_rss) if client_rss else float(row["rss_kib"])) / 1024,
        "db_peak_window_cores": peak_window_cores,
        "db_point_near_connections_fraction": point_fraction,
        "db_saturated_sample_fraction": saturated_seconds / observed_seconds,
        "db_observed_seconds": observed_seconds, "db_sample_coverage": observed_seconds / seconds,
        "client_sample_coverage": client_span / seconds if windows else None,
        "client_max_sample_gap_ms": client_max_gap if windows else None,
        "client_max_edge_gap_ms": client_edge_gap if windows else None,
        "resource_windows": windows,
    }
    for key in ("rss_sum", "pss_sum"):
        values = [database[f"{key}_kib"][i] for indices in db_ranges for i in indices]
        finite = [value for value in values if math.isfinite(value)]
        # 允许 clock_probe / autovacuum 导致的偶发单 tick PID 变动留空；
        # 仅当有效样本覆盖率 >= 80% 时取有限样本中位数，覆盖不足时仍置空。
        result[f"db_{key}_mib"] = (
            median(finite) / 1024
            if values and len(finite) / len(values) >= RESIDENT_MEMORY_MIN_COVERAGE
            else None
        )
    if plan:
        result.update(
            segments=plan["count"],
            inclusive_rate=int(row["completed"]) * 1e9 / plan["wall_ns"],
            inclusive_batches_s=int(row["latency_samples"]) * 1e9 / plan["wall_ns"],
            inclusive_payload_bytes_s=int(row["payload_bytes"]) * 1e9 / plan["wall_ns"],
        )
    return result


def build_entries(
    rows: list[dict[str, str]],
    database: dict[str, list[float]],
    raw_dir: Path | None,
    clock_offset_ms: float | ClockAlignment,
    db_cpu_budget: float | None,
    client_hz: float | None = None,
) -> tuple[dict[tuple[str, str, int, int], list[dict[str, object]]], list[str], Iterator[dict[str, object]]]:
    groups: dict[tuple[str, str, int, int], list[dict[str, object]]] = {}
    warnings: list[str] = []
    round_counters: dict[tuple[str, str, int, int], int] = {}
    saturated_configs: set[tuple[str, str, int, int]] = set()
    db_cpu_budget = measured_cpu_budget(database, db_cpu_budget)
    sat_threshold = db_cpu_budget * 0.92

    for row in rows:
        workload = row["workload"]
        client = row["client"]
        inflight = int(row["inflight"])
        concurrency = int(row["concurrency"])
        started = float(row["started_unix_ms"])
        finished = float(row["finished_unix_ms"])
        completed = int(row["completed"])
        payload_bytes = int(row["payload_bytes"])
        key = (workload, client, inflight, concurrency)
        round_idx = round_counters.get(key, 0) + 1
        round_counters[key] = round_idx

        if finished <= started:
            fail(f"{workload}/{client} 第 {round_idx} 轮的墙钟无法与数据库采样对齐")

        window = int(row["elapsed_ns"]) / 1_000_000_000
        resources = _round_resources(
            row, raw_dir, round_idx, database, clock_offset_ms, sat_threshold, client_hz=client_hz
        )
        is_saturated = int(resources["db_peak_window_cores"] >= sat_threshold)
        if is_saturated:
            saturated_configs.add(key)

        user_cpu_s = float(row["user_cpu_s"])
        sys_cpu_s = float(row["sys_cpu_s"])
        syscr = float(row["syscr"])
        syscw = float(row["syscw"])
        alloc_count = int(row["alloc_count"]) if row["alloc_count"] else None
        alloc_bytes = int(row["alloc_bytes"]) if row["alloc_bytes"] else None
        if (alloc_count is None) != (alloc_bytes is None):
            fail("分配计数和字节数必须同时可用")

        entry: dict[str, object] = {
            "round": round_idx,
            "started": started,
            "finished": finished,
            "window": window,
            "connections": int(row["connections"]),
            "workers": int(row["workers"]),
            "rate": float(row["rate"]),
            "completed": completed,
            "latency_samples": int(row["latency_samples"]),
            "payload_bytes": payload_bytes,
            "payload_mib_s": (payload_bytes / (1024.0 * 1024.0)) / window if window > 0 else 0.0,
            "rx": float(row["rx_bytes_per_query"]),
            "tx": float(row["tx_bytes_per_query"]),
            "client_cores": float(row["client_cores"]),
            "client_user_cores": user_cpu_s / window if window > 0 else 0.0,
            "client_sys_cores": sys_cpu_s / window if window > 0 else 0.0,
            "client_us": float(row["client_us_per_query"]),
            "read_write_calls_per_op": (syscr + syscw) / completed,
            "allocs_per_op": alloc_count / completed if alloc_count is not None else None,
            "alloc_bytes_per_op": alloc_bytes / completed if alloc_bytes is not None else None,
            "rss_mib": float(row["rss_kib"]) / 1024.0,
            "voluntary": float(row["voluntary_switches"]),
            "involuntary": float(row["involuntary_switches"]),
            **resources,
            "db_saturated": is_saturated,
            "db_cpu_budget_cores": db_cpu_budget,
            "db_cpu_mask_hex": format(recorded_cpu_mask(database), "x"),
        }
        for name, _, _ in PERCENTILES:
            entry[name] = float(row[f"{name}_ns"]) / 1e3
        entry["max_us"] = float(row["max_ns"]) / 1e3
        entry["mean_us"] = float(row["mean_ns"]) / 1e3
        groups.setdefault(key, []).append(entry)

    if saturated_configs:
        labels = ", ".join(f"{c}(d={d},c={k})" for _, c, d, k in sorted(saturated_configs))
        warnings.append(
            f"以下配置已触及数据库 CPU >=92% 饱和线（预算 {db_cpu_budget:.1f} 核），这些结果不能单独作为客户端上限，需要在更充足的数据库资源下复测：{labels}。"
        )

    ts_rows = extract_representative_timeseries(
        groups, database, clock_offset_ms, client_hz=client_hz
    )
    return groups, warnings, ts_rows


def extract_representative_timeseries(
    groups: dict[tuple[str, str, int, int], list[dict[str, object]]],
    database: dict[str, list[float]],
    clock_offset_ms: float | ClockAlignment,
    client_hz: float | None = None,
) -> Iterator[dict[str, object]]:
    """为每个配置取吞吐居中的代表轮，经时钟偏移校准后对齐客户端与数据库 200 ms 时序。"""
    hz = float(client_hz) if client_hz and client_hz > 0 else HOST_JIFFIES_HZ
    db_times = database["unix_ms"]
    for (workload, client, inflight, concurrency), entries in sorted(
        groups.items(),
        key=lambda item: (
            item[0][0],
            CLIENT_ORDER.index(item[0][1]) if item[0][1] in CLIENT_ORDER else 999,
            item[0][2],
            item[0][3],
        ),
    ):
        valid = sorted((e for e in entries if e["resource_windows"]), key=lambda e: float(e["rate"]))
        if not valid:
            continue
        rep = valid[len(valid) // 2]
        for segment, start, end, path in rep["resource_windows"]:
            db_first = bisect_left(db_times, db_time(start, clock_offset_ms))
            db_last = bisect_right(db_times, db_time(end, clock_offset_ms)) - 1
            samples = (item for item in client_samples(path) if start <= item["unix_ms"] <= end)
            for old, new in pairwise(samples):
                lower, upper = old["unix_ms"], new["unix_ms"]
                if upper <= lower:
                    fail("客户端资源时序墙钟倒退或重复")
                # 双侧只展示业务窗口中均有采样覆盖的部分。
                lower = max(lower, client_time(db_times[db_first], clock_offset_ms))
                upper = min(upper, client_time(db_times[db_last], clock_offset_ms))
                if upper <= lower:
                    continue
                dt = (new["monotonic_ns"] - old["monotonic_ns"]) / 1e9
                if dt <= 0:
                    fail("客户端资源时序单调时钟倒退或重复")
                db0, db1 = db_time(lower, clock_offset_ms), db_time(upper, clock_offset_ms)
                cpu0 = interpolate(db_times, database["cpu_usec"], db0)
                cpu1 = interpolate(db_times, database["cpu_usec"], db1)
                user0 = interpolate(db_times, database["user_usec"], db0)
                user1 = interpolate(db_times, database["user_usec"], db1)
                sys0 = interpolate(db_times, database["sys_usec"], db0)
                sys1 = interpolate(db_times, database["sys_usec"], db1)
                mono0 = interpolate(db_times, database["monotonic_ns"], db0)
                mono1 = interpolate(db_times, database["monotonic_ns"], db1)
                if mono1 <= mono0 or cpu1 < cpu0 or user1 < user0 or sys1 < sys0:
                    fail("数据库时序时钟或 CPU 计数无效")
                db_pos = bisect_right(db_times, db1) - 1
                resident = {}
                for metric in ("rss_sum", "pss_sum"):
                    sampled = database[f"{metric}_kib"][db_pos] if db_pos >= 0 and db_times[db_pos] > db0 else math.nan
                    resident[f"db_{metric}_mib"] = round(sampled / 1024, 2) if math.isfinite(sampled) else None
                db_memory = interpolate(db_times, database["memory_kib"], db1)
                db_iowait0 = interpolate(db_times, database["host_iowait_jiffies"], db0)
                db_iowait1 = interpolate(db_times, database["host_iowait_jiffies"], db1)
                db_softirq0 = interpolate(db_times, database["host_softirq_jiffies"], db0)
                db_softirq1 = interpolate(db_times, database["host_softirq_jiffies"], db1)
                db_rx0 = interpolate(db_times, database["rx_bytes"], db0)
                db_rx1 = interpolate(db_times, database["rx_bytes"], db1)
                db_tx0 = interpolate(db_times, database["tx_bytes"], db0)
                db_tx1 = interpolate(db_times, database["tx_bytes"], db1)
                db_dt = (mono1 - mono0) / 1e9
                yield {
                    "workload": workload, "client": client, "inflight": inflight, "concurrency": concurrency,
                    "round": rep["round"], "segment": segment,
                    "rel_sec": round((upper - float(rep["started"])) / 1000, 3),
                    "client_cores": round((new["cpu_usec"] - old["cpu_usec"]) / 1e6 / dt, 3),
                    "client_user_cores": round((new["user_usec"] - old["user_usec"]) / 1e6 / dt, 3),
                    "client_sys_cores": round((new["sys_usec"] - old["sys_usec"]) / 1e6 / dt, 3),
                    "client_host_iowait_cores": round(max(0, new["host_iowait_jiffies"] - old["host_iowait_jiffies"]) / hz / dt, 3),
                    "client_host_softirq_cores": round(max(0, new["host_softirq_jiffies"] - old["host_softirq_jiffies"]) / hz / dt, 3),
                    "client_rss_mib": round(new["rss_kib"] / 1024, 2),
                    "client_rx_mib_s": round((new["rx_bytes"] - old["rx_bytes"]) / (2**20 * dt), 2),
                    "client_tx_mib_s": round((new["tx_bytes"] - old["tx_bytes"]) / (2**20 * dt), 2),
                    "db_cores": round((cpu1 - cpu0) * 1000 / (mono1 - mono0), 3),
                    "db_user_cores": round((user1 - user0) * 1000 / (mono1 - mono0), 3),
                    "db_sys_cores": round((sys1 - sys0) * 1000 / (mono1 - mono0), 3),
                    "db_host_iowait_cores": round(max(0.0, db_iowait1 - db_iowait0) * 1e9 / (HOST_JIFFIES_HZ * (mono1 - mono0)), 3),
                    "db_host_softirq_cores": round(max(0.0, db_softirq1 - db_softirq0) * 1e9 / (HOST_JIFFIES_HZ * (mono1 - mono0)), 3),
                    "db_rx_mib_s": round(max(0.0, db_rx1 - db_rx0) / (2**20 * db_dt), 2),
                    "db_tx_mib_s": round(max(0.0, db_tx1 - db_tx0) / (2**20 * db_dt), 2),
                    "db_memory_mib": round(db_memory / 1024, 2), **resident,
                }


def summarize_groups(
    groups: dict[tuple[str, str, int, int], list[dict[str, object]]],
) -> list[dict[str, object]]:
    summaries: list[dict[str, object]] = []
    for (workload, client, inflight, concurrency), entries in groups.items():
        samples = median_int([int(e["completed"]) for e in entries])
        summary: dict[str, object] = {
            "workload": workload,
            "client": client,
            "connections": int(entries[0]["connections"]),
            "workers": int(entries[0]["workers"]),
            "inflight": inflight,
            "concurrency": concurrency,
            "rounds": len(entries),
            "samples": samples,
            "payload_bytes": median_int([int(e["payload_bytes"]) for e in entries]),
        }
        for f in (
            "rate",
            "payload_mib_s",
            "client_cores",
            "client_user_cores",
            "client_sys_cores",
            "client_us",
            "read_write_calls_per_op",
            "rx",
            "tx",
            "rss_mib",
            "steady_rss_mib",
            "voluntary",
            "involuntary",
            "db_cores",
            "db_user_cores",
            "db_sys_cores",
            "db_host_iowait_cores",
            "db_host_softirq_cores",
            "db_us",
            "db_rx_bytes_per_query",
            "db_tx_bytes_per_query",
            "db_memory_mib",
            "db_processes",
            "db_load1",
            "max_us",
            "mean_us", "db_observed_seconds", "db_sample_coverage", "db_saturated_sample_fraction",
        ):
            summary[f] = median([float(e[f]) for e in entries])
        for field in ("allocs_per_op", "alloc_bytes_per_op"):
            available = [value for entry in entries if (value := entry[field]) is not None]
            if available and len(available) != len(entries):
                fail("同一配置混用了开启和关闭分配计数的轮次")
            summary[field] = median(available) if available else None
        for field in ("client_host_iowait_cores", "client_host_softirq_cores", "db_rss_sum_mib", "db_pss_sum_mib"):
            values = [entry[field] for entry in entries]
            summary[field] = median(values) if all(v is not None for v in values) else None
        summary["db_peak_window_cores"] = max(e["db_peak_window_cores"] for e in entries)
        fractions = [e.get("db_point_near_connections_fraction") for e in entries]
        summary["db_point_near_connections_fraction_max"] = max((v for v in fractions if v is not None), default=None)
        summary["db_point_backend_limit_hint"] = any_backend_hint(fractions)
        for field, aggregate in (("client_sample_coverage", min), ("client_max_sample_gap_ms", max),
                                 ("client_max_edge_gap_ms", max)):
            values = [e[field] for e in entries]
            summary[field] = aggregate(values) if all(v is not None for v in values) else None
        summary["rate_min"] = min(float(e["rate"]) for e in entries)
        summary["rate_max"] = max(float(e["rate"]) for e in entries)
        summary["db_cpu_budget_cores"] = entries[0]["db_cpu_budget_cores"]
        summary["db_cpu_mask_hex"] = entries[0]["db_cpu_mask_hex"]
        summary["db_saturated"] = 1 if any(int(e["db_saturated"]) for e in entries) else 0
        for name, _, _ in PERCENTILES:
            summary[name] = median([float(e[name]) for e in entries])
        minimum_samples = min(int(e.get("latency_samples", e["completed"])) for e in entries)
        summary["last_resolvable"] = "—"
        for name, numerator, denominator in PERCENTILES:
            resolved = percentile_resolvable(minimum_samples, numerator, denominator)
            summary[f"resolvable_{name}"] = int(resolved)
            if resolved:
                summary["last_resolvable"] = name if len(name) == 3 else name[:3] + "." + name[3:]
        if workload == "copy_in":
            for field in ("segments", "inclusive_rate", "inclusive_payload_bytes_s"):
                summary[field] = median([entry[field] for entry in entries])
            summary["inclusive_batches_s"] = median(
                [entry.get("inclusive_batches_s", entry["inclusive_rate"]) for entry in entries]
            )
        summaries.append(summary)

    order = {c: i for i, c in enumerate(CLIENT_ORDER)}
    summaries.sort(
        key=lambda s: (
            str(s["workload"]),
            int(s["inflight"]),
            int(s["concurrency"]),
            order.get(str(s["client"]), len(CLIENT_ORDER)),
        )
    )
    return summaries


def fmt_us(v: float) -> str:
    if v >= 1000:
        return f"{v:,.0f}"
    if v >= 10:
        return f"{v:.1f}"
    return f"{v:.2f}"


def format_optional(value, digits):
    return "" if value is None else f"{value:.{digits}f}"


def protocol_policy(client, workload):
    # 以下为本仓适配器和已锁定驱动的启动请求；数据库版本本身不能标识请求的 Wire 版本。
    if client not in CLIENT_ORDER:
        return "", ""
    v32 = (
        (client.startswith("compio") and client not in ("compio-sync", "compio-bridge"))
        or client.startswith("zero-compio")
        or client.startswith("pgx")
        or client == "diesel-sync-copy"
    )
    tls = ""
    if workload in ("tls", "tls_connect"):
        tls = "SCRAM-SHA-256" if client in ("sqlx", "sqlx-pool", "seaorm") else "SCRAM-SHA-256-PLUS"
    return ("3.2" if v32 else "3.0"), tls


def write_summary(
    summaries: list[dict[str, object]],
    path: Path,
    phase: str,
    copy_out_rows: int,
    copy_in_rows: int = 1000,
) -> None:
    fields = [
        "phase",
        "workload",
        "client",
        "wire_request", "tls_auth_policy",
        "connections",
        "workers",
        "inflight",
        "concurrency",
        "rounds",
        "samples",
        "payload_bytes",
        "last_resolvable",
        "sample_unit",
        "segments", "inclusive_batches_s", "inclusive_payload_bytes_s", "db_observed_seconds", "db_sample_coverage",
        "client_sample_coverage", "client_max_sample_gap_ms", "client_max_edge_gap_ms",
        "requests_s",
        "sql_statements_s",
        "payload_bytes_s",
        "rate",
        "rate_min",
        "rate_max",
        "payload_mib_s",
        "mean_us",
    ]
    fields += [f"{name}_us" for name, _, _ in PERCENTILES]
    fields += ["max_us"] + [f"resolvable_{name}" for name, _, _ in EXTREME_PERCENTILES]
    fields += [
        "client_cores",
        "client_user_cores",
        "client_sys_cores",
        "client_host_iowait_cores",
        "client_host_softirq_cores",
        "client_us_per_query",
        "read_write_calls_per_op",
        "allocs_per_op",
        "alloc_bytes_per_op",
        "rx_bytes_per_query",
        "tx_bytes_per_query",
        "rss_mib",
        "steady_rss_mib",
        "voluntary_switches",
        "involuntary_switches",
        "db_cores",
        "db_user_cores",
        "db_sys_cores",
        "db_host_iowait_cores",
        "db_host_softirq_cores",
        "db_us_per_query",
        "db_rx_bytes_per_query",
        "db_tx_bytes_per_query",
        "db_memory_mib",
        "db_processes",
        "db_load1",
        "db_rss_sum_mib",
        "db_pss_sum_mib",
        "db_cpu_budget_cores", "db_cpu_mask_hex", "db_peak_window_cores", "db_saturated_sample_fraction",
        "db_point_near_connections_fraction_max", "db_point_backend_limit_hint",
        "db_saturated",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for s in summaries:
            row = {k: s[k] for k in ("workload", "client", "connections", "workers", "inflight", "concurrency", "rounds", "samples", "payload_bytes", "last_resolvable")}
            row["phase"] = phase
            workload = s["workload"]
            row["wire_request"], row["tls_auth_policy"] = protocol_policy(str(s["client"]), workload)
            row["sample_unit"] = {"copy_in": "committed_row", "copy_out": "delivered_row", "write": "transaction"}.get(workload, "query")
            divisor = copy_out_rows if workload == "copy_out" else (copy_in_rows if workload == "copy_in" else 1)
            requests_s = float(s["rate"]) / divisor
            row["requests_s"] = f"{requests_s:.3f}"
            row["sql_statements_s"] = f"{requests_s * (3 if workload == 'write' else 1):.3f}"
            if workload == "tls_connect":
                row["sample_unit"] = "orm_ready" if s["client"] in ("diesel", "seaorm") else "authenticated_connection"
                row["sql_statements_s"] = ""
            for field in ("db_peak_window_cores", "db_saturated_sample_fraction", "db_observed_seconds", "db_sample_coverage"):
                row[field] = f"{s[field]:.6f}"
            for field in ("client_sample_coverage", "client_max_sample_gap_ms", "client_max_edge_gap_ms"):
                row[field] = format_optional(s[field], 6)
            if workload == "copy_in":
                row["segments"] = int(round(float(s["segments"])))
                inclusive_batches = float(s.get("inclusive_batches_s", float(s["inclusive_rate"]) / copy_in_rows))
                row["inclusive_batches_s"] = f"{inclusive_batches:.3f}"
                row["inclusive_payload_bytes_s"] = f"{s['inclusive_payload_bytes_s']:.3f}"
            row["payload_bytes_s"] = f"{float(s['payload_mib_s']) * (1024 ** 2):.3f}"
            row["rate"] = f"{float(s['rate']):.2f}"
            row["rate_min"] = f"{float(s['rate_min']):.2f}"
            row["rate_max"] = f"{float(s['rate_max']):.2f}"
            row["payload_mib_s"] = f"{float(s['payload_mib_s']):.3f}"
            row["mean_us"] = f"{float(s['mean_us']):.3f}"
            row["max_us"] = f"{float(s['max_us']):.3f}"
            for name, _, _ in PERCENTILES:
                row[f"{name}_us"] = f"{float(s[name]):.3f}" if s[f"resolvable_{name}"] else ""
            for name, _, _ in EXTREME_PERCENTILES:
                row[f"resolvable_{name}"] = int(s[f"resolvable_{name}"])
            row["client_cores"] = f"{float(s['client_cores']):.2f}"
            row["client_user_cores"] = f"{float(s['client_user_cores']):.2f}"
            row["client_sys_cores"] = f"{float(s['client_sys_cores']):.2f}"
            row["client_host_iowait_cores"] = format_optional(s["client_host_iowait_cores"], 3)
            row["client_host_softirq_cores"] = format_optional(s["client_host_softirq_cores"], 3)
            row["client_us_per_query"] = f"{float(s['client_us']):.3f}"
            row["read_write_calls_per_op"] = f"{float(s['read_write_calls_per_op']):.3f}"
            row["allocs_per_op"] = format_optional(s["allocs_per_op"], 3)
            row["alloc_bytes_per_op"] = format_optional(s["alloc_bytes_per_op"], 1)
            row["rx_bytes_per_query"] = f"{float(s['rx']):.1f}"
            row["tx_bytes_per_query"] = f"{float(s['tx']):.1f}"
            row["rss_mib"] = f"{float(s['rss_mib']):.2f}"
            row["steady_rss_mib"] = f"{float(s['steady_rss_mib']):.2f}"
            row["voluntary_switches"] = int(round(float(s["voluntary"])))
            row["involuntary_switches"] = int(round(float(s["involuntary"])))
            row["db_cores"] = f"{float(s['db_cores']):.2f}"
            row["db_user_cores"] = f"{float(s['db_user_cores']):.2f}"
            row["db_sys_cores"] = f"{float(s['db_sys_cores']):.2f}"
            row["db_host_iowait_cores"] = f"{float(s['db_host_iowait_cores']):.3f}"
            row["db_host_softirq_cores"] = f"{float(s['db_host_softirq_cores']):.3f}"
            row["db_us_per_query"] = f"{float(s['db_us']):.3f}"
            row["db_rx_bytes_per_query"] = f"{float(s['db_rx_bytes_per_query']):.1f}"
            row["db_tx_bytes_per_query"] = f"{float(s['db_tx_bytes_per_query']):.1f}"
            row["db_memory_mib"] = f"{float(s['db_memory_mib']):.1f}"
            for field in ("db_rss_sum_mib", "db_pss_sum_mib"):
                row[field] = format_optional(s[field], 2)
            row["db_processes"] = f"{float(s['db_processes']):.1f}"
            row["db_load1"] = f"{float(s['db_load1']):.2f}"
            row["db_cpu_budget_cores"] = s["db_cpu_budget_cores"]
            row["db_cpu_mask_hex"] = s["db_cpu_mask_hex"]
            row["db_point_near_connections_fraction_max"] = format_optional(s["db_point_near_connections_fraction_max"], 6)
            hint = s["db_point_backend_limit_hint"]
            row["db_point_backend_limit_hint"] = int(hint) if hint is not None else ""
            row["db_saturated"] = int(s["db_saturated"])
            writer.writerow(row)


def write_timeseries(ts_rows: Iterator[dict[str, object]], path: Path) -> int:
    first = next(ts_rows, None)
    if first is None:
        return 0
    count = 1
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        staged = Path(directory) / "timeseries.csv"
        with staged.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(first))
            writer.writeheader()
            writer.writerow(first)
            for row in ts_rows:
                writer.writerow(row)
                count += 1
        staged.replace(path)
    return count


def append_throughput_rows(lines: list[str], rows: list[dict[str, object]]) -> None:
    lines.extend([
        "| 负载 | 客户端 | Wire 请求 | TLS 认证策略 | 连接 | 在途 | 并发 | 轮数 | 样本中位数 | 吞吐（ops/s） | 载荷 MiB/s | 均值 | p50 | p90 | p99 | p99.9 | p99.99 | p99.999 | p99.9999 | p99.99999 | p99.999999 | max | 可分辨分位 |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ])
    for s in rows:
        cells = []
        for name, _, _ in PERCENTILES:
            if int(s[f"resolvable_{name}"]) == 0:
                cells.append("—")
            else:
                cells.append(fmt_us(float(s[name])))
        max_cell = fmt_us(float(s["max_us"]))
        sat_tag = " [DB CPU 达到 92%]" if int(s["db_saturated"]) else ""
        wire, tls = protocol_policy(str(s["client"]), s["workload"])
        lines.append(
            "| {wl} | {cl}{sat} | {wire} | {tls} | {co} | {d} | {conc} | {r} | {samp:,} | {rate:,.0f} ({rmin:,.0f}–{rmax:,.0f}) | {mib:.2f} | {mean} | {p} | {mx} | {last} |".format(
                wl=s["workload"], wire=wire or "—", tls=tls or "—",
                cl=display_name(s["client"], s["workload"], s["inflight"]),
                sat=sat_tag,
                co=s["connections"],
                d=s["inflight"],
                conc=s["concurrency"],
                r=s["rounds"],
                samp=int(s["samples"]),
                rate=float(s["rate"]),
                rmin=float(s["rate_min"]),
                rmax=float(s["rate_max"]),
                mib=float(s["payload_mib_s"]),
                mean=fmt_us(float(s["mean_us"])),
                p=" | ".join(cells),
                mx=max_cell,
                last=s["last_resolvable"],
            )
        )


def write_tables(
    summaries: list[dict[str, object]],
    warnings: list[str],
    offset_note: str,
    path: Path,
    phase: str,
) -> None:
    lines = [
        f"# 对照基准汇总{f'（阶段 {phase}）' if phase else ''}",
        "",
    ]
    is_dual_conc = (
        phase == "concurrency"
        and any(int(s["inflight"]) == 1 for s in summaries)
        and any(int(s["inflight"]) > 1 for s in summaries)
    )
    if phase == "tls_connect":
        for orm, label in ((False, "驱动登录就绪"), (True, "ORM 可用")):
            subset = [s for s in summaries if (s["client"] in ("diesel", "seaorm")) == orm]
            if subset:
                lines.extend(["", f"## {label}（连接/s）", ""])
                append_throughput_rows(lines, subset)
    elif is_dual_conc:
        lines.extend(["## 赛道 A：独占连接池（每连接在途 D=1）", ""])
        append_throughput_rows(lines, [s for s in summaries if int(s["inflight"]) == 1])
        lines.extend(["", "## 赛道 B：多路复用 / 批式流水线调度（每连接在途 D>1）", ""])
        append_throughput_rows(lines, [s for s in summaries if int(s["inflight"]) > 1])
    else:
        lines.extend(["## 吞吐、样本量与延迟（µs）", ""])
        append_throughput_rows(lines, summaries)

    if phase == "copy_in":
        lines.extend(["", "## COPY IN 导入与分段核验", "", "每批时延止于驱动报告导入行数。分段维护包括独立会话核对可见行数、清表和检查点。",
                      "", "| 客户端 | 驱动报告导入（行/s） | 含段间维护（行/s） | 含维护载荷（MiB/s） |",
                      "| --- | ---: | ---: | ---: |"])
        for s in summaries:
            name = display_name(s["client"], s["workload"], s["inflight"])
            lines.append(f"| {name} | {s['rate']:,.0f} | {s['inclusive_rate']:,.0f} | {s['inclusive_payload_bytes_s'] / 2**20:.2f} |")
    lines.extend([
        "",
        "## 客户端与数据库资源开销",
        "",
        "| 负载 | 客户端 | 在途 | 并发 | 客户端核 (user/sys) | 客户端整机 iowait/softirq | 客户端 µs/op | read/write 调用/op | alloc/op | alloc B/op | 峰值/稳态 RSS (MiB) | RX/TX B/op | 上下文切换 | DB 核 (user/sys) | DB 整机 iowait/softirq | DB µs/op | DB RX/TX B/op | DB cgroup 内存 (MiB) | DB RSS/PSS 求和 (MiB) | DB CPU 达到预算的 92% |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ])
    for s in summaries:
        ctx = int(round(float(s["voluntary"]) + float(s["involuntary"])))
        lines.append(
            "| {wl} | {cl} | {d} | {conc} | {cc:.2f} ({cu_c:.2f}/{cs_c:.2f}) | {ciow}/{csir} | {cu} | {sc:.3f} | {al} | {ab} | {pr:.1f}/{sr:.1f} | {rx:.1f}/{tx:.1f} | {ctx:,} | {dc:.2f} ({du_c:.2f}/{ds_c:.2f}) | {diow:.2f}/{dsir:.2f} | {du} | {dbrx:.1f}/{dbtx:.1f} | {dr:.0f} | {drss}/{dpss} | {sat} |".format(
                wl=s["workload"],
                cl=display_name(s["client"], s["workload"], s["inflight"]),
                d=s["inflight"],
                conc=s["concurrency"],
                cc=float(s["client_cores"]),
                cu_c=float(s["client_user_cores"]),
                cs_c=float(s["client_sys_cores"]),
                ciow=format_optional(s["client_host_iowait_cores"], 2) or "—",
                csir=format_optional(s["client_host_softirq_cores"], 2) or "—",
                cu=fmt_us(float(s["client_us"])),
                sc=float(s["read_write_calls_per_op"]),
                al=format_optional(s["allocs_per_op"], 2) or "—",
                ab=format_optional(s["alloc_bytes_per_op"], 0) or "—",
                pr=float(s["rss_mib"]),
                sr=float(s["steady_rss_mib"]),
                rx=float(s["rx"]),
                tx=float(s["tx"]),
                ctx=ctx,
                dc=float(s["db_cores"]),
                du_c=float(s["db_user_cores"]),
                ds_c=float(s["db_sys_cores"]),
                diow=float(s["db_host_iowait_cores"]),
                dsir=float(s["db_host_softirq_cores"]),
                du=fmt_us(float(s["db_us"])),
                dbrx=float(s["db_rx_bytes_per_query"]),
                dbtx=float(s["db_tx_bytes_per_query"]),
                dr=float(s["db_memory_mib"]),
                drss=format_optional(s["db_rss_sum_mib"], 1) or "—",
                dpss=format_optional(s["db_pss_sum_mib"], 1) or "—",
                sat="是" if int(s["db_saturated"]) else "否",
            )
        )
    lines.extend(["", "## 数据质量与校准", "", f"- 跨机时钟偏移（DB - Client）：{offset_note}"])
    pressured = [f"{s['client']}（C={s['connections']}、D={s['inflight']}、K={s['concurrency']}）"
                 for s in summaries if s.get("db_point_backend_limit_hint")]
    if pressured:
        lines.append("- 以下固定主键点查在至少一轮中，服务进程组 CPU 持续接近连接数。"
                     "请以更多连接复测吞吐和两端 CPU 后再判断客户端上限。进程组计数包含数据库后台任务。"
                     + "、".join(pressured))
    if warnings:
        lines.extend(f"- {w}" for w in warnings)
    elif not pressured:
        lines.append("- 未发现数据质量告警。")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    args = parse_args()
    input_path = Path(args.input)
    db_path = Path(args.db_csv)
    raw_dir = Path(args.raw_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    suffix = f"-{args.phase}" if args.phase else ""

    clock_offset_ms, offset_note = detect_clock_offset_ms(input_path, args.phase, args.clock_offset_ms)
    rows = load_rows(input_path)
    manifest = input_path.parent / f"run{suffix}.txt"
    parameters = phase_parameters(manifest)
    build_info.check_archive(input_path.parent, parameters)
    copy_out_rows, has_heap = check_phase(rows, manifest)
    verify_rounds(rows, raw_dir, manifest)
    database = load_db(db_path)
    verify_db_cpu_affinity(parameters, database)
    client_hz = float(parameters["CLIENT_CLK_TCK"]) if parameters.get("CLIENT_CLK_TCK") else None
    groups, warnings, ts_rows = build_entries(
        rows, database, raw_dir, clock_offset_ms, args.db_cpu_budget, client_hz=client_hz
    )
    if db_bottlenecks.PROFILE_COLUMN in database:
        try:
            db_bottlenecks.write_report(db_bottlenecks.archive_path(db_path), database,
                                        diagnostic_rounds(rows, raw_dir, clock_offset_ms),
                                        out_dir / f"bottlenecks{suffix}.csv",
                                        expected_target=db_bottlenecks.phase_target(parameters))
        except (OSError, EOFError, ValueError, TypeError, KeyError) as exc:
            fail(f"数据库瓶颈诊断无法归入本阶段：{exc}")
    if has_heap:
        write_heap_series(rows, raw_dir, out_dir / f"heap-timeseries{suffix}.csv")
    count = write_timeseries(ts_rows, out_dir / f"timeseries{suffix}.csv")
    summaries = summarize_groups(groups)
    copy_in_rows = int(parameters.get("COPY_IN_ROWS", 1000))
    write_summary(
        summaries,
        out_dir / f"summary{suffix}.csv",
        args.phase,
        copy_out_rows,
        copy_in_rows=copy_in_rows,
    )
    write_tables(summaries, warnings, offset_note, out_dir / f"tables{suffix}.md", args.phase)
    print(f"写入 {out_dir / f'summary{suffix}.csv'}（{len(summaries)} 组配置，{count} 条时序采样）")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--round-order"]:
        configs, connections, seed, phase, number = sys.argv[2:]
        print(",".join(round_order(configs, int(connections), seed, phase, int(number))))
    elif sys.argv[1:2] == ["--csv-header"]:
        print(",".join(CSV_HEADER))
    elif sys.argv[1:] == ["--min-samples"]:
        print(MIN_SAMPLES)
    elif sys.argv[1:2] == ["--check-copy-warmup"]:
        check_copy_warmup(sys.argv[2:])
    elif sys.argv[1:2] == ["--segment-duration"]:
        segment_duration(sys.argv[2:])
    elif sys.argv[1:2] == ["--merge-copy"]:
        merge_copy(sys.argv[2:])
    elif sys.argv[1:2] == ["--check-row"]:
        check_row(sys.argv[2:])
    elif sys.argv[1:2] == ["--check-heap"]:
        measured = load_rows(Path(sys.argv[3]))
        if len(measured) != 1:
            fail("每轮堆时序须对应一条测量记录")
        validate_observations(measured[0], 1)
        for _ in heap_samples(Path(sys.argv[2]), measured[0]):
            pass
    else:
        main()
