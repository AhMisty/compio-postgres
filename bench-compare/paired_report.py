#!/usr/bin/env python3
"""把两端已归档的 perf 与 libc 采样归入正式轮次的业务窗口。"""

import argparse
from collections import Counter
import csv
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile

import summarize


MS = 1_000_000
SECOND = 1_000_000_000
PERF = ("syscalls", "switches", "migrations")
PREFIX = ["received_unix_ms", "received_monotonic_ns"]
PERF_FIELDS = PREFIX + ["perf_interval_end_seconds", "count_in_interval", "running_percent"]
LIBC_FIELDS = PREFIX + ["entry_count_total", "requested_bytes_total"]
IDENTITY = ("workload", "client", "connections", "workers", "inflight", "concurrency", "round")
FIELDS = (*IDENTITY, "role", "probe", "time_basis", "cgroup_inode", "probe_status", "probe_reason",
          "window_status", "business_seconds", "probe_window_seconds", "covered_seconds", "uncovered_seconds", "coverage",
          "covered_lower_seconds", "covered_upper_seconds", "coverage_lower", "coverage_upper", "collector_invalid_samples",
          "included_intervals", "excluded_boundary_intervals", "excluded_gap_intervals", "counter_resets",
          "perf_reported_events", "libc_entry_calls", "libc_requested_bytes",
          "perf_min_running_pct", "perf_weighted_running_pct", "perf_origin_width_ms", "observed_clock_offset_span_ms")


def number(value):
    n = Decimal(value)
    if not n.is_finite() or n < 0:
        raise ValueError("计数或时间必须为有限非负值")
    return n


@dataclass
class Sample:
    wall: int
    mono: int
    end: int
    count: Decimal | int
    auxiliary: Decimal | int


def samples(path, perf, partial):
    """只忽略被中断文件末尾尚未完整写出的单行；此前完整的采样继续参与核验。"""
    with path.open(encoding="ascii", newline="") as source:
        header = next(csv.reader([source.readline()]), [])
        if header != (PERF_FIELDS if perf else LIBC_FIELDS):
            raise ValueError(f"{path.name} 表头不符")
        previous = None
        for line_no, line in enumerate(source, 2):
            if not line.endswith(("\n", "\r")):
                if partial:
                    break
                raise ValueError(f"{path.name} 第 {line_no} 行未写完整")
            try:
                fields = next(csv.reader([line]))
                wall, mono = int(fields[0]) * MS, int(fields[1])
                if perf:
                    _, _, raw_end, raw_count, raw_pct = fields
                    elapsed = number(raw_end) * SECOND
                    pct = number(raw_pct)
                    if not 0 < pct <= 100:
                        raise ValueError
                    current = Sample(wall, mono, int(elapsed), number(raw_count), pct)
                else:
                    _, _, calls, size = fields
                    current = Sample(wall, mono, mono, int(calls), int(size))
                if min(wall, mono, current.end, current.count, current.auxiliary) < 0 or (
                        previous is not None and (current.mono <= previous.mono or current.end <= previous.end)):
                    raise ValueError
            except (ValueError, IndexError, InvalidOperation, csv.Error) as err:
                raise ValueError(f"{path.name} 第 {line_no} 行计数或单调时钟无效") from err
            yield current
            previous = current


@dataclass
class Clocks:
    offset_low: int
    offset_high: int
    origin_low: int
    origin_high: int
    positive_count: bool


def clocks(path, perf, partial, started_ms, spec):
    n = 0
    positive = False
    first = last = None
    low = high = latest_origin = None
    for sample in samples(path, perf, partial):
        if first is None:
            first = sample
        last = sample
        offset = sample.wall - sample.mono
        low = offset if low is None else min(low, offset)
        high = offset if high is None else max(high, offset)
        limit = sample.mono - sample.end
        latest_origin = limit if latest_origin is None else min(latest_origin, limit)
        positive |= sample.count > 0
        n += 1
    if "samples" in spec and n != spec["samples"]:
        raise ValueError(f"{path.name} 记录数与采集器状态不符")
    if not n:
        return None
    # Unix 时间截断到毫秒，两次取时也有调度差。墙钟发生跳变时扩大整个文件的偏移包络。
    low, high = low - MS, high + MS
    for key, point in (("first_received", first), ("last_received", last)):
        for suffix, stamp in (("_unix_ms", point.wall // MS), ("_monotonic_ns", point.mono)):
            if key + suffix in spec and spec[key + suffix] != stamp:
                raise ValueError(f"{path.name} 的接收端点与采集器状态不符")
    earliest_origin = spec.get("launch_monotonic_ns", started_ms * MS - high)
    if type(earliest_origin) is not int:
        raise ValueError(f"{path.name} 的探针启动边界无效")
    latest_origin += MS
    if perf and earliest_origin > latest_origin:
        raise ValueError(f"{path.name} 的 perf 相对时间与采集器启动时间不相容")
    return Clocks(low, high, earliest_origin, latest_origin, positive)


@dataclass
class Interval:
    left: int
    right: int
    duration: int
    count: Decimal | int
    auxiliary: Decimal | int
    issue: str


def intervals(path, perf, partial, model, period):
    previous = None
    for sample in samples(path, perf, partial):
        if perf or previous is not None:
            start = previous.end if previous is not None else 0
            duration = sample.end - start
            # 缺项位置未单独落盘。宁可舍弃疑似跨过缺项的区间，也不把末行计数铺满整个空档。
            issue = "gap" if duration <= 0 or duration * 2 > period * 3 else ""
            if perf:
                left = model.origin_low + start - MS
                right = min(sample.mono, model.origin_high + sample.end + MS)
                count, auxiliary = sample.count, sample.auxiliary
            else:
                left, right = previous.mono, sample.mono
                count = sample.count - previous.count
                auxiliary = sample.auxiliary - previous.auxiliary
                if duration * 2 < period:
                    issue = "gap"
                if min(count, auxiliary) < 0:
                    issue = "reset"
            yield Interval(left + model.offset_low, right + model.offset_high,
                           duration, count, auxiliary, issue)
        previous = sample


def archive(directory, role):
    status = json.loads((directory / "status.json").read_text(encoding="utf-8"))
    if (status.get("role") != role or type(status.get("cgroup_inode")) is not int or status["cgroup_inode"] <= 0
            or type(status.get("interval_ms")) is not int or status["interval_ms"] <= 0
            or type(status.get("started_unix_ms")) is not int or type(status.get("finished_unix_ms")) is not int
            or not isinstance(status.get("probes"), dict)):
        raise ValueError(f"{role} 端角色、时钟或采集状态不符")
    return status


class Probe:
    def __init__(self, directory, status, name):
        self.name = name
        self.perf = name in PERF
        spec = status["probes"].get(name)
        if not isinstance(spec, dict):
            raise ValueError(f"{name} 缺少采集状态")
        self.status = spec["status"]
        self.reason = spec.get("reason") or ""
        self.rejected = spec.get("invalid_samples", 0 if self.status == "ok" else None)
        if self.rejected is not None and (type(self.rejected) is not int or self.rejected < 0):
            raise ValueError(f"{name} 的拒收样本数无效")
        self.inode = status["cgroup_inode"]
        self.model = None
        self.stream = iter(())
        path = directory / (name + ".csv")
        partial = (self.status in ("interrupted", "unavailable_or_partial")
                   or self.status == "reader_failed" and spec.get("samples", 0) > 0)
        if self.status == "ok" or partial:
            if path.is_file():
                self.model = clocks(path, self.perf, partial, status["started_unix_ms"], spec)
                if self.model and not self.perf and not self.model.positive_count:
                    self.model = None
                    self.reason = "no_matching_calls"
                elif self.model:
                    self.stream = intervals(path, self.perf, partial, self.model, status["interval_ms"] * MS)
            elif self.status == "ok":
                raise ValueError(f"{path.name} 的采集状态为成功但缺少原始 CSV")
        self.current = next(self.stream, None)

    def add_window(self, lower_ms, upper_ms, totals):
        lo, hi = math.ceil(lower_ms * MS), math.floor(upper_ms * MS)
        while (item := self.current) is not None and item.left < hi:
            self.current = next(self.stream, None)
            if item.right <= lo:
                continue
            if item.left < lo or item.right > hi:
                totals.boundary += 1
            elif item.issue == "gap":
                totals.gaps += 1
            elif item.issue == "reset":
                totals.resets += 1
            else:
                totals.used += 1
                totals.duration += item.duration
                totals.longest = max(totals.longest, item.duration)
                totals.count += item.count
                if self.perf:
                    totals.auxiliary += item.auxiliary * item.duration
                    totals.min_pct = min(totals.min_pct, item.auxiliary)
                else:
                    totals.auxiliary += item.auxiliary

    def close(self):
        if self.model:
            self.stream.close()


@dataclass
class Totals:
    duration: int = 0
    longest: int = 0
    used: int = 0
    gaps: int = 0
    boundary: int = 0
    resets: int = 0
    count: Decimal | int = 0
    auxiliary: Decimal | int = 0
    min_pct: Decimal | int = 100

    def result(self, probe, business, probe_window=None):
        span = self.duration / SECOND
        if probe_window is None:
            probe_window = business
        fraction = span / probe_window
        if span > probe_window + .001:
            raise ValueError("可归属区间时长超过业务窗口")
        # 缺失中间报告不会改变本行的 perf 计数，但本行实际计数区间可能短于相邻留存端点之差。
        # 每条未定位的拒收行至多使一个被纳入的跨度不确定。中断时采集器可能没有保存拒收总数。
        lower = span
        if probe.perf and probe.rejected != 0:
            lower = (0.0 if probe.rejected is None else
                     max(0, self.duration - probe.rejected * self.longest) / SECOND)
        known = lower == span
        model = probe.model
        return dict(probe=probe.name, time_basis="bounded_perf_origin" if probe.perf else "receipt_time",
                    cgroup_inode=probe.inode, probe_status=probe.status, probe_reason=probe.reason,
                    window_status=("no_coverage" if not self.used else "unknown_duration" if not known
                                   else "partial" if span < probe_window else "covered"),
                    business_seconds=business, probe_window_seconds=probe_window,
                    covered_seconds=span if known else None,
                    uncovered_seconds=max(0, probe_window-span) if known else None,
                    coverage=f"{fraction:.9f}" if known else None,
                    covered_lower_seconds=lower, covered_upper_seconds=span,
                    coverage_lower=f"{lower/probe_window:.9f}", coverage_upper=f"{fraction:.9f}",
                    collector_invalid_samples=probe.rejected, included_intervals=self.used,
                    excluded_boundary_intervals=self.boundary,
                    excluded_gap_intervals=self.gaps, counter_resets=self.resets,
                    perf_reported_events=self.count if self.used and probe.perf else None,
                    libc_entry_calls=self.count if self.used and not probe.perf else None,
                    libc_requested_bytes=self.auxiliary if self.used and not probe.perf else None,
                    perf_min_running_pct=self.min_pct if self.used and probe.perf else None,
                    perf_weighted_running_pct=(f"{self.auxiliary / self.duration:.4f}"
                                               if self.used and probe.perf and known else None),
                    perf_origin_width_ms=(model.origin_high-model.origin_low)/MS if model and probe.perf else None,
                    observed_clock_offset_span_ms=(model.offset_high-model.offset_low)/MS if model else None)


def report(input_path, client_dir, db_dir, output):
    match = re.fullmatch(r"all-([a-zA-Z0-9_-]+)\.csv", input_path.name)
    if not match:
        raise ValueError("输入须采用 all-<阶段>.csv 的正式归档文件名")
    phase = match[1]
    rows = summarize.load_rows(input_path)
    parameters = summarize.phase_parameters(input_path.with_name(f"run-{phase}.txt"))
    summarize.check_phase(rows, input_path.with_name(f"run-{phase}.txt"))
    if parameters.get("PHASE") != phase:
        raise ValueError("运行参数与阶段文件名不符")
    alignment, _ = summarize.detect_clock_offset_ms(input_path, phase, None)
    raw = input_path.with_name("raw-" + phase)
    results = []
    for role, directory in (("client", client_dir), ("database", db_dir)):
        status = archive(directory, role)
        expected = parameters.get("CLIENT_PROBE_SCOPE_SHA256" if role == "client" else "DB_OBSERVATION_TARGET")
        observed = status.get("scope_sha256" if role == "client" else "db_observation_target")
        if (not re.fullmatch(r"[a-f0-9]{64}", expected or "") or observed != expected
                or status.get("scope_verified") is not True):
            raise ValueError(f"{role} 端探针与业务测量的目标身份不符或缺少核验记录")
        probes = []
        try:
            libc = status["probes"].get("libc", {"status": "not_requested"})
            names = (*PERF, "libc") if role == "database" or libc["status"] != "not_requested" else PERF
            for name in names:
                probes.append(Probe(directory, status, name))
            preceding = None
            clock = alignment if role == "database" else 0
            rounds = Counter()
            for row in rows:
                key = tuple(row[k] for k in IDENTITY[:-1])
                rounds[key] += 1
                identity = (*key, rounds[key])
                _, parts = summarize._resource_parts(row, raw, rounds[key])
                totals = [Totals() for _ in probes]
                elapsed_ns = samples_in_round = 0
                probe_window = 0.0
                first, last = None, None
                for _, part, _, _ in parts:
                    start, end = (int(part[k]) for k in ("started_unix_ms", "finished_unix_ms"))
                    if preceding is not None and start < preceding:
                        raise ValueError("有效窗口重叠或倒退")
                    preceding = last = end
                    if first is None:
                        first = start
                    elapsed_ns += int(part["elapsed_ns"])
                    samples_in_round += int(part["completed"])
                    probe_window += (summarize.db_time(end, clock) - summarize.db_time(start, clock)) / 1000
                    lo, hi = summarize.diagnostic_window(part, clock)
                    for probe, value in zip(probes, totals, strict=True):
                        probe.add_window(lo, hi, value)
                if (first != int(row["started_unix_ms"]) or last != int(row["finished_unix_ms"])
                        or elapsed_ns != int(row["elapsed_ns"]) or samples_in_round != int(row["completed"])
                        or probe_window <= 0):
                    raise ValueError("组成窗口的样本数、时长或端点与整轮记录不符")
                for probe, value in zip(probes, totals, strict=True):
                    results.append(dict(zip(IDENTITY, identity, strict=True)) | {"role": role}
                                   | value.result(probe, elapsed_ns / SECOND, probe_window))
        finally:
            for probe in probes:
                probe.close()
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        temporary = Path(directory) / "paired.csv"
        with temporary.open("x", encoding="utf-8", newline="") as dest:
            writer = csv.DictWriter(dest, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(results)
        os.link(temporary, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="正式结果 all-<phase>.csv 路径")
    parser.add_argument("--client-probes", required=True, type=Path, help="客户端配对诊断探针目录")
    parser.add_argument("--db-probes", required=True, type=Path, help="数据库侧配对诊断探针目录")
    parser.add_argument("--output", required=True, type=Path, help="配对诊断汇总 CSV 输出路径")
    args = parser.parse_args()
    try:
        report(args.input, args.client_probes, args.db_probes, args.output)
    except (OSError, KeyError, TypeError, ValueError, InvalidOperation) as exc:
        sys.exit(f"无法生成配对诊断报告（{exc}）")


if __name__ == "__main__":
    main()
