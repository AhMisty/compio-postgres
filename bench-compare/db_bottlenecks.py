"""数据库诊断时序的归档、跨机窗口归属及按指标加权汇总。"""

from collections import Counter
import csv
import gzip
import hashlib
import itertools
import json
import math
from pathlib import Path
import re
import tempfile
import time

import db_kernel
import db_postgres


PROFILE_COLUMN = "bottlenecks_profile"
FORMAT = "cpg-db-bottlenecks-v1"


def archive_path(db_path):
    path = Path(db_path)
    if path.name.endswith(".csv.gz"):
        return path.with_name(path.name.removesuffix(".csv.gz") + ".bottlenecks.jsonl.gz")
    return path.with_suffix(".bottlenecks.jsonl.gz")


def profile_id(profile):
    encoded = json.dumps(profile, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def record(stream, data):
    stream.write(json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n")


def capture(stream, pg, directory, cpus, pids, devices, tick, unix_ms, mono_ns, contains_pid):
    kernel = db_kernel.sample(directory, cpus, pids, devices)
    postgres = pg.sample()
    if pg.backend_pid is not None and (
        not pg.is_local or (pg.backend_pid not in pids and not contains_pid(pg.backend_pid))
    ):
        raise ValueError("诊断会话与指定的本地 PostgreSQL 服务不匹配，请核对 Unix 套接字、端口及 cgroup")
    record(
        stream,
        dict(
            tick=tick,
            unix_ms=unix_ms,
            mono_ns=mono_ns,
            end_ms=time.time_ns() // 1_000_000,
            end_ns=time.monotonic_ns(),
            kernel=kernel,
            postgres=postgres,
        ),
    )


def read_profile(stream, database):
    profiles = database.get(PROFILE_COLUMN)
    if not profiles:
        raise ValueError("数据库基础时序未标注配套诊断")
    header = json.loads(stream.readline())
    if (
        not isinstance(header, dict)
        or header.get("format") != FORMAT
        or profile_id(header) != profiles[0]
        or header.get("cpu_mask_hex") != format(database["cpu_mask_hex"][0], "x")
        or type(header.get("period_ms")) is not int
        or header["period_ms"] <= 0
    ):
        raise ValueError("数据库诊断采集配置与基础时序不符")
    return header


def phase_target(parameters):
    target = parameters.get("DB_OBSERVATION_TARGET")
    if not isinstance(target, str) or not re.fullmatch("[a-f0-9]{64}", target):
        raise ValueError("缺少有效的业务数据库标识")
    return target


def _samples(stream, database, expected_target=None):
    previous_tick = -1
    previous_end = 0
    observed_target = expected_target
    anchors = zip(database["unix_ms"], database["monotonic_ns"], strict=True)
    for line, anchor in itertools.zip_longest(stream, anchors):
        if line is None or anchor is None:
            raise ValueError("数据库基础时序与诊断记录条数不一致")
        sample = json.loads(line)
        stamps = ("tick", "unix_ms", "mono_ns", "end_ms", "end_ns")
        if (
            not isinstance(sample, dict)
            or any(type(sample.get(k)) is not int or sample[k] < 0 for k in stamps)
            or (sample["unix_ms"], sample["mono_ns"]) != anchor
            or sample["end_ns"] < sample["mono_ns"]
            or sample["end_ms"] < sample["unix_ms"]
            or sample["mono_ns"] < previous_end
            or sample["tick"] <= previous_tick
            or not isinstance(sample.get("kernel"), dict)
            or not isinstance(sample.get("postgres"), dict)
        ):
            raise ValueError("数据库诊断时钟、锚点或记录无效")
        pg = sample["postgres"]
        target = pg.get("pg_target_id")
        if target is not None:
            if not isinstance(target, str) or not re.fullmatch("[a-f0-9]{64}", target):
                raise ValueError("数据库诊断标识无效")
            if observed_target is not None and observed_target != target:
                raise ValueError("数据库诊断和业务观测来自不同的实例或数据库")
            observed_target = target
        elif pg.get("pg_status") in ("ok", "partial"):
            raise ValueError("可用的 PostgreSQL 统计缺少数据库标识")
        previous_tick, previous_end = sample["tick"], sample["end_ns"]
        yield sample


def samples(stream, database):
    read_profile(stream, database)
    yield from _samples(stream, database)


def archive_target(db_path, database):
    target = None
    with gzip.open(archive_path(db_path), "rt", encoding="ascii") as file:
        for item in samples(file, database):
            target = item["postgres"].get("pg_target_id") or target
    return target


class Metric:
    """零事件区间计入时间覆盖率，但不能贡献按事件求均值的分母。"""

    def __init__(self):
        self.numerator = self.denominator = 0
        self.seconds = 0.0
        self.peak = self.point_peak = None
        self.intervals = self.valid_points = 0

    def observe(self, value):
        if value is None:
            return
        if type(value) is not int or value < 0:
            raise ValueError("数据库瞬时人数无效")
        self.valid_points += 1
        self.point_peak = value if self.point_peak is None else max(self.point_peak, value)

    def add(self, numerator, denominator, seconds):
        if numerator is None and denominator is None:
            return
        if any(
            type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in (numerator, denominator)
        ) or (denominator == 0 and numerator != 0):
            raise ValueError("数据库诊断指标的分子或分母无效")
        self.intervals += 1
        self.seconds += seconds
        self.numerator += numerator
        self.denominator += denominator
        if denominator:
            value = numerator / denominator
            self.peak = value if self.peak is None else max(self.peak, value)


def interval_metrics(first, last, seconds):
    yield from db_kernel.indicators(first["kernel"], last["kernel"], seconds)
    yield from db_postgres.indicators(first["postgres"], last["postgres"], seconds)


def write_report(path, database, rounds, output, *, expected_target=None):
    """顺序读取配套时序，每个差值的两次采集必须完整落入同一个业务段。"""
    fields = [
        "workload",
        "client",
        "connections",
        "workers",
        "inflight",
        "concurrency",
        "round",
        "scope",
        "device_roles",
        "metric",
        "segments",
        "business_seconds",
        "eligible_wall_seconds",
        "samples",
        "paired_intervals",
        "skipped_ticks",
        "max_acquisition_ms",
        "pg_status_samples",
        "valid_intervals",
        "observed_seconds",
        "coverage",
        "numerator",
        "denominator",
        "weighted_mean",
        "interval_peak",
        "valid_points",
        "point_peak",
        "status",
    ]
    with (
        gzip.open(path, "rt", encoding="ascii") as file,
        tempfile.TemporaryDirectory(dir=output.parent) as temp,
    ):
        profile = read_profile(file, database)
        roles = {}
        for role, identifiers in profile["devices"].items():
            for identifier in identifiers:
                roles.setdefault(identifier, []).append(role)
        readings = _samples(file, database, expected_target)
        current = next(readings, None)
        previous_upper = None
        staged = Path(temp) / "report.csv"
        with staged.open("w", newline="", encoding="utf8") as dest:
            writer = csv.writer(dest)
            writer.writerow(fields)
            for identity, business_seconds, windows in rounds:
                if not math.isfinite(business_seconds) or business_seconds <= 0:
                    raise ValueError("业务计时时长无效")
                metrics = {}
                points = pairs = segments = gaps = 0
                eligible_seconds = 0.0
                max_ms = None
                pg_status = {}
                for lower, upper in windows:
                    if lower > upper or (previous_upper is not None and lower < previous_upper):
                        raise ValueError("数据库诊断业务窗口重叠或倒退")
                    previous_upper = upper
                    segments += 1
                    eligible_seconds += (upper - lower) / 1000.0
                    previous = None
                    while current is not None and current["unix_ms"] < upper:
                        if lower <= current["unix_ms"] and current["end_ms"] <= upper:
                            points += 1
                            ms = (current["end_ns"] - current["mono_ns"]) / 1e6
                            max_ms = ms if max_ms is None else max(ms, max_ms)
                            pg = current["postgres"]
                            for field in (
                                "pg_status",
                                *(f"pg_{domain}_status" for domain in db_postgres.DOMAINS),
                            ):
                                if field in pg:
                                    pg_status.setdefault(field, Counter())[pg[field]] += 1
                            for field in db_postgres.GAUGES:
                                if field in pg:
                                    key = ("database", field + "_sample_mean")
                                    if key not in metrics:
                                        metrics[key] = Metric()
                                    metrics[key].observe(pg[field])
                            if previous is not None:
                                gaps += current["tick"] - previous["tick"] - 1
                            if previous is not None and current["tick"] == previous["tick"] + 1:
                                seconds = (
                                    (current["mono_ns"] - previous["mono_ns"])
                                    + (current["end_ns"] - previous["end_ns"])
                                ) / 2e9
                                if seconds <= 0:
                                    raise ValueError("诊断采集区间的单调时长无效")
                                pairs += 1
                                for scope, metric, numerator, denominator in interval_metrics(
                                    previous, current, seconds
                                ):
                                    key = (scope, metric)
                                    if key not in metrics:
                                        metrics[key] = Metric()
                                    metrics[key].add(numerator, denominator, seconds)
                            previous = current
                        current = next(readings, None)
                if not metrics:
                    metrics[("collector", "coverage")] = Metric()
                for (scope, name), value in sorted(metrics.items()):
                    if not value.intervals:
                        status = "unavailable" if pairs else "insufficient_samples"
                    elif not value.denominator:
                        status = "no_events" if value.intervals == pairs and not gaps else "partial_no_events"
                    else:
                        status = "ok" if value.intervals == pairs and not gaps else "partial"
                    domain, _, instance = scope.partition("/")
                    devices = (
                        ",".join(sorted(roles.get(instance, []))) if domain in ("device", "cgroup-io") else ""
                    )
                    writer.writerow(
                        [
                            *identity,
                            scope,
                            devices,
                            name,
                            segments,
                            business_seconds,
                            eligible_seconds,
                            points,
                            pairs,
                            gaps,
                            max_ms,
                            json.dumps(pg_status, sort_keys=True, separators=(",", ":")),
                            value.intervals,
                            value.seconds,
                            value.seconds / business_seconds,
                            value.numerator if value.intervals else None,
                            value.denominator if value.intervals else None,
                            value.numerator / value.denominator if value.denominator else None,
                            value.peak,
                            value.valid_points,
                            value.point_peak,
                            status,
                        ]
                    )
            # 验收整个归档，包括所选阶段结束后的锚点和 gzip 校验。
            for _ in readings:
                pass
        staged.replace(output)
