"""合并持久 COPY IN 的计时段。磁盘清理和进程切换单独计入整轮时长。"""

from bisect import bisect_right
from collections import Counter
import csv
import gzip
import heapq
from itertools import accumulate, islice
import json
import math


EXACT_TAIL = 16_384
STAGE_SIZE = 1_024
BUCKET_COUNT = 10 * STAGE_SIZE


def bucket_lower(index):
    stage, offset = divmod(index, STAGE_SIZE)
    return STAGE_SIZE * ((8**stage - 1) // 7) + offset * 8**stage


LOWER_BOUNDS = tuple(map(bucket_lower, range(BUCKET_COUNT)))
U64_MAX = 2**64 - 1


def bucket_upper(index):
    return index if index < STAGE_SIZE else bucket_lower(index + 1)


def verify_visible_rows(directory, count, expected_rows):
    with (directory / "visible-rows.csv").open(newline="", encoding="utf-8") as file:
        reader = csv.reader(file)
        if next(reader, None) != ["segment", "expected_rows", "visible_rows"]:
            raise ValueError("COPY 分段可见行数记录的表头不符")
        for i in range(count + 1):
            label = "warmup" if i == 0 else f"{i:06d}"
            if next(reader, None) != [label, str(expected_rows), str(expected_rows)]:
                raise ValueError(f"COPY 分段 {label} 的可见行数记录与配额不符")
        if next(reader, None) is not None:
            raise ValueError("COPY 分段可见行数记录包含多余分段")


class Histogram:
    def __init__(self):
        self.buckets = [0] * BUCKET_COUNT
        self.tail = []
        self.total = self.sum = self.maximum = 0

    def add(self, path, row, quota, percentiles):
        with path.open(encoding="utf-8") as file:
            raw = json.load(file)
        buckets, tail = raw["buckets"], raw["tail"]
        if (type(buckets) is not list or type(tail) is not list or quota < 1
                or type(raw["total"]) is not int or type(raw["max"]) is not int
                or len(buckets) != BUCKET_COUNT or len(tail) != min(quota, EXACT_TAIL)
                or any(type(n) is not int or not 0 <= n <= U64_MAX for n in (*buckets, *tail))
                or sum(buckets) != quota or raw["total"] != quota or tail != sorted(tail)
                or tail[-1] != raw["max"] or raw["max"] != int(row["max_ns"])):
            raise ValueError("分段直方图的计数、极值或尾部样本不一致")
        raw_sum = raw["sum"]
        if type(raw_sum) is not int and not (isinstance(raw_sum, str) and raw_sum.isascii() and raw_sum.isdecimal()):
            raise ValueError("分段直方图延迟总和必须是无符号整数")
        ns_sum = int(raw_sum)
        retained = Counter(bisect_right(LOWER_BOUNDS, ns) - 1 for ns in tail)
        minimum_sum = maximum_sum = sum(tail)
        for index, count in enumerate(buckets):
            remaining = count - retained[index]
            lower = LOWER_BOUNDS[index]
            if remaining < 0 or (remaining and lower > tail[0]):
                raise ValueError("精确尾部与分段直方图桶计数不符")
            if remaining:
                upper = min(tail[0], LOWER_BOUNDS[index + 1] - 1 if index + 1 < BUCKET_COUNT else U64_MAX)
                minimum_sum += remaining * lower
                maximum_sum += remaining * upper
        if not minimum_sum <= ns_sum <= maximum_sum:
            raise ValueError("分段直方图延迟总和与桶或精确尾部不符")
        segment = Histogram()
        segment.total, segment.sum, segment.maximum = quota, ns_sum, raw["max"]
        segment.buckets, segment.tail = buckets, tail
        fields = segment.statistics(percentiles)
        if any(int(row[key]) != value for key, value in fields.items()):
            raise ValueError("分段直方图与客户端输出的延迟统计不符")
        self.total += quota
        self.sum += ns_sum
        self.maximum = max(self.maximum, raw["max"])
        self.buckets = [a + b for a, b in zip(self.buckets, buckets)]
        largest = heapq.merge(reversed(self.tail), reversed(tail), reverse=True)
        self.tail = list(reversed(list(islice(largest, EXACT_TAIL))))

    def data(self):
        return {"total": self.total, "sum": str(self.sum), "max": self.maximum,
                "buckets": self.buckets, "tail": self.tail}

    def archive(self, directory):
        # 段级原件留在测试机，整轮直方图足以在报告机重新计算任意可分辨分位。
        with gzip.open(directory / "histogram.json.gz", "xt", encoding="ascii") as file:
            json.dump(self.data(), file, separators=(",", ":"))

    def verify_archive(self, directory):
        with gzip.open(directory / "histogram.json.gz", "rt", encoding="ascii") as file:
            if json.load(file) != self.data():
                raise ValueError("整轮压缩直方图与分段数据不符")

    def statistics(self, percentiles):
        cumulative = list(accumulate(self.buckets))
        start = self.total - len(self.tail)
        result = {"mean_ns": self.sum // self.total, "max_ns": self.maximum}
        for name, numerator, denominator in percentiles:
            rank = (self.total * numerator - 1) // denominator
            if rank >= start:
                value = self.tail[rank - start]
            else:
                index = bisect_right(cumulative, rank)
                upper = self.maximum if index == BUCKET_COUNT - 1 else bucket_upper(index)
                value = min(upper, self.tail[0])
            result[f"{name}_ns"] = value
        return result


def read_segments(directory, count, quota, header, expected, batch_rows=1):
    expected_completed = quota * batch_rows
    previous_end = 0
    for i in range(1, count + 1):
        stem = directory / f"{i:06d}"
        with stem.with_suffix(".csv").open(encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            if reader.fieldnames != header:
                raise ValueError("分段 CSV 表头不符")
            row = next(reader, None)
            if row is None or next(reader, None) is not None:
                raise ValueError("每段需要一条测量记录")
        if ([row[key] for key in header[:6]] != expected or row["workload"] != "copy_in"
                or int(row["completed"]) != expected_completed or int(row["latency_samples"]) != quota):
            raise ValueError("分段工作负载、配置或实际完成数与计划不符")
        start, end = int(row["started_unix_ms"]), int(row["finished_unix_ms"])
        elapsed = int(row["elapsed_ns"])
        if start < previous_end or end <= start or elapsed <= 0:
            raise ValueError("分段窗口重叠或时长无效")
        if not math.isfinite(float(row["rate"])) or abs(float(row["rate"]) - expected_completed * 1e9 / elapsed) > 0.011:
            raise ValueError("分段速率与单调计时时长不符")
        previous_end = end
        yield stem, row


def combine(directory, count, quota, wall_ns, header, percentiles, expected, validate_row, histogram=None, batch_rows=1):
    if count < 1 or quota < 1 or batch_rows < 1 or wall_ns <= 0:
        raise ValueError("段数、每段批数、每批行数和整轮时长必须为正")
    if histogram is None:
        histogram = Histogram()
    expected_completed = quota * batch_rows
    elapsed = payload = rss = 0
    counts = dict.fromkeys(("voluntary_switches", "involuntary_switches", "syscr", "syscw"), 0)
    user_cpu = sys_cpu = rx = tx = 0.0
    allocations = None
    first = last = None
    for stem, row in read_segments(directory, count, quota, header, expected, batch_rows=batch_rows):
        validate_row(row, expected_completed)
        histogram.add(stem.with_suffix(".hist.json"), row, quota, percentiles)
        if first is None:
            first = row
            if row["alloc_count"]:
                allocations = [0, 0]
        last = row
        elapsed += int(row["elapsed_ns"])
        payload += int(row["payload_bytes"])
        rss = max(rss, int(row["rss_kib"]))
        user_cpu += float(row["user_cpu_s"])
        sys_cpu += float(row["sys_cpu_s"])
        rx += float(row["rx_bytes_per_query"]) * expected_completed
        tx += float(row["tx_bytes_per_query"]) * expected_completed
        for key in counts:
            counts[key] += int(row[key])
        if bool(row["alloc_count"]) != (allocations is not None) or bool(row["alloc_count"]) != bool(row["alloc_bytes"]):
            raise ValueError("同一轮的分配诊断模式必须一致")
        if allocations is not None:
            allocations[0] += int(row["alloc_count"])
            allocations[1] += int(row["alloc_bytes"])
    if wall_ns < elapsed:
        raise ValueError("整轮时长小于所有有效窗口时长之和")
    total_samples = histogram.total
    total_completed = count * expected_completed
    cpu = user_cpu + sys_cpu
    merged = dict(first)
    merged.update(histogram.statistics(percentiles), **counts)
    merged.update(completed=total_completed, latency_samples=total_samples, elapsed_ns=elapsed, payload_bytes=payload,
                  finished_unix_ms=last["finished_unix_ms"], rss_kib=rss,
                  rate=f"{total_completed * 1e9 / elapsed:.2f}", client_cores=f"{cpu * 1e9 / elapsed:.4f}",
                  client_us_per_query=f"{cpu * 1e6 / total_completed:.4f}",
                  rx_bytes_per_query=f"{rx / total_completed:.1f}", tx_bytes_per_query=f"{tx / total_completed:.1f}",
                  user_cpu_s=f"{user_cpu:.4f}", sys_cpu_s=f"{sys_cpu:.4f}",
                  alloc_count=allocations[0] if allocations is not None else "",
                  alloc_bytes=allocations[1] if allocations is not None else "")
    return {key: str(value) for key, value in merged.items()}
