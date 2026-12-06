"""按正式单元的执行顺序合并派生诊断 CSV，保留每轮实际采集的范围。"""

from contextlib import ExitStack
import csv
import os
from pathlib import Path
import re
import tempfile

import campaign_bundle
import paired_report
import summarize


KINDS = ("paired", "bottlenecks", "heap-timeseries")
FULL_ID = set(paired_report.IDENTITY)
HEAP_ID = FULL_ID - {"connections", "workers"}
REQUIRED = {
    "paired": FULL_ID | {"role", "probe", "probe_status", "window_status", "covered_seconds",
                         "coverage", "perf_reported_events", "libc_entry_calls", "libc_requested_bytes"},
    "bottlenecks": FULL_ID | {"scope", "metric", "segments", "status", "coverage"},
    "heap-timeseries": HEAP_ID | {"segment", *summarize.HEAP_HEADER, "sample_interval_ns",
                                  "allocations_s", "allocated_bytes_s"},
}


def _unit(receipt, phase):
    if (receipt["phase"] != phase or type(receipt["index"]) is not int or receipt["index"] <= 0
            or type(receipt["round"]) is not int or receipt["round"] < 1):
        raise ValueError("诊断收据的阶段、单元序号或正式轮号无效")
    row, entry = receipt["row"], receipt["entry"]
    identity = {name: str(row[name]) for name in paired_report.IDENTITY if name != "round"}
    if any(str(entry[k]) != value for k, value in identity.items()):
        raise ValueError("收据的资源条目与原始运行参数不符")
    spec = f"{identity['client']}:{identity['inflight']}"
    if phase == "concurrency":
        spec += ":" + identity["concurrency"]
    if receipt["spec"] != spec or identity["workload"] != {"group_batch": "read", "tx_pipeline": "write"}.get(phase, phase):
        raise ValueError("诊断收据的配置或工作负载不符")
    if phase != "concurrency" and int(identity["concurrency"]) != int(identity["connections"]) * int(identity["inflight"]):
        raise ValueError("诊断收据的实际并发与连接数及深度不符")
    mode = receipt["mode"]
    if mode not in ("native", "allocations") or type(receipt["has_paired"]) is not bool:
        raise ValueError("收据缺少可判定的构建模式或配对采集声明")
    counts = mode == "allocations" or identity["client"].startswith("pgx")
    if bool(row["alloc_count"]) != counts or bool(row["alloc_bytes"]) != counts:
        raise ValueError("收据分配计数与构建模式不符")
    evidence = entry["target_evidence"]
    if evidence not in ("postgres_diagnostics", "operator_selected_base_csv"):
        raise ValueError("收据的数据库资源证据来源无效")
    wanted = dict(paired=receipt["has_paired"], bottlenecks=evidence == "postgres_diagnostics",
                  **{"heap-timeseries": mode == "allocations"})
    return identity | {"round": "1", "phase": phase}, wanted


def _copy_csv(source, kind, identity, round_number, writers, files, stage, phase):
    # 三种报告每个数据字段都是单行或 CSV 引号保护的文本；csv 模块处理跨物理行的逻辑记录。
    reader = csv.DictReader((line.decode("utf-8") for line in source), strict=True)
    header = reader.fieldnames
    if (not header or any(not name for name in header) or len(header) != len(set(header))
            or not REQUIRED[kind] <= set(header)):
        raise ValueError(f"{kind} 诊断表头缺少必需列或含重复列")
    if kind not in writers:
        dest = files.enter_context((stage / f"{kind}-{phase}.csv").open("x", newline="", encoding="utf-8"))
        writers[kind] = csv.DictWriter(dest, fieldnames=header)
        writers[kind].writeheader()
    writer = writers[kind]
    if header != writer.fieldnames:
        raise ValueError(f"{kind} 各单元的诊断表头不一致")
    expected = {name: value for name, value in identity.items() if name in header}
    pairs = set()
    count = 0
    for row in reader:
        if None in row or None in row.values() or any(row[k] != v for k, v in expected.items()):
            raise ValueError(f"{kind} 原始诊断记录的列数、单元轮号或身份与收据不符")
        if kind == "paired":
            pair = row["role"], row["probe"]
            if pair in pairs or pair[0] not in ("client", "database") or pair[1] not in (*paired_report.PERF, "libc"):
                raise ValueError("配对诊断的端别或探针缺少有效唯一标识")
            pairs.add(pair)
        row["round"] = str(round_number)
        writer.writerow(row)
        count += 1
    if not count:
        raise ValueError(f"{kind} 归档没有诊断记录")
    if kind == "paired":
        required_pairs = {(role, probe) for role in ("client", "database") for probe in paired_report.PERF}
        if not (required_pairs | {("database", "libc")}) <= pairs:
            raise ValueError("配对诊断缺少一端或必需探针的状态行")
    return count


def write_diagnostics(data, paths, phase, out):
    """从已核验并冻结的单元包生成跨轮诊断文件与文件级覆盖清单。

    各表保持原列及其顺序，仅将单元内部轮号映射到正式轮号。原生 pgx 批次的进程级
    分配总量不要求堆时序；分配构建要求逐轮堆文件。输出目录须存在，文件须为新名称。
    """
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", phase) or not data:
        raise ValueError("诊断合并需要有效阶段名和非空的有序收据")
    out = Path(out)
    columns = ["index", "phase", "round", "spec", "mode",
               *(name for kind in KINDS for name in (kind + "_file", kind + "_rows"))]
    units = dict.fromkeys(KINDS, 0)
    previous_index = 0
    seen = set()
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        stage = Path(tmp)
        with ExitStack() as files:
            writers = {}
            stream = files.enter_context((stage / f"diagnostics-coverage-{phase}.csv").open("x", newline="", encoding="utf-8"))
            coverage = csv.DictWriter(stream, fieldnames=columns)
            coverage.writeheader()
            for receipt in data:
                identity, wanted = _unit(receipt, phase)
                if receipt["mode"] != data[0]["mode"]:
                    raise ValueError("同一阶段的诊断收据混用了构建模式")
                index, number = receipt["index"], receipt["round"]
                point = number, receipt["spec"]
                if index <= previous_index or index not in paths or point in seen:
                    raise ValueError("诊断单元缺包、顺序倒退或配置与轮次重复")
                previous_index = index
                seen.add(point)
                status = {key: receipt[key] for key in ("index", "phase", "round", "spec", "mode")}
                candidates = {f"resources/{kind}.csv": kind for kind in KINDS}
                requested = {name for name, kind in candidates.items() if wanted[kind]}
                observed = {}
                try:
                    with campaign_bundle.members(paths[index], candidates, required=requested) as entries:
                        for name, source in entries:
                            kind = candidates[name]
                            if not wanted[kind]:
                                raise ValueError(f"单元 {index} 包含收据未声明的 {name}")
                            observed[kind] = _copy_csv(source, kind, identity, number, writers, files, stage, phase)
                except KeyError as error:
                    missing = ", ".join(n for n, kind in candidates.items() if wanted[kind] and kind not in observed)
                    raise ValueError(f"单元 {index} 缺少收据要求的诊断成员：{missing}") from error
                except csv.Error as error:
                    raise ValueError(f"单元 {index} 的诊断 CSV 格式无效") from error
                for kind in KINDS:
                    count = observed.get(kind, 0)
                    units[kind] += int(kind in observed)
                    status[kind + "_file"] = "present" if wanted[kind] else "not_requested"
                    status[kind + "_rows"] = count
                coverage.writerow(status)
        linked = []
        try:
            for f in stage.iterdir():
                target = out / f.name
                os.link(f, target)
                linked.append(target)
        except OSError:
            for target in linked:
                target.unlink()
            raise
    return units
