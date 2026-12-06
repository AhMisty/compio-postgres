"""裁剪单配置、单轮的数据库采样，生成可随该轮独立归档的资源报告。"""

from contextlib import ExitStack
import csv
import gzip
import json
import os
from pathlib import Path
import re
import tempfile

import build_info
import db_bottlenecks
import paired_report
import summarize


def _clip_db(source, dest, lower, upper, target):
    """从连续采样流中取闭区间及两侧各一个严格在区间外的锚点。"""
    compressed = source.suffix == ".gz"
    csv_path = source.with_suffix("") if compressed else source
    sidecar = db_bottlenecks.archive_path(csv_path)
    with ExitStack() as stack:
        src = stack.enter_context((gzip.open if compressed else open)(source, "rt", encoding="utf-8", newline=""))
        reader = csv.reader(src)
        header = next(reader, None)
        detail = header == [*summarize.DB_HEADER, db_bottlenecks.PROFILE_COLUMN]
        if not detail and header != summarize.DB_HEADER:
            raise ValueError("数据库时序表头不符")
        if detail != sidecar.is_file():
            raise ValueError("数据库时序表头与配套诊断文件不一致")
        samples = out_samples = None
        if detail:
            samples = stack.enter_context(gzip.open(sidecar, "rt", encoding="ascii"))
            out_samples = stack.enter_context(gzip.open(db_bottlenecks.archive_path(dest), "xt",
                                                        encoding="ascii", compresslevel=1))
            profile = samples.readline()
            if not profile:
                raise ValueError("数据库诊断缺少采集配置")
            out_samples.write(profile)
        writer = csv.writer(stack.enter_context(dest.open("x", encoding="utf-8", newline="")))
        writer.writerow(header)
        wall_index, mono_index = header.index("unix_ms"), header.index("monotonic_ns")
        previous = previous_anchor = None
        started = False
        confirmed = False
        for fields in reader:
            if len(fields) != len(header):
                raise ValueError("数据库时序列数不符")
            wall, mono = int(fields[wall_index]), int(fields[mono_index])
            if previous_anchor and (wall <= previous_anchor[0] or mono <= previous_anchor[1]):
                raise ValueError("数据库采样时钟倒退或重复")
            previous_anchor = wall, mono
            line = samples.readline() if detail else None
            observed = None
            if detail:
                if not line:
                    raise ValueError("数据库时序与配套诊断记录数不符")
                sample = json.loads(line)
                if (not isinstance(sample, dict) or not isinstance(sample.get("postgres"), dict)
                        or type(sample.get("unix_ms")) is not int or type(sample.get("mono_ns")) is not int
                        or (sample["unix_ms"], sample["mono_ns"]) != (wall, mono)):
                    raise ValueError("数据库时序与配套诊断的采样锚点不符")
                observed = sample["postgres"].get("pg_target_id")
            if wall < lower:
                previous = fields, line
                continue
            if not started:
                if previous is None:
                    raise ValueError("业务窗口前缺少数据库采样锚点")
                writer.writerow(previous[0])
                if detail:
                    out_samples.write(previous[1])
                started = True
            writer.writerow(fields)
            if detail:
                out_samples.write(line)
                if observed is not None and observed != target:
                    raise ValueError("数据库诊断与业务观测来自不同目标")
                if wall <= upper and observed == target:
                    confirmed = True
            if wall > upper:
                if detail and not confirmed:
                    raise ValueError("业务窗口内缺少可确认数据库目标的诊断采样")
                return detail
        raise ValueError("业务窗口后缺少数据库采样锚点")


def summarize_unit(unit_dir: Path, phase: str, db_csv: Path, scratch: Path,
                   client_probes: Path | None, db_probes: Path | None) -> dict:
    """校验一份已完成的 run-all 原始单元，返回该轮的资源与性能条目。

    输出包含 db.csv、timeseries.csv 及输入所对应的诊断归档、bottlenecks.csv、
    heap-timeseries.csv 和 paired.csv。普通数据库 CSV 不含 PostgreSQL 身份字段，
    其来源须由操作者关联；带诊断的采样按业务数据库标识验证。
    """
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", phase):
        raise ValueError("阶段名无效")
    if (client_probes is None) != (db_probes is None):
        raise ValueError("配对诊断需要同时指定两端的探针档案")
    manifest = unit_dir / f"run-{phase}.txt"
    results = unit_dir / f"all-{phase}.csv"
    raw = unit_dir / f"raw-{phase}"
    scratch.mkdir(parents=True, exist_ok=True)
    if any(scratch.iterdir()):
        raise ValueError("单元资源输出目录须为空")
    try:
        parameters = summarize.phase_parameters(manifest)
        rows = summarize.load_rows(results)
        if (parameters.get("PHASE") != phase or parameters["ROUNDS"] != "1"
                or "," in parameters["CONFIGS"] or len(rows) != 1):
            raise ValueError("资源归档只接受同一阶段的单配置、单轮结果")
        build_info.check_archive(unit_dir, parameters)
        _, heap = summarize.check_phase(rows, manifest)
        summarize.verify_rounds(rows, raw, manifest)
        target = db_bottlenecks.phase_target(parameters)
        alignment, _ = summarize.detect_clock_offset_ms(results, phase, None)
        lower, upper = (summarize.db_time(int(rows[0][key]), alignment)
                        for key in ("started_unix_ms", "finished_unix_ms"))
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            stage = Path(tmp)
            db_path = stage / "db.csv"
            detail = _clip_db(db_csv, db_path, lower, upper, target)
            db = summarize.load_db(db_path)
            summarize.verify_db_cpu_affinity(parameters, db)
            client_hz = float(parameters["CLIENT_CLK_TCK"]) if parameters.get("CLIENT_CLK_TCK") else None
            groups, _, series = summarize.build_entries(rows, db, raw, alignment, None, client_hz=client_hz)
            if summarize.write_timeseries(series, stage / "timeseries.csv") == 0:
                raise ValueError("业务窗口没有可对齐的双端资源区间")
            if detail:
                db_bottlenecks.write_report(db_bottlenecks.archive_path(db_path), db,
                                            summarize.diagnostic_rounds(rows, raw, alignment),
                                            stage / "bottlenecks.csv", expected_target=target)
            if heap:
                summarize.write_heap_series(rows, raw, stage / "heap-timeseries.csv")
            if client_probes is not None:
                paired_report.report(results, client_probes, db_probes, stage / "paired.csv")
            (group_key, group_entries), = groups.items()
            workload, client, depth, concurrency = group_key
            item, = group_entries
            entry = {key: value for key, value in item.items() if key != "resource_windows"}
            entry.update(workload=workload, client=client, inflight=depth, concurrency=concurrency,
                         db_observation_target=target,
                         target_evidence="postgres_diagnostics" if detail else "operator_selected_base_csv")
            json.dumps(entry, allow_nan=False)
            published = []
            try:
                for artifact in stage.iterdir():
                    output = scratch / artifact.name
                    os.link(artifact, output)
                    published.append(output)
            except OSError:
                for output in published:
                    output.unlink()
                raise
            return entry
    except SystemExit as error:
        raise ValueError(str(error)) from None
    except EOFError:
        raise ValueError("压缩归档在所需数据完整读出前结束") from None
