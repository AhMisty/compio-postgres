#!/usr/bin/env python3
"""在同一对 SMT 兄弟核上执行预声明的连接数与 worker 网格，独立校准、确认并验收原始结果。"""

import argparse
import csv
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

import build_info
import db_bottlenecks
import summarize
import topology


HERE = Path(__file__).resolve().parent
PHASES = ("read", "group_batch", "write", "tx_pipeline", "tls", "tls_connect", "copy_in", "copy_out", "concurrency")
PASSES = ("calibration", "confirmation")
TAILS = {"p99": "p99", **{"p99." + "9" * i: "p99" + "9" * i for i in range(1, 7)}}


class Invalid(ValueError):
    """校准计划或测量资料不满足可比条件。"""


def ensure(condition, message):
    if not condition:
        raise Invalid(message)


def numbers(text):
    values = [int(s) for s in text.split(",")]
    ensure(values and min(values) > 0 and len(values) == len(set(values)), "候选值须为互不重复的正整数")
    return sorted(values)


def canonical_bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def read_json(path):
    def unique_pairs(pairs):
        data = dict(pairs)
        ensure(len(data) == len(pairs), "JSON 出现重复字段")
        return data

    with path.open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_pairs)


def save_new(path, value):
    # 硬链接以独占方式发布完整文件，竞争的调用不能覆盖已冻结的方案或选择。
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / "payload"
        staged.write_bytes(canonical_bytes(value) + b"\n")
        os.link(staged, path)


def workload(plan):
    return {"group_batch": "read", "tx_pipeline": "write"}.get(plan["phase"], plan["phase"])


def selection_tails(plan):
    # 选型只使用两遍每轮均由计划配额保证的分位，确认测量不能倒过来影响校准决策。
    observations = plan["min_samples"] // plan["copy_in_rows"] if plan["phase"] == "copy_in" else plan["min_samples"]
    available = {name for name, num, den in summarize.PERCENTILES
                 if summarize.percentile_resolvable(observations, num, den)}
    labels = [q for q, name in TAILS.items() if name in available]
    if plan["tail"] != "all":
        ensure(plan["tail"] in labels, "指定尾延迟超出每轮样本下限能分辨的范围，请提高 --min-samples")
        return [plan["tail"]]
    return labels


def checked_plan(plan):
    ensure(plan["version"] == 1 and re.fullmatch(r"[0-9a-f]{32}", plan["study_id"]), "方案版本或标识无效")
    phase = plan["phase"]
    ensure(phase in PHASES and plan["tail"] in ("all", *TAILS), "未知阶段或尾延迟指标")
    for axis in ("connections", "workers"):
        values = plan[axis]
        ensure(isinstance(values, list) and values and all(type(v) is int and v > 0 for v in values)
               and len(set(values)) == len(values), "候选网格缺失或有重复点")
    ensure(max(plan["workers"]) <= min(plan["connections"]), "存在 worker 数超过连接数的候选")
    ensure(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", plan["seed"]), "种子须为 1 至 64 个字母、数字、下划线或连字符")
    pair = sorted(topology.cpu_list(plan["cpus"]))
    ensure(len(pair) == 2 and plan["cpus"] == ",".join(map(str, pair)), "须明确指定两个不同的逻辑 CPU")
    transport = plan.get("transport", "tcp")
    ensure(transport in ("tcp", "unix"), "未知传输模式")
    if transport == "unix" or plan.get("unix_path") or plan.get("db_cpus"):
        ensure(transport == "unix", "指定 unix_path 或 db_cpus 时传输模式须为 unix")
        ensure(phase not in ("tls", "tls_connect"), "Unix 域套接字调优方案不支持 TLS 阶段")
        unix_path = plan.get("unix_path")
        db_cpus_raw = plan.get("db_cpus")
        ensure(isinstance(unix_path, str) and bool(unix_path.strip()), "Unix 调优方案缺少 unix_path")
        ensure(isinstance(db_cpus_raw, str) and bool(db_cpus_raw.strip()), "Unix 调优方案缺少 db_cpus")
        try:
            topology.parse_unix_socket_path(unix_path)
        except ValueError as error:
            raise Invalid(str(error)) from None
        try:
            db_cpu_set = topology.cpu_list(db_cpus_raw)
        except ValueError as error:
            raise Invalid(f"db_cpus 格式无效：{error}") from None
        ensure(bool(db_cpu_set) and set(pair).isdisjoint(db_cpu_set) and len(db_cpu_set) >= len(pair) * 2,
               "客户端与数据库 CPU 重叠或数据库核数不足客户端的 2 倍")
    for field in ("rounds", "seconds", "max_seconds", "min_samples", "copy_in_rows", "copy_out_rows",
                  "segment_batches", "write_rows"):
        ensure(type(plan[field]) is int and plan[field] > 0, f"{field} 必须为正整数")
    ensure(type(plan["warmup"]) is int and 0 <= plan["warmup"], "预热时长无效")
    specs = plan["configs"]
    ensure(isinstance(specs, list) and specs and len(set(specs)) == len(specs), "配置列表为空或有重复项")
    ensure(len(specs) == 1 or plan["rounds"] % 2 == 0, "多配置调优使用成对的重复轮次")
    for spec in specs:
        ensure(re.fullmatch(r"[a-z][a-z0-9-]*:[1-9][0-9]*(?::[1-9][0-9]*)?", spec), "模式或深度格式不正确")
        ensure(spec.split(":", 1)[0] in summarize.CLIENT_ORDER, "方案包含未知客户端模式")
        ensure((len(spec.split(":")) == 3) == (phase == "concurrency"),
               "concurrency 必须显式指定目标 K，其他阶段由连接数与 D 推导实际并发")
    ensure(plan["max_seconds"] >= plan["seconds"] and plan["min_samples"] >= summarize.MIN_SAMPLES,
           "时长上限或每轮观测门槛不足")
    selection_tails(plan)
    if phase in ("write", "tx_pipeline"):
        ensure(plan["write_rows"] >= max(plan["connections"]), "写夹具须覆盖所有独立连接的键域")
    if phase == "copy_in":
        ensure(plan["warmup"] == 0 and all(plan["segment_batches"] % c == 0 and c % w == 0
               for c, w in itertools.product(plan["connections"], plan["workers"])),
               "COPY IN 段配额须能整分至连接与 worker，并使用独立批数预热")
    for c in plan["connections"]:
        summarize.round_order(",".join(specs), c, plan["seed"], phase, 1)
    return plan


def create_plan(args):
    cpus = ",".join(map(str, sorted(topology.cpu_list(args.cpus))))
    specs = args.configs.split(",")
    explicit_unix = getattr(args, "unix_path", None)
    explicit_db_cpus = getattr(args, "db_cpus", None)
    unix_path = (explicit_unix if explicit_unix is not None else os.environ.get("CPG_UNIX_PATH", "")).strip()
    db_cpus = (explicit_db_cpus if explicit_db_cpus is not None else os.environ.get("CPG_DB_CPUS", "")).strip()
    ensure(unix_path or not explicit_db_cpus, "--db-cpus 仅适用于同机 Unix 域套接字调优方案，请同时指定 --unix-path")
    base_plan = dict(
        version=1, study_id=secrets.token_hex(16), phase=args.phase, configs=specs,
        connections=numbers(args.connections), workers=numbers(args.workers), cpus=cpus, seed=args.seed,
        rounds=args.rounds, min_samples=args.min_samples, seconds=args.seconds, max_seconds=args.max_seconds,
        warmup=args.warmup if args.warmup is not None else (0 if args.phase == "copy_in" else 3),
        copy_in_rows=args.copy_in_rows, copy_out_rows=args.copy_out_rows, segment_batches=args.segment_batches,
        write_rows=args.write_rows, tail=args.tail,
    )
    if unix_path:
        base_plan.update(transport="unix", unix_path=unix_path, db_cpus=db_cpus)
    plan = checked_plan(base_plan)
    args.study.mkdir(parents=True, exist_ok=False)
    save_new(args.study / "plan.json", plan)
    return plan


def points(plan, stage):
    grid = itertools.product(plan["connections"], plan["workers"])
    return sorted(grid, key=lambda p: digest([plan["seed"], *p]), reverse=stage == "confirmation")


def cell_name(c, w):
    return f"c{c}-w{w}"


def declared_candidates(plan):
    candidates = set()
    for spec in plan["configs"]:
        mode, depth, *target = spec.split(":")
        for c, w in itertools.product(plan["connections"], plan["workers"]):
            candidates.add((mode, int(depth), int(target[0]) if target else None, c, w))
    return candidates


def parameters(plan, stage, c, w):
    params = {
        "PHASE": plan["phase"], "workload": workload(plan), "TRANSPORT": plan.get("transport", "tcp"),
        "CONFIGS": ",".join(plan["configs"]),
        "CONNECTIONS": c, "WORKERS": w, "CLIENT_CPUS": plan["cpus"], "ROUNDS": plan["rounds"],
        "MIN_SAMPLES": plan["min_samples"], "SECONDS": plan["seconds"], "WARMUP": plan["warmup"],
        "MAX_SECONDS": plan["max_seconds"], "WRITE_ROWS": plan["write_rows"],
        "COPY_IN_ROWS": plan["copy_in_rows"], "COPY_OUT_ROWS": plan["copy_out_rows"],
        "COPY_IN_SEGMENT_BATCHES": plan["segment_batches"], "ALLOC_TIMESERIES": 0,
        "ORDER_SEED": digest([plan["seed"], stage, c, w])[:24],
    }
    if plan.get("db_cpus"):
        params["CPG_DB_CPUS"] = plan["db_cpus"]
    return {key: str(value) for key, value in params.items()}


def environment(plan, stage, c, w, path, dry):
    params = parameters(plan, stage, c, w)
    prefix = "CONC" if plan["phase"] == "concurrency" else plan["phase"].upper()
    env = dict(os.environ)
    for key in ("CPG_DIAG_CLIENT_CGROUP", "CPG_HEAP_TRACE_PATH", "CPG_HISTOGRAM_PATH",
                "CPG_COPY_IN_SEGMENT", "CPG_RECEIVE_MULTI", "CPG_UNIX_PATH", "CPG_DB_CPUS"):
        env.pop(key, None)
    if plan.get("transport") == "unix":
        ensure(plan.get("unix_path") and plan.get("db_cpus"), "Unix 调优方案缺少套接字路径或数据库 CPU 列表")
        env["CPG_UNIX_PATH"] = str(plan["unix_path"])
        env["CPG_DB_CPUS"] = str(plan["db_cpus"])
    for key in ("CONFIGS", "CONNECTIONS", "WORKERS", "ROUNDS", "SECONDS", "WARMUP"):
        env[f"{prefix}_{key}"] = params[key]
    for key in ("CLIENT_CPUS", "MIN_SAMPLES", "MAX_SECONDS", "WRITE_ROWS", "COPY_IN_ROWS",
                "COPY_OUT_ROWS", "COPY_IN_SEGMENT_BATCHES", "ALLOC_TIMESERIES", "ORDER_SEED"):
        env[key] = params[key]
    env.update(PHASES=plan["phase"], OUT_DIR=str(path.resolve()), DRY_RUN=str(int(dry)), LC_ALL="C")
    return env


def run_cell(plan, stage, c, w, path, dry, selection_id=None):
    env = environment(plan, stage, c, w, path, dry)
    start = time.time_ns() // 1_000_000
    proc = subprocess.run([os.environ.get("BASH", "bash"), (HERE / "run-all.sh").as_posix()],
                          env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL if dry else None)
    ensure(proc.returncode == 0, f"{stage}/{path.name} 的正式矩阵校验或执行失败（退出码 {proc.returncode}）")
    if not dry:
        save_new(path / "tuning-cell.json", dict(plan=digest(plan), stage=stage, connections=c, workers=w,
                                                  start_ms=start, end_ms=time.time_ns() // 1_000_000, selection=selection_id))


def run_grid(study, plan, stage, dry):
    expected = points(plan, stage)
    directory = study / stage
    for c, w in expected:
        run_cell(plan, stage, c, w, directory / cell_name(c, w), True)
    if dry:
        return len(expected)
    ensure(not directory.exists(), f"{stage} 输出目录已存在，不能覆盖或混入早先的网格点")
    selection_id = None
    if stage == "confirmation":
        selection = read_json(study / "selection.json")
        selection_id = digest(selection)
        declared = declared_candidates(plan)
        ensure(len(selection["records"]) == len(declared) and
               {key(r) for r in selection["records"]} == declared, "校准选择缺少、重复或混入别的候选")
        ensure(selection["plan"] == digest(plan) and
               selection.get("selection_tails") == selection_tails(plan) and
               selection["selected"] == choose(selection["records"], selection_tails(plan)),
               "确认轮必须使用同一方案预先冻结的校准选择")
        expected_cells = {cell_name(c, w) for c, w in expected}
        completed_cells = {p.name for p in (study / "calibration").iterdir() if p.is_dir()
                           and (p / "tuning-cell.json").is_file() and (p / f"all-{plan['phase']}.csv").is_file()}
        ensure(completed_cells == expected_cells, "校准原始运行缺失或混入其他网格点")
    else:
        ensure(not (study / "selection.json").exists() and not (study / "confirmation").exists(),
               "校准轮必须在冻结选择和确认轮之前运行")
    if plan.get("transport") == "unix":
        ensure(plan["phase"] not in ("tls", "tls_connect"), "Unix 调优方案不支持 TLS 阶段")
        ensure(topology.same_host_plan(plan["cpus"], plan["db_cpus"])[0] == plan["cpus"],
               "实际 CPU 不符合同机三方物理核隔离要求")
    else:
        ensure(topology.sibling_pair(plan["cpus"]) == plan["cpus"], "实际 CPU 不是指定的 SMT 兄弟对")
    directory.mkdir(exist_ok=False)
    for c, w in expected:
        run_cell(plan, stage, c, w, directory / cell_name(c, w), False, selection_id)
    return len(expected)


def binary_signature(cell, manifest):
    try:
        info = build_info.check_archive(cell, manifest)
    except ValueError as error:
        raise Invalid(f"正式构建档案未通过校验（{error}）") from None
    return digest([info, manifest["METHOD_SHA256"]])


def machine_signature(path, cpus=None):
    host, settings, siblings = {}, {}, {}
    required_settings = {"server_version", "synchronous_commit", "autovacuum", "jit", "ssl",
                         "ssl_min_protocol_version", "max_connections", "shared_buffers"}
    observation_settings = {"track_io_timing", "track_wal_io_timing", "track_activities",
                            "track_counts", "deadlock_timeout"}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        for prefix in ("内核：", "架构：", "nproc：", "SMT 状态：", "MemTotal:", "Model name:", "Vendor ID:",
                       "CPU family:", "Stepping:", "Thread(s) per core:", "Socket(s):", "NUMA node(s):"):
            if line.startswith(prefix):
                host[prefix] = line[len(prefix):].strip()
        match = re.fullmatch(r"(\d+) core=(\d+) siblings=([\d,-]+)", line)
        if match:
            cpu = int(match[1])
            members = sorted(topology.cpu_list(match[3]))
            ensure(cpu not in siblings and cpu in members, "机器快照含重复或无效的逻辑 CPU")
            siblings[cpu] = (int(match[2]), members)
        key, sep, value = line.partition("=")
        if sep and (key in required_settings or key in observation_settings):
            settings[key] = value
    keys = ("内核：", "架构：", "nproc：", "SMT 状态：", "MemTotal:", "Model name:")
    ensure(siblings and all(host.get(k) and "不可用" not in host[k] for k in keys),
           "缺少稳定的主机内核、CPU 型号、拓扑或内存记录；请在两端以 LC_ALL=C 采集")
    if cpus is not None:
        pair = sorted(topology.cpu_list(cpus))
        ensure(len(pair) == 2 and all(i in siblings and siblings[i][1] == pair for i in pair)
               and siblings[pair[0]][0] == siblings[pair[1]][0], "客户端快照中的 SMT 配对不符")
        ensure(required_settings <= settings.keys(), "缺少数据库设置记录")
    if observation_settings & settings.keys():
        ensure(observation_settings <= settings.keys(), "数据库观测设置记录不完整")
    if settings:
        ensure(required_settings <= settings.keys() and settings["server_version"].split(".", 1)[0] == "19"
               and settings["synchronous_commit"] == "on" and settings["ssl"] == "on"
               and settings["ssl_min_protocol_version"] == "TLSv1.3", "快照不符合正式 PostgreSQL 基线")
    return digest([host, settings, siblings])


def observations(study, plan, stage, db_path, *, db_machine=None, selection_id=None):
    directory = study / stage
    cells = points(plan, stage)
    ensure({p.name for p in directory.iterdir() if p.is_dir()} == {cell_name(*p) for p in cells},
           f"{stage} 网格有缺失、额外或重复点")
    db = summarize.load_db(db_path)
    detail = db.get(db_bottlenecks.PROFILE_COLUMN)
    try:
        target = db_bottlenecks.archive_target(db_path, db) if detail else None
    except (OSError, EOFError, ValueError, TypeError, KeyError) as exc:
        raise Invalid(f"数据库诊断原件未通过核验（{exc}）") from None
    budget = summarize.measured_cpu_budget(db)
    db_host = machine_signature(db_machine or db_path.parent / "machine-db.txt")
    signature, start, previous_end = None, None, None
    records = []
    phase = plan["phase"]
    for c, w in cells:
        cell = directory / cell_name(c, w)
        ensure(not cell.is_symlink(), "原始运行目录不能复用其他单元的链接")
        receipt = read_json(cell / "tuning-cell.json")
        ensure((receipt["plan"], receipt["stage"], receipt["connections"], receipt["workers"])
               == (digest(plan), stage, c, w), "运行回执属于不同方案、阶段或网格坐标")
        ensure(receipt.get("selection") == selection_id, "运行回执与预先冻结的校准选择不符")
        manifest = cell / f"run-{phase}.txt"
        actual = summarize.phase_parameters(manifest)
        ensure(all(actual.get(k) == v for k, v in parameters(plan, stage, c, w).items()),
               f"{stage}/{cell.name} 运行条件偏离预声明参数")
        summarize.verify_db_cpu_affinity(actual, db)
        fingerprint = [binary_signature(cell, actual),
                       machine_signature(cell / f"machine-{phase}.txt", plan["cpus"]), db_host, budget,
                       summarize.recorded_cpu_mask(db), actual.get("TRANSPORT", "tcp"), actual.get("CPG_DB_CPUS", "")]
        if detail:
            try:
                expected_target = db_bottlenecks.phase_target(actual)
            except ValueError as exc:
                raise Invalid(str(exc)) from None
            ensure(target is not None and target == expected_target, "业务和诊断的数据库标识不符")
            fingerprint.append(detail[0])
        if signature is None:
            signature = fingerprint
        ensure(fingerprint == signature, "网格内部的二进制、运行环境或数据库 CPU 配额变化")
        raw_dir = cell / f"raw-{phase}"
        input_path = cell / f"all-{phase}.csv"
        rows = summarize.load_rows(input_path)
        summarize.check_phase(rows, manifest)
        summarize.verify_rounds(rows, raw_dir, manifest)
        for row in rows:
            lo, hi = int(row["started_unix_ms"]), int(row["finished_unix_ms"])
            ensure(receipt["start_ms"] <= lo < hi <= receipt["end_ms"], "观测不在本次执行窗口内")
            ensure(previous_end is None or lo >= previous_end, "运行时间重叠、倒退或重复使用了观测")
            if start is None:
                start = lo
            previous_end = hi
        offset, _ = summarize.detect_clock_offset_ms(input_path, phase, None)
        client_hz = float(actual["CLIENT_CLK_TCK"]) if actual.get("CLIENT_CLK_TCK") else None
        groups, _, series = summarize.build_entries(rows, db, raw_dir, offset, budget, client_hz=client_hz)
        # 调优只保留得分，逐条核验代表轮时序的跨机对齐。
        for _ in series:
            pass
        summaries = summarize.summarize_groups(groups)
        ensure(len(summaries) == len(plan["configs"]), "有效运行没有覆盖全部参测模式")
        for entry in summaries:
            tails = {label: entry[column] for label, column in TAILS.items() if entry[f"resolvable_{column}"]}
            values = (entry["rate"], entry["payload_mib_s"], *tails.values())
            ensure(all(math.isfinite(v) and v >= 0 for v in values) and entry["rate"] > 0 and
                   (phase != "copy_in" or math.isfinite(entry["inclusive_rate"]) and entry["inclusive_rate"] > 0),
                   "候选的吞吐或延迟无效")
            trials = groups[(entry["workload"], entry["client"], entry["inflight"], entry["concurrency"])]
            record = dict(
                mode=entry["client"], depth=entry["inflight"], actual_k=entry["concurrency"],
                target_k=entry["concurrency"] if phase == "concurrency" else None,
                connections=c, workers=w, rounds=entry["rounds"], samples=entry["samples"],
                min_samples=min(trial["completed"] for trial in trials),
                throughput=entry["inclusive_rate"] if phase == "copy_in" else entry["rate"],
                active_rate=entry["rate"], payload_mib_s=entry["payload_mib_s"],
                tails_us=tails, db_cores=entry["db_cores"], db_cpu_budget=budget,
                point_backend_limit_hint=entry["db_point_backend_limit_hint"],
                db_saturated=bool(entry["db_saturated"]),
                raw=f"{stage}/{cell.name}/all-{phase}.csv",
            )
            if entry["client"] == "diesel-sync-copy":
                rate_field = "inclusive_rate" if phase == "copy_in" else "rate"
                record["repeat_rounds"] = [
                    dict(throughput=trial[rate_field], tails_us={q: trial[TAILS[q]] for q in tails})
                    for trial in trials
                ]
            records.append(record)
    ensure(records and start is not None, "没有可验收的原始运行")
    return dict(records=records, conditions=signature, first_ms=start, last_ms=previous_end)


def key(row):
    return (row["mode"], row["depth"], row["target_k"], row["connections"], row["workers"])


def execution_key(row):
    point = key(row)
    return (*point[:-1], None) if row["mode"] == "diesel-sync-copy" else point


def candidate_scores(rows):
    """同步 libpq 每连接独占一个线程。相同执行形态的每一轮等权，任一轮饱和即标记整组。"""
    grouped = {}
    for row in rows:
        grouped.setdefault(execution_key(row), []).append(row)
    scores = {}
    for point, members in grouped.items():
        if point[0] == "diesel-sync-copy":
            ensure(len({r["workers"] for r in members}) == len(members)
                   and len({(r["actual_k"], r["rounds"]) for r in members}) == 1,
                   "同步 COPY 重复点的并发或轮数不一致，或存在重复网格单元")
            ensure(all(len(r["repeat_rounds"]) == r["rounds"] > 0 for r in members),
                   "同步 COPY 重复点缺少正式轮次")
            trials = [trial for row in members for trial in row["repeat_rounds"]]
            throughput = summarize.median([t["throughput"] for t in trials])
            tails = {q: summarize.median([t["tails_us"][q] for t in trials])
                     for q in TAILS if all(q in t["tails_us"] for t in trials)}
        else:
            ensure(len(members) == 1, "执行形态包含重复网格点")
            throughput, tails = members[0]["throughput"], members[0]["tails_us"]
        scores[point] = dict(throughput=throughput, tails_us=tails, grid_cells=len(members),
                             db_saturated=any(row["db_saturated"] for row in members))
    return scores


def choose(rows, targets):
    groups = {}
    for point, score in candidate_scores(rows).items():
        if not score["db_saturated"]:
            groups.setdefault(point[:3], []).append((point, score))
    selected = []
    for candidates in groups.values():
        for point, score in candidates:
            if not any(other["throughput"] >= score["throughput"]
                       and all(other["tails_us"][q] <= score["tails_us"][q] for q in targets)
                       and (other["throughput"] > score["throughput"]
                            or any(other["tails_us"][q] < score["tails_us"][q] for q in targets))
                       for _, other in candidates):
                selected.append(list(point))
    return sorted(selected)


def select(study, plan, db, db_machine=None):
    ensure(not (study / "confirmation").exists() and not (study / "selection.json").exists(),
           "选择已冻结或确认轮已有产物，不能重新选型")
    calibration = observations(study, plan, "calibration", db, db_machine=db_machine)
    targets = selection_tails(plan)
    selection = dict(plan=digest(plan), selection_tails=targets, selected=choose(calibration["records"], targets), **calibration)
    save_new(study / "selection.json", selection)
    return selection


def report(study, plan, db, calibration_db, db_machine=None, calibration_machine=None):
    calibration = read_json(study / "selection.json")
    evidence = observations(study, plan, "calibration", calibration_db, db_machine=calibration_machine)
    targets = selection_tails(plan)
    ensure(calibration == dict(plan=digest(plan), selection_tails=targets, selected=choose(evidence["records"], targets), **evidence),
           "校准原始资料与预先冻结的选择不符")
    confirmation = observations(study, plan, "confirmation", db, db_machine=db_machine, selection_id=digest(calibration))
    ensure(confirmation["conditions"] == calibration["conditions"], "确认轮的执行条件与校准轮不同")
    ensure(confirmation["first_ms"] >= calibration["last_ms"], "校准和确认的测量窗口不独立")
    baseline = {key(r): r for r in calibration["records"]}
    checks = {key(r): r for r in confirmation["records"]}
    ensure(len(baseline) == len(calibration["records"]) and len(checks) == len(confirmation["records"])
           and baseline.keys() == checks.keys(), "校准与确认网格不一致或有重复点")
    selected = {tuple(k) for k in calibration["selected"]}
    original_scores = candidate_scores(calibration["records"])
    confirmed_scores = candidate_scores(confirmation["records"])
    comparable = {}
    for shape, score in original_scores.items():
        common = comparable.setdefault(shape[:3], set(TAILS))
        common.intersection_update(score["tails_us"], confirmed_scores[shape]["tails_us"])
    result = []
    def report_order(point):
        mode, depth, target, connections, workers = point
        return depth, target or 0, mode, connections, workers

    for point in sorted(checks, key=report_order):
        confirmed = checks[point]
        initial = baseline[point]
        shape = execution_key(initial)
        before, after = original_scores[shape], confirmed_scores[shape]
        measured = comparable[shape[:3]]
        result.append(dict(phase=plan["phase"], mode=point[0], depth=point[1], target_k=point[2],
                           connections=point[3], workers=point[4], actual_k=confirmed["actual_k"],
                           effective_workers=shape[4] if shape[4] is not None else "N/A",
                           candidate_grid_cells=before["grid_cells"], selected=int(shape in selected),
                           selected_and_below_db_cpu_threshold=int(shape in selected and not after["db_saturated"]),
                           calibration_candidate_db_cpu_threshold_reached=int(before["db_saturated"]),
                           confirmation_candidate_db_cpu_threshold_reached=int(after["db_saturated"]),
                           calibration_candidate_rate=before["throughput"], confirmation_candidate_rate=after["throughput"],
                           **{f"calibration_candidate_{q}_us": before["tails_us"][q] if q in measured else None for q in TAILS},
                           **{f"confirmation_candidate_{q}_us": after["tails_us"][q] if q in measured else None for q in TAILS},
                           tail=plan["tail"], selection_tails=",".join(targets),
                           comparable_tails=",".join(q for q in TAILS if q in measured),
                           rate_unit={"copy_in": "committed_rows/s_including_verification_and_reset", "copy_out": "row_frames/s",
                                      "write": "transactions/s", "tx_pipeline": "transactions/s", "tls_connect": "logins/s"}.get(plan["phase"], "queries/s"),
                           calibration_active_rate=initial["active_rate"], confirmation_active_rate=confirmed["active_rate"],
                           calibration_payload_mib_s=initial["payload_mib_s"], confirmation_payload_mib_s=confirmed["payload_mib_s"],
                           calibration_rate=initial["throughput"], confirmation_rate=confirmed["throughput"],
                           **{f"calibration_{q}_us": initial["tails_us"][q] if q in measured else None for q in TAILS},
                           **{f"confirmation_{q}_us": confirmed["tails_us"][q] if q in measured else None for q in TAILS},
                           calibration_point_backend_limit_hint=initial["point_backend_limit_hint"],
                           confirmation_point_backend_limit_hint=confirmed["point_backend_limit_hint"],
                           db_cpu_budget=confirmed["db_cpu_budget"], calibration_db_cores=initial["db_cores"],
                           confirmation_db_cores=confirmed["db_cores"], calibration_db_cpu_threshold_reached=int(initial["db_saturated"]),
                           confirmation_db_cpu_threshold_reached=int(confirmed["db_saturated"]),
                           rounds=initial["rounds"], calibration_min_samples=initial["min_samples"],
                           confirmation_min_samples=confirmed["min_samples"],
                           calibration_median_samples=initial["samples"], confirmation_median_samples=confirmed["samples"],
                           calibration_raw=initial["raw"], confirmation_raw=confirmed["raw"]))
    with tempfile.TemporaryDirectory(dir=study) as td:
        csv_path = Path(td) / "comparison.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(result[0]))
            writer.writeheader()
            writer.writerows(result)
        output = study / "comparison.csv"
        if output.exists():
            ensure(output.read_bytes() == csv_path.read_bytes(), "先前的确认报告与本次原始证据不符")
        else:
            os.link(csv_path, output)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    plan = actions.add_parser("plan", help="冻结候选、预算及比较目标")
    plan.add_argument("study", type=Path, help="调优研究目录")
    plan.add_argument("--phase", choices=PHASES, required=True, help="基准阶段名")
    plan.add_argument("--configs", required=True, help="逗号分隔的 mode:D，concurrency 使用 mode:D:K")
    plan.add_argument("--connections", required=True, help="候选连接数列表（逗号分隔）")
    plan.add_argument("--workers", required=True, help="候选 worker 线程数列表（逗号分隔）")
    plan.add_argument("--cpus", required=True, help="客户端绑定的两个 SMT 兄弟核（如 0,1）")
    plan.add_argument("--rounds", type=int, default=2, help="每个网格点的轮数（默认 2）")
    plan.add_argument("--seconds", type=int, default=30, help="单轮最短测量时长（秒，默认 30）")
    plan.add_argument("--warmup", type=int, help="单轮预热时长（秒）")
    plan.add_argument("--max-seconds", type=int, default=604800, help="单轮硬超时上限（秒）")
    plan.add_argument("--min-samples", type=int, default=summarize.MIN_SAMPLES, help="每轮最少有效延迟观测数")
    plan.add_argument("--seed", default="0", help="轮次随机种子（默认 0）")
    plan.add_argument("--tail", choices=("all", *TAILS), default="all", help="选型比较关注的尾延迟分位")
    plan.add_argument("--copy-in-rows", type=int, default=1000, help="每次 COPY IN 批行数（默认 1000）")
    plan.add_argument("--copy-out-rows", type=int, default=200000, help="每次 COPY OUT 总行数（默认 200000）")
    plan.add_argument("--segment-batches", type=int, default=10000, help="COPY IN 每计时段批数（默认 10000）")
    plan.add_argument("--write-rows", type=int, default=200000, help="写入负载热表行数（默认 200000）")
    plan.add_argument("--unix-path", help="同机 PostgreSQL Unix 域套接字完整路径（默认读取 CPG_UNIX_PATH）")
    plan.add_argument("--db-cpus", help="同机模式下数据库绑定的 CPU 列表（默认读取 CPG_DB_CPUS）")
    run = actions.add_parser("run", help="依次运行全部网格点")
    run.add_argument("study", type=Path, help="调优研究目录")
    run.add_argument("stage", choices=PASSES, help="运行阶段：calibration 或 confirmation")
    run.add_argument("--dry-run", action="store_true", help="仅预检并打印执行计划，不运行压测")
    for action in ("select", "report"):
        sub = actions.add_parser(action, help="从校准结果选型" if action == "select" else "生成校准与确认对比报告")
        sub.add_argument("study", type=Path, help="调优研究目录")
        sub.add_argument("--db-csv", type=Path, required=True, help="本遍 PostgreSQL 实际采样 CSV")
        sub.add_argument("--db-machine", type=Path, help="本遍数据库机硬件快照，默认与 --db-csv 同目录的 machine-db.txt")
        if action == "report":
            sub.add_argument("--calibration-db-machine", type=Path, help="校准硬件快照，默认与校准数据库时序同目录的 machine-db.txt")
            sub.add_argument("--calibration-db-csv", type=Path, help="复核选择所用的校准采样 CSV，默认 calibration/db.csv")
    args = parser.parse_args(argv)
    if args.action == "plan":
        create_plan(args)
        print("已写入调优方案 plan.json")
        return
    frozen = checked_plan(read_json(args.study / "plan.json"))
    if args.action == "run":
        count = run_grid(args.study, frozen, args.stage, args.dry_run or os.getenv("DRY_RUN") == "1")
        print(f"已验证 {count} 个网格点")
    elif args.action == "select":
        result = select(args.study, frozen, args.db_csv, args.db_machine)
        print(f"已冻结 {len(result['selected'])} 个校准候选")
    else:
        result = report(args.study, frozen, args.db_csv, args.calibration_db_csv or args.study / "calibration/db.csv",
                        args.db_machine, args.calibration_db_machine)
        print(f"已写入 {len(result)} 个候选的独立确认结果 comparison.csv")


if __name__ == "__main__":
    try:
        main()
    except Invalid as error:
        sys.exit(f"调优失败（{error}）")
    except OSError as error:
        sys.exit(f"无法读写调优文件或启动命令（{error.strerror}）")
    except (KeyError, ValueError, TypeError) as error:
        sys.exit(f"计划、参数或原始数据格式错误（{type(error).__name__}）")
