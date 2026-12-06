#!/usr/bin/env python3
"""在新目录逐个执行冻结矩阵的正式单元，封存后按实际顺序合并。"""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
import csv
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from itertools import chain
from uuid import uuid4

import build_info
import campaign_bundle
import campaign_resources
import campaign_process
import summarize
import topology
import tuning


HERE = Path(__file__).resolve().parent
PHASE_KEYS = ("CONFIGS", "ROUNDS", "SECONDS", "WARMUP", "CONNECTIONS", "WORKERS", "MIN_SAMPLES")
ENV_KEYS = ("MIN_SAMPLES", "MAX_SECONDS", "COPY_IN_ROWS", "COPY_OUT_ROWS", "COPY_IN_SEGMENT_BATCHES", "WRITE_ROWS")
OPTIONAL_ENV_KEYS = ("CPG_UNIX_PATH", "CPG_DB_CPUS")
FIXTURE_ROWS = {"copy_in": "COPY_IN_ROWS", "copy_out": "COPY_OUT_ROWS", "write": "WRITE_ROWS", "tx_pipeline": "WRITE_ROWS"}
MAX_BUDGET_MINUTES = 600
HEADER = re.compile(r"=== 阶段 (\w+) \(workload=(\w+) rounds=(\d+) sec=(\d+)s conns=(\d+) workers=(\d+) cpus=([\d,-]+) min_samples=(\d+|auto)\)")
UNIT = re.compile(r"DRY_RUN：CPG_CLIENT_MODE=([a-z0-9-]+) CPG_CONCURRENCY=(\d+) taskset -c [\d,-]+ .+ (\d+) (\d+) (\d+) (\d+)$")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def now():
    return time.time_ns() // 1_000_000


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_json(path, value, replace=False):
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        file = Path(temp) / "pending"
        with file.open("w", encoding="utf-8", newline="\n") as out:
            json.dump(value, out, ensure_ascii=False, sort_keys=True, allow_nan=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        if replace:
            file.replace(path)
        else:
            os.link(file, path)
        campaign_bundle.sync_directory(path.parent)


def ensure_directory(path):
    if path.is_dir():
        return
    require(path.parent != path, "指定的存储卷不可用")
    ensure_directory(path.parent)
    path.mkdir(exist_ok=True)
    campaign_bundle.sync_directory(path.parent)


@contextmanager
def lock(path):
    with path.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise ValueError("计划或工作目录正在使用") from error
        else:
            import fcntl
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError("计划或工作目录正在使用") from error
        yield handle


def prefix(phase):
    return "CONC" if phase == "concurrency" else phase.upper()


def control_names():
    return {*ENV_KEYS, *OPTIONAL_ENV_KEYS, *(f"{prefix(p)}_{k}" for p in tuning.PHASES for k in PHASE_KEYS)}


def plan_rounds(plan):
    return int(plan.get("rounds", 2))


def environment(plan, binaries):
    excluded = control_names() | {"PHASES", "PHASE", "ORDER_SEED", "CLIENT_CPUS", "ROUNDS", "ALLOC_TIMESERIES",
                                  "OUT_DIR", "BIN_DIR", "DRY_RUN", "CPG_HISTOGRAM_PATH", "CPG_HEAP_TRACE_PATH",
                                  "CPG_COPY_IN_SEGMENT", "CPG_RECEIVE_MULTI", "CPG_PILOT_DB_CONDITIONS",
                                  "CPG_CAPTURE_PING"}
    env = {k: v for k, v in os.environ.items() if k not in excluded}
    env.update(plan["overrides"], PHASES=",".join(plan["phases"]), ORDER_SEED=plan["seed"], ROUNDS=str(plan_rounds(plan)),
               CLIENT_CPUS=plan["cpus"], ALLOC_TIMESERIES=str(int(plan["mode"] == "allocations")),
               BIN_DIR=binaries.resolve().as_posix(), LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
    if not plan["require_paired"]:
        env.pop("CPG_DIAG_CLIENT_CGROUP", None)
    return env


def parse_schedule(stderr, plan):
    steps = []
    configs = defaultdict(list)
    expected_rounds = plan_rounds(plan)
    round_marker = re.compile(rf"第 (\d+)/{expected_rounds} 轮开始")
    phase = header = round_number = None
    for line in stderr.splitlines():
        if match := HEADER.search(line):
            phase, workload, rounds, seconds, connections, workers, cpus, samples = match.groups()
            require(phase in plan["phases"] and int(rounds) == expected_rounds and cpus == plan["cpus"],
                    "dry-run 阶段条件不符合正式计划")
            header = dict(phase=phase, workload=workload, seconds=int(seconds), connections=int(connections),
                          workers=int(workers), minimum_raw=samples)
            round_number = None
        elif match := round_marker.search(line):
            round_number = int(match[1])
        elif match := UNIT.search(line):
            require(header and round_number in range(1, expected_rounds + 1), "dry-run 单元缺少阶段或轮号")
            mode, tasks, c, d, seconds, warmup = match.groups()
            require(mode in summarize.CLIENT_ORDER and int(c) == header["connections"] and
                    int(seconds) == header["seconds"], "dry-run 单元不符合阶段参数")
            spec = f"{mode}:{d}" + (f":{tasks}" if phase == "concurrency" else "")
            require(phase == "concurrency" or int(tasks) == int(c) * int(d), "单元在途与并发不一致")
            if header["minimum_raw"] == "auto":
                minimum = summarize.MIN_SAMPLES
            else:
                minimum = int(header["minimum_raw"])
                require(minimum >= summarize.MIN_SAMPLES, "dry-run 阶段样本门槛不符合正式计划")
            base_header = {k: v for k, v in header.items() if k != "minimum_raw"}
            steps.append(base_header | dict(index=len(steps) + 1, round=round_number, spec=spec, mode=mode,
                                            depth=int(d), concurrency=int(tasks), warmup=int(warmup), minimum=minimum))
            if round_number == 1:
                configs[phase].append(spec)
    require(list(configs) == plan["phases"], "dry-run 没有完整覆盖所选阶段")
    expected = [(p, r, s) for p in plan["phases"] for r in range(1, expected_rounds + 1) for s in
                summarize.round_order(",".join(configs[p]), next(v["connections"] for v in steps if v["phase"] == p),
                                      plan["seed"], p, r)]
    require(expected == [(s["phase"], s["round"], s["spec"]) for s in steps], "dry-run 顺序与正式平衡排列不符")
    return steps


def snapshot(plan, binary):
    info = read_json(binary / "build-info.json")
    build_info.validate_info(info)
    require(info["mode"] == plan["mode"] and info["source_sha256"] == plan["source"]
            and info["binaries"] == build_info.binary_ids(binary), "构建档案与实际程序不一致")
    return digest(info)


def publish_plan(root, plan):
    """在全新的目录原子发布预登记计划和空账本。"""
    ensure_directory(root.parent)
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        staged = Path(tmp) / "catalog"
        staged.mkdir()
        (staged / "accepted").mkdir()
        (staged / "attempts").mkdir()
        atomic_json(staged / "plan.json", {"sha256": digest(plan), "plan": plan})
        campaign_bundle.publish_directory(staged, root)
        campaign_bundle.sync_directory(root.parent)


def dry_schedule(plan, binary, settings=None):
    env = environment(plan, binary)
    env.update(settings or {})
    env["DRY_RUN"] = "1"
    result = subprocess.run([os.environ.get("BASH", "bash"), (HERE / "run-all.sh").as_posix()],
                            env=env, capture_output=True, text=True, encoding="utf-8", check=False)
    require(result.returncode == 0, "冻结运行器的 dry-run 失败，请检查配置及 Bash/Python 环境")
    return parse_schedule(result.stderr, plan)


def apply_choices(plan, binary, files):
    """读入独立 pilot 的选择，不接收其观测。按新的实际 K 分组后重新生成反序轮次。"""
    import pilot

    by_phase = {}
    choices = {}
    overrides = dict(plan["overrides"])
    expected_pilot_method = pilot.method()
    expected_transport = "unix" if overrides.get("CPG_UNIX_PATH", "").strip() else "tcp"
    plan_db_cpus = (
        topology.cpu_list(overrides["CPG_DB_CPUS"])
        if expected_transport == "unix" and overrides.get("CPG_DB_CPUS", "").strip()
        else None
    )
    for file in files:
        with file.open("rb") as source:
            contents = source.read()
        choice = json.loads(contents)
        phase = choice.get("phase")
        require(type(choice.get("format")) is int and choice["format"] in (1, 2) and phase in plan["phases"]
                and phase not in by_phase, "选择文件阶段无效、重复或不在正式计划内")
        require(choice.get("source_sha256") == plan["source"] and choice.get("method_sha256") == plan["method"]
                and re.fullmatch(r"[a-f0-9]{64}", choice.get("pilot_plan_sha256", "")),
                "pilot 选择属于不同源码、正式方法或缺少独立的 pilot 计划摘要")
        if "pilot_method_sha256" in choice or choice["format"] == 2:
            require(choice.get("pilot_method_sha256") == expected_pilot_method, "pilot 选择的短测方法摘要不符")
        if "cpus" in choice:
            require(choice["cpus"] == plan["cpus"], "pilot 与正式测量使用不同的客户端 CPU")
        if "transport" in choice:
            require(choice["transport"] in ("tcp", "unix") and choice["transport"] == expected_transport,
                    "pilot 选择与正式计划属于不同传输赛道")
            raw_choice_db_cpus = choice.get("db_cpus")
            if expected_transport == "unix":
                require(isinstance(raw_choice_db_cpus, str) and bool(raw_choice_db_cpus.strip())
                        and plan_db_cpus is not None,
                        "同机 Unix 域套接字选择缺少数据库 CPU 集合")
                try:
                    choice_db_cpus = topology.cpu_list(raw_choice_db_cpus.strip())
                except ValueError as error:
                    raise ValueError("pilot 选择中的数据库 CPU 列表无效") from error
                require(choice_db_cpus == plan_db_cpus, "pilot 选择与正式计划的同机数据库 CPU 集合不一致")
            else:
                require(raw_choice_db_cpus in (None, ""), "TCP 赛道的选择不应携带同机数据库 CPU 集合")
        if "mode" in choice:
            require(choice["mode"] in {"native", plan["mode"]}, "选择文件来自其他构建模式")
            if choice["mode"] == "allocations":
                require(re.fullmatch(r"[a-f0-9]{64}", choice.get("native_choice_sha256") or ""),
                        "分配短测缺少对应的 native 选择")
        if "build_sha256" in choice:
            require(re.fullmatch(r"[a-f0-9]{64}", choice["build_sha256"]), "pilot 构建摘要无效")
            if choice.get("mode", "native") == plan["mode"] and "build" in plan:
                require(choice["build_sha256"] == plan["build"], f"pilot 与正式 {plan['mode']} 二进制不同")
        conditions = {}
        if "pilot_method_sha256" in choice:
            conditions["pilot_method_sha256"] = choice["pilot_method_sha256"]
        if choice["format"] == 2:
            require(choice.get("cpus") == plan["cpus"] and choice.get("mode") in {"native", plan["mode"]}, "pilot 缺少客户端核或构建模式")
            for key in ("db_conditions_sha256", "db_observation_target", "pilot_evidence_sha256", "build_sha256"):
                require(re.fullmatch(r"[a-f0-9]{64}", choice.get(key, "")), "pilot 环境、证据或构建摘要无效")
            conditions.update({key: choice[key] for key in ("db_conditions_sha256", "db_observation_target", "pilot_evidence_sha256")})
            setting = FIXTURE_ROWS.get(phase)
            rows = choice.get("workload_settings")
            require(isinstance(rows, dict) and rows.keys() == ({setting} if setting else set()), "pilot 夹具参数与阶段不符")
            if setting:
                count = rows[setting]
                require(type(count) is int and count > 0 and overrides.get(setting, str(count)) == str(count),
                        f"正式 {setting} 与 pilot 夹具行数不符")
                overrides[setting] = str(count)
        first = {s["spec"]: s for s in plan["steps"] if s["phase"] == phase and s["round"] == 1}
        shapes = {}
        for item in choice["choices"]:
            spec = item["spec"]
            c, w = item["connections"], item["workers"]
            require(spec in first and spec not in shapes and type(c) is int and type(w) is int and 0 < w <= c,
                    "正式选择含重复/未知配置或不可用的连接数与 worker 数")
            shapes[spec] = (c, w)
        require(shapes.keys() == first.keys(), "选择文件没有覆盖该阶段所有正式配置")
        grid = defaultdict(list)
        normalized = {}
        for spec, (c, w) in shapes.items():
            base = first[spec]
            k = base["concurrency"] if phase == "concurrency" else c * base["depth"]
            key = f"{base['mode']}:{base['depth']}:{k}"
            require(key not in normalized, "不同选择映射到相同的正式形态")
            updated = base | {"connections": c, "workers": w, "concurrency": k}
            normalized[key] = updated
            if (c, w) != (base["connections"], base["workers"]):
                grid[c, w].append(spec)
        # 每种改变了资源形态的组合再走正式 capability / COPY 段配额检查（携带已吸收的夹具覆写）。
        for (c, w), specs in grid.items():
            dry_schedule(plan | {"phases": [phase], "overrides": overrides}, binary, {
                f"{prefix(phase)}_CONFIGS": ",".join(specs), f"{prefix(phase)}_CONNECTIONS": str(c),
                f"{prefix(phase)}_WORKERS": str(w),
            })
        ordered = []
        for r in range(1, plan_rounds(plan) + 1):
            for key in summarize.round_order(",".join(normalized), 1, plan["seed"], phase, r):
                ordered.append(normalized[key] | {"round": r})
        by_phase[phase] = ordered
        choices[phase] = {
            "file_sha256": hashlib.sha256(contents).hexdigest(), "pilot_plan_sha256": choice["pilot_plan_sha256"],
            "pilot_build_sha256": choice.get("build_sha256"), "configurations": len(shapes), **conditions,
        }
    revised = []
    for phase in plan["phases"]:
        previous = (s for s in plan["steps"] if s["phase"] == phase)
        revised.extend(by_phase.get(phase, previous))
    plan["steps"] = [step | {"index": i} for i, step in enumerate(revised, 1)]
    plan["choices"].update(choices)
    plan["overrides"] = overrides


def is_high_throughput_tail_step(step):
    """判定是否属于须冲刺 N >= 10^8 极深分位的高吞吐数据路径。"""
    phase, depth = step["phase"], step["depth"]
    return (
        (phase in ("read", "group_batch", "tls") and depth >= 64)
        or (phase == "concurrency" and depth > 1)
        or phase in ("tx_pipeline", "copy_in", "copy_out")
    )


def budget_steps(
    plan,
    files,
    minutes,
    reserve,
    max_samples=summarize.FULL_TAIL_SAMPLES,
    quota_policy="group",
):
    """用同构建短测的较慢轮预估单元成本，按 group（同组等额）或 tiered（高吞吐冲刺 10^8 + 同组等时长）冻结样本数。"""
    require(0 < minutes <= MAX_BUDGET_MINUTES and 0 <= reserve < 100,
            f"预算分钟数须在 1..={MAX_BUDGET_MINUTES} 之间且预留百分比须在 0..100 之间")
    require(max_samples >= summarize.MIN_SAMPLES, "预算单轮样本上限不得低于准入门槛")
    require(quota_policy in ("group", "tiered"), "配额策略须为 group 或 tiered")
    records = {choice["phase"]: choice for choice in map(read_json, files)}
    require(set(records) == set(plan["phases"]), "预算需要所有阶段的选参和本模式短测")
    require(
        all(
            plan["overrides"].get(k, "auto") == "auto"
            for k in ("MIN_SAMPLES", *(f"{prefix(p)}_MIN_SAMPLES" for p in plan["phases"]))
        ),
        "预算自动选样时请移除显式 MIN_SAMPLES",
    )
    groups = defaultdict(list)
    usable_seconds = minutes * 60 * (1 - reserve / 100)
    for step in plan["steps"]:
        choice = records[step["phase"]]
        require(choice["mode"] == plan["mode"], "预算需要使用当前构建模式实测的速率")
        item = next(v for v in choice["choices"] if v["spec"] == step["spec"])
        timing = item.get("timing", {})
        values = [timing.get(k) for k in ("active_rate", "unit_rate", "setup_seconds", "warmup")]
        require(all(type(v) in (int, float) and math.isfinite(v) for v in values), "短测缺少有效计时与准备开销")
        active, rate, setup, warmup = values
        require(active > 0 and rate > 0 and setup >= 0 and warmup >= 0, "短测速率和准备时长无效")
        segment = 1
        if step["phase"] == "copy_in":
            segment_batches = int(plan["overrides"].get("COPY_IN_SEGMENT_BATCHES", 10000))
            copy_in_rows = int(plan["overrides"].get("COPY_IN_ROWS", 1000))
            require(timing.get("segment_batches") == timing.get("warmup_batches") == segment_batches,
                    "COPY 估时要求短测和正式测量使用等长的预热段和计时段")
            segment = segment_batches * copy_in_rows
        else:
            setup += max(0, step["warmup"] - warmup)
        # 除去预热、清理及段间维护后，还须满足正式窗口的最短有效业务时长。
        minimum = max(summarize.MIN_SAMPLES, math.ceil(step["seconds"] * active))
        key = (step["phase"], step["depth"], step["concurrency"] if step["phase"] == "concurrency" else 0)
        groups[key].append((step, rate, setup, segment, minimum))

    if quota_policy == "tiered":
        def step_quota(step, rate, segment, minimum, extra, high_tp_cap_s):
            if plan["mode"] == "allocations":
                return (minimum + segment - 1) // segment * segment
            if is_high_throughput_tail_step(step):
                full_target = (max_samples + segment - 1) // segment * segment
                if high_tp_cap_s > 0 and full_target / rate <= high_tp_cap_s:
                    return max(full_target, (minimum + segment - 1) // segment * segment)
            window_quota = max(summarize.MIN_SAMPLES, math.floor(rate * extra / segment) * segment)
            target = min(max_samples, window_quota)
            return max(target, (minimum + segment - 1) // segment * segment)

        def forecast_tiered(extra, high_tp_cap_s, freeze=False):
            by_phase = defaultdict(float)
            for entries in groups.values():
                # 串行可比组共享同组可达到的等时长样本，无人工低上限；高吞吐路径对可按时跑完 10^8 的适配器优先锁定 >= 10^8。
                is_high = is_high_throughput_tail_step(entries[0][0])
                if plan["mode"] != "allocations" and not is_high:
                    group_quota = min(
                        max_samples,
                        min(
                            max(summarize.MIN_SAMPLES, math.floor(rate * extra / segment) * segment)
                            for _, rate, _, segment, _ in entries
                        ),
                    )
                    for step, rate, setup, segment, minimum in entries:
                        count = (max(group_quota, minimum) + segment - 1) // segment * segment
                        by_phase[step["phase"]] += setup + count / rate
                        if freeze:
                            step["minimum"] = group_quota
                else:
                    for step, rate, setup, segment, minimum in entries:
                        quota = step_quota(step, rate, segment, minimum, extra, high_tp_cap_s)
                        by_phase[step["phase"]] += setup + quota / rate
                        if freeze:
                            step["minimum"] = quota
            return by_phase

        base = sum(forecast_tiered(0.0, 0.0).values())
        require(base <= usable_seconds,
                f"全部预热、重置及最短测量窗口预计至少 {base / 60:.1f} 分钟，可用 {usable_seconds / 60:.1f} 分钟")
        if plan["mode"] == "allocations":
            by_phase = forecast_tiered(0.0, 0.0, freeze=True)
            estimate = sum(by_phase.values())
            return dict(minutes=minutes, reserve_percent=reserve, max_samples=max_samples,
                        quota_policy=quota_policy, estimated_seconds=round(estimate, 1),
                        by_phase_seconds={k: round(v, 1) for k, v in by_phase.items()})

        best_cap_s = 0.0
        for candidate_cap in (300.0, 240.0, 180.0, 150.0, 120.0, 90.0, 60.0, 45.0, 30.0, 20.0):
            if sum(forecast_tiered(0.0, candidate_cap).values()) <= usable_seconds:
                best_cap_s = candidate_cap
                break
        low, high = 0.0, usable_seconds
        for _ in range(40):
            middle = (low + high) / 2
            if sum(forecast_tiered(middle, best_cap_s).values()) <= usable_seconds:
                low = middle
            else:
                high = middle
        by_phase = forecast_tiered(low, best_cap_s, freeze=True)
        estimate = sum(by_phase.values())
        return dict(minutes=minutes, reserve_percent=reserve, max_samples=max_samples,
                    quota_policy=quota_policy, high_throughput_cap_seconds=best_cap_s,
                    estimated_seconds=round(estimate, 1),
                    by_phase_seconds={k: round(v, 1) for k, v in by_phase.items()})

    def forecast(extra, freeze=False):
        by_phase = defaultdict(float)
        for entries in groups.values():
            # 给每个可比组同样的额外采样时长，以较慢客户端可完成的数量确定组内共同配额。
            quota = min(max_samples, min(
                max(summarize.MIN_SAMPLES, math.floor(rate * extra / segment) * segment)
                for _, rate, _, segment, _ in entries))
            for step, rate, setup, segment, minimum in entries:
                count = (max(quota, minimum) + segment - 1) // segment * segment
                by_phase[step["phase"]] += setup + count / rate
                if freeze:
                    step["minimum"] = quota
        return by_phase

    base = sum(forecast(0).values())
    require(base <= usable_seconds,
            f"全部预热、重置及最短测量窗口预计至少 {base / 60:.1f} 分钟，可用 {usable_seconds / 60:.1f} 分钟")
    low, high = 0.0, usable_seconds
    for _ in range(40):
        middle = (low + high) / 2
        if sum(forecast(middle).values()) <= usable_seconds:
            low = middle
        else:
            high = middle
    by_phase = forecast(low, freeze=True)
    estimate = sum(by_phase.values())
    return dict(minutes=minutes, reserve_percent=reserve, max_samples=max_samples,
                quota_policy=quota_policy, estimated_seconds=round(estimate, 1),
                by_phase_seconds={k: round(v, 1) for k, v in by_phase.items()})


def init(args):
    unix_path = os.environ.get("CPG_UNIX_PATH", "").strip()
    default_phases = [p for p in tuning.PHASES if p not in ("tls", "tls_connect")] if unix_path else list(tuning.PHASES)
    phases = args.phases.split(",") if args.phases is not None else default_phases
    require(len(phases) == len(set(phases)) and all(p in tuning.PHASES for p in phases), "阶段无效或重复")
    require(not unix_path or all(p not in ("tls", "tls_connect") for p in phases), "Unix 域套接字计划不支持 TLS 阶段")
    require(re.fullmatch(r"[0-9]+,[0-9]+", args.cpus), "请给出实测 SMT 兄弟对")
    pair = sorted({int(cpu) for cpu in args.cpus.split(",")})
    require(len(pair) == 2, "SMT 兄弟对需要两个不同的逻辑 CPU")
    require(args.rounds >= 2 and args.rounds % 2 == 0, "正式计划需要不少于 2 的偶数轮次")
    overrides = {
        key: os.environ[key].strip()
        for key in sorted(control_names())
        if os.environ.get(key, "").strip()
    }
    if not unix_path:
        overrides.pop("CPG_DB_CPUS", None)
    else:
        require("CPG_DB_CPUS" in overrides, "同机 Unix 域套接字计划须显式设置 CPG_DB_CPUS")
    for key, value in overrides.items():
        if key == "CPG_UNIX_PATH":
            try:
                topology.parse_unix_socket_path(value)
                valid = True
            except ValueError:
                valid = False
        elif key == "CPG_DB_CPUS":
            try:
                db_cpus = topology.cpu_list(value)
            except ValueError:
                valid = False
            else:
                valid = bool(db_cpus)
                if valid:
                    require(
                        set(pair).isdisjoint(db_cpus) and len(db_cpus) >= len(pair) * 2,
                        "同机 Unix 域套接字的客户端与数据库 CPU 重叠或数据库核数不足客户端的 2 倍",
                    )
        elif key.endswith("_CONFIGS"):
            valid = bool(re.fullmatch(r"[a-z0-9,:-]+", value))
        elif key == "MIN_SAMPLES" or key.endswith("_MIN_SAMPLES"):
            valid = value == "auto" or (value.isascii() and value.isdecimal())
        else:
            valid = (not key.endswith("_ROUNDS") or value == str(args.rounds)) and value.isascii() and value.isdecimal()
        require(valid, f"公开计划参数 {key} 的取值无效")
    plan = dict(format=1, campaign=uuid4().hex, created_ms=now(), phases=phases, seed=args.seed,
                rounds=args.rounds, require_paired=args.require_paired, choices={},
                mode=args.mode, cpus=",".join(map(str, pair)), overrides=overrides, source=build_info.source_id(),
                method=build_info.method_id())
    for name in ("source", "method"):
        expected = getattr(args, "expected_" + name)
        require(expected is None or expected == plan[name], f"当前 {name} 摘要与指定发布候选不同")
    binary = args.bin_dir or HERE / "bin" / args.mode
    if not args.dry_run:
        plan["build"] = snapshot(plan, binary)
    plan["steps"] = dry_schedule(plan, binary)
    if args.choices:
        apply_choices(plan, binary, args.choices)
    require(not args.hard_deadline or args.budget_minutes is not None, "硬期限需要明确的墙钟预算")
    if args.budget_minutes is not None:
        plan["budget"] = budget_steps(
            plan, args.choices, args.budget_minutes, args.reserve_percent, args.max_samples, args.quota_policy
        )
        plan["budget"]["hard_deadline"] = args.hard_deadline
    if args.dry_run:
        return {"units": len(plan["steps"]), "budget": plan.get("budget"), "by_phase": dict(Counter(s["phase"] for s in plan["steps"])),
                "source": plan["source"], "method": plan["method"]}
    publish_plan(args.campaign, plan)
    return {"campaign": plan["campaign"], "plan_sha256": digest(plan), "units": len(plan["steps"]),
            "source": plan["source"], "method": plan["method"]}


def state(root):
    record = read_json(root / "plan.json")
    plan, identity = record["plan"], record["sha256"]
    require(digest(plan) == identity, "计划摘要损坏")
    receipts = []
    parent = identity
    for i, file in enumerate(sorted((root / "accepted").glob("*.json")), 1):
        item = read_json(file)
        require(file.name == f"{i:06}.json" and i <= len(plan["steps"]) and item["sha256"] == digest(item["receipt"]),
                "签收文件缺失、插入、损坏或次序不符")
        receipt = item["receipt"]
        require(receipt["parent"] == parent and receipt["plan"] == identity and receipt["index"] == i,
                "签收链混入其他计划或轮次")
        receipts.append(receipt)
        parent = item["sha256"]
    pointer = root / "current.json"
    active = read_json(pointer) if pointer.exists() else None
    if active and active["index"] <= len(receipts):
        active = None
    if active:
        require(active == read_json(root / "attempts" / (active["id"] + ".json")) and active["plan"] == identity
                and active["index"] == len(receipts) + 1, "活动预约与签收链不符")
    return plan, identity, receipts, parent, active


def check_version(plan):
    require(build_info.source_id() == plan["source"] and build_info.method_id() == plan["method"], "当前源码或测量方法与冻结计划不符")


def attempt_path(ticket):
    path = Path(ticket["path"])
    require(not path.is_symlink() and read_json(path / "ticket.json") == ticket, "运行目录缺失或不属于本次预约")
    return path


def prepare(root, work, retry):
    plan, identity, receipts, _, active = state(root)
    check_version(plan)
    require(len(receipts) < len(plan["steps"]), "本计划已全部签收")
    if active:
        path = Path(active["path"])
        require(path.parent.parent == work.resolve(), "该活动预约属于其他工作目录")
        if not retry:
            attempt_path(active)
            return active
        if path.exists():
            attempt_path(active)
        packing = path / "packing.json"
        require(not packing.exists() or not Path(read_json(packing)["archive"]).exists(),
                "本单元已有包待签收，请重试 seal")
        if completed_marker(path / "run", plan["steps"][len(receipts)]) and not (path / "retired.json").exists():
            try:
                unit_evidence(path, plan, plan["steps"][len(receipts)], active)
            except (ValueError, OSError, KeyError, SystemExit):
                pass
            else:
                raise ValueError("本单元的业务测量已完成，请先验收资源并封存")
        ticket_outcome = {"ticket": active["id"], "index": active["index"], "observed_ms": now(),
                          "status": "unfinished", "exit": None}
        if (path / "exit.json").is_file():
            ticket_outcome["exit"] = read_json(path / "exit.json")
        if (path / "retired.json").is_file():
            ticket_outcome.update(status="retired", reason=read_json(path / "retired.json")["reason"])
        outcome_path = root / "attempts" / (active["id"] + ".outcome.json")
        if not outcome_path.exists():
            atomic_json(outcome_path, ticket_outcome)
    issued = now()
    budget_start = None
    if "budget" in plan:
        source = active or (receipts[0] if receipts else None)
        budget_start = source["budget_start_ms"] if source else issued
        if plan["budget"].get("hard_deadline"):
            require(issued < budget_start + plan["budget"]["minutes"] * 60_000, "正式预算已用尽，不能预约新测量")
    unit = len(receipts) + 1
    rid = uuid4().hex
    base = work.resolve() / plan["campaign"]
    ensure_directory(base)
    path = base / f"{unit:06}-{rid}"
    path.mkdir(exist_ok=False)
    campaign_bundle.sync_directory(base)
    ticket = dict(id=rid, index=unit, plan=identity, issued_ms=issued, path=str(path), retry_of=active["id"] if active else None)
    if budget_start is not None:
        ticket["budget_start_ms"] = budget_start
    (path / "observations").mkdir()
    atomic_json(path / "ticket.json", ticket)
    atomic_json(root / "attempts" / (rid + ".json"), ticket)
    atomic_json(root / "current.json", ticket, True)
    return ticket


def completed_marker(directory, step):
    file = directory / f"run-{step['phase']}.txt"
    return file.is_file() and "COMPLETE_METHOD_SHA256" in summarize.phase_parameters(file)


def unit_evidence(path, plan, step, ticket):
    phase = step["phase"]
    run = path / "run"
    manifest = run / f"run-{phase}.txt"
    p = summarize.phase_parameters(manifest)
    info = build_info.check_archive(run, p)
    require(digest(info) == plan["build"] and p["SOURCE_SHA256"] == plan["source"] and p["METHOD_SHA256"] == plan["method"],
            "单元使用了其他构建、源码或方法")
    expected = {"PHASE": phase, "workload": step["workload"],
              "TRANSPORT": "unix" if "CPG_UNIX_PATH" in plan["overrides"] else "tcp",
              "CONFIGS": step["spec"], "ROUNDS": "1", "ORDER_SEED": plan["seed"],
              "CLIENT_CPUS": plan["cpus"], "MIN_SAMPLES": str(step["minimum"]), "CONNECTIONS": str(step["connections"]),
              "WORKERS": str(step["workers"]), "SECONDS": str(step["seconds"]), "WARMUP": str(step["warmup"])}
    require(all(p.get(k) == v for k, v in expected.items()) and
            p.get("CPG_DB_CPUS") == plan["overrides"].get("CPG_DB_CPUS") and
            all(p.get(k) == v for k, v in plan["overrides"].items()
                if k in ENV_KEYS and k != "MIN_SAMPLES"), "单元参数偏离冻结计划")
    rows = summarize.load_rows(run / f"all-{phase}.csv")
    summarize.check_phase(rows, manifest)
    row, = rows
    launch = read_json(path / "started.json")
    require(launch["ticket"] == ticket["id"] and ticket["issued_ms"] <= launch["start_ms"] <= int(row["started_unix_ms"])
            <= int(row["finished_unix_ms"]) <= now() + 1, "测量不属于本次预约的执行窗口")
    if plan.get("budget", {}).get("hard_deadline"):
        deadline = ticket["budget_start_ms"] + plan["budget"]["minutes"] * 60_000
        require(int(row["finished_unix_ms"]) <= deadline, "测量在正式预算期限之后完成")
    completed = path / "exit.json"
    if completed.is_file():
        exit_record = read_json(completed)
        require(exit_record["ticket"] == ticket["id"] and exit_record["code"] == 0
                and int(row["finished_unix_ms"]) <= exit_record["end_ms"], "单元没有成功退出或业务窗口不属于该次运行")
    require(re.fullmatch(r"[a-f0-9]{64}", p.get("DB_OBSERVATION_TARGET", "")), "单元缺少数据库标识")
    expected_conditions = plan.get("choices", {}).get(phase, {}).get("db_conditions_sha256")
    require(not expected_conditions or p.get("DB_CONDITIONS_SHA256") == expected_conditions,
            "实测数据库端点、数据库或执行设置与 pilot 不同")
    return row, p


def run_unit(root, work, binary, retry):
    require(sys.platform.startswith("linux"), "正式执行需要 Linux")
    with lock(work / "runner.lock") as guard, lock(root / "campaign.lock") as campaign_guard:
        ticket = prepare(root, work, retry)
        plan, _, receipts, _, _ = state(root)
        step = plan["steps"][len(receipts)]
        path = attempt_path(ticket)
        require(not (path / "retired.json").exists(), "预约已退役，请用 --retry 创建新尝试")
        binary = binary or HERE / "bin" / plan["mode"]
        require(snapshot(plan, binary) == plan["build"], "待执行二进制与冻结计划不同")
        if completed_marker(path / "run", step):
            unit_evidence(path, plan, step, ticket)
            return ticket | {"status": "ready_to_seal"}
        require(not (path / "started.json").exists(), "已有未完成尝试；保留现场，使用 --retry 在新目录重跑")
        phase = step["phase"]
        configuration = {"CONFIGS": step["spec"], "ROUNDS": 1, "WORKERS": step["workers"],
                         "CONNECTIONS": step["connections"], "SECONDS": step["seconds"], "WARMUP": step["warmup"],
                         "MIN_SAMPLES": step["minimum"]}
        env = environment(plan, binary)
        conditions = plan.get("choices", {}).get(phase, {}).get("db_conditions_sha256")
        if conditions:
            env["CPG_PILOT_DB_CONDITIONS"] = conditions
        env.update({f"{prefix(phase)}_{key}": str(value) for key, value in configuration.items()})
        env.update(PHASES=phase, DRY_RUN="0", OUT_DIR=(path / "run").as_posix(),
                   ORDER_SEED=plan["seed"], MIN_SAMPLES=str(step["minimum"]))
        if step["index"] > 1:
            env["CPG_CAPTURE_PING"] = "0"
        require(not plan["require_paired"] or env.get("CPG_DIAG_CLIENT_CGROUP"), "配对诊断计划缺少专用客户端 cgroup")
        deadline_ms = None
        if plan.get("budget", {}).get("hard_deadline"):
            deadline_ms = ticket["budget_start_ms"] + plan["budget"]["minutes"] * 60_000
            require(now() < deadline_ms, "正式预算已用尽，不能启动测量")
        atomic_json(path / "started.json", {"ticket": ticket["id"], "start_ms": now()})
        # Bash 持有两把锁。若控制器异常消失，仍在运行的单元会阻止另一进程重置数据库。
        def started(pid):
            record = {"pid": pid, "ticket": ticket["id"], "observed_ms": now()}
            try:
                proc_stat = Path(f"/proc/{pid}/stat").read_text()
                record["start_ticks"] = int(proc_stat[proc_stat.rindex(")") + 1:].split()[19])
            except (FileNotFoundError, ProcessLookupError):
                record["start_ticks"] = None
            atomic_json(path / "supervisor.json", record)
        code, termination = campaign_process.run([os.environ.get("BASH", "bash"), (HERE / "run-all.sh").as_posix()],
                                                env, (guard.fileno(), campaign_guard.fileno()), started,
                                                (path / "exit.json", ticket["id"]), deadline_ms=deadline_ms)
        if not (path / "exit.json").exists():
            atomic_json(path / "exit.json", {"ticket": ticket["id"], "end_ms": now(), "code": code, "termination": termination})
        require(not termination.startswith("budget_expired"), "正式预算已用尽，已停止本次单元")
        require(code == 0, f"正式单元失败（退出码 {code}），原始尝试留存")
        unit_evidence(path, plan, step, ticket)
        atomic_json(path / "measured.json", {"ticket": ticket["id"]})
        target = ticket["budget_start_ms"] + plan["budget"]["minutes"] * 60_000 if "budget" in plan else None
        return ticket | {"status": "ready_to_seal", "budget_over_target": bool(target and now() > target)}


def formal_files(run, phase, step, allocations):
    """只选择该单元的发布输入和正式原件，旁路文件、环境配置不会随包转存。"""
    top = ("build-info.json", "binaries.sha256", f"all-{phase}.csv", f"run-{phase}.txt",
           f"machine-{phase}.txt", f"clock-offset-{phase}.csv")
    for name in top:
        yield "run/" + name, run / name
    raw = run / ("raw-" + phase)
    tag = f"round-1-{step['mode']}-d{step['depth']}-c{step['concurrency']}"
    if phase == "copy_in":
        directory = raw / ("segments-" + tag)
        count = int(read_json(directory / "round.json")["count"])
        for name in ("round.json", "merged.csv", "histogram.json.gz", "visible-rows.csv"):
            path = directory / name
            yield "run/" + path.relative_to(run).as_posix(), path
        for i in range(count + 1):
            stem = "warmup" if not i else f"{i:06}"
            for suffix in (".csv", ".cpu.csv", ".hist.json") + ((".heap.csv",) if allocations else ()):
                path = directory / (stem + suffix)
                yield "run/" + path.relative_to(run).as_posix(), path
    else:
        paths = [raw / (tag + ".log"), raw / ("ts-" + tag + ".csv")]
        if allocations:
            paths.append(raw / ("heap-" + tag + ".csv"))
        if phase == "tls_connect":
            paths.extend(raw / (f"tcp-{edge}-"+tag + ".txt") for edge in ("before", "after"))
        for path in paths:
            yield "run/" + path.relative_to(run).as_posix(), path


def observations(scratch, args):
    for name in ("db.csv", "db.bottlenecks.jsonl.gz", "bottlenecks.csv", "timeseries.csv",
                 "heap-timeseries.csv", "paired.csv"):
        path = scratch / name
        if path.exists():
            yield "resources/" + name, path
    if args.db_machine:
        yield "resources/machine-db.txt", args.db_machine
    for role, directory in (("client", args.client_probes), ("database", args.db_probes)):
        if directory:
            for name in ("status.json", "syscalls.csv", "switches.csv", "migrations.csv", "libc.csv"):
                path = directory / name
                if path.is_file():
                    yield f"resources/{role}-probes/{name}", path


def archive_path(store, plan, receipt):
    return store / plan["campaign"] / (f"{receipt['index']:06}-{receipt['ticket']}.tar.gz")


def publish(root, packed):
    receipt = packed["metadata"] | {"bundle_sha256": packed["sha256"], "bundle_bytes": packed["size"],
                                  "inventory_sha256": packed["inventory_sha256"], "members": packed["file_count"]}
    checksum = digest(receipt)
    atomic_json(root / "accepted" / f"{receipt['index']:06}.json", dict(sha256=checksum, receipt=receipt))
    return checksum


def seal(root, store, args):
    _, _, _, _, active = state(root)
    if active and (not args.ticket or args.ticket == active["id"]):
        work = attempt_path(active).parent.parent
        with lock(work / "runner.lock"):
            return _seal(root, store, args)
    return _seal(root, store, args)


def _seal(root, store, args):
    with lock(root / "campaign.lock"):
        plan, identity, receipts, parent, ticket = state(root)
        if args.ticket and any(v["ticket"] == args.ticket for v in receipts):
            previous = next(v for v in receipts if v["ticket"] == args.ticket)
            campaign_bundle.verify(archive_path(store, plan, previous), previous["bundle_sha256"])
            return {"status": "already_sealed", "index": previous["index"], "sha256": previous["bundle_sha256"],
                    "receipt_sha256": digest(previous)}
        require(ticket is not None and (not args.ticket or ticket["id"] == args.ticket), "没有匹配的活动预约")
        check_version(plan)
        step = plan["steps"][len(receipts)]
        path = attempt_path(ticket)
        require(not (path / "retired.json").exists(), "预约已显式退役，不能用于签收")
        row, params = unit_evidence(path, plan, step, ticket)
        require(not receipts or int(row["started_unix_ms"]) >= int(receipts[-1]["row"]["finished_unix_ms"]),
                "观测与上一签收单元重叠或倒退")
        run = path / "run"
        phase = step["phase"]
        dest = archive_path(store, plan, {"index": step["index"], "ticket": ticket["id"]})
        if dest.exists():
            # 包已发布但目录签收尚未完成时，从完整封条恢复；已关闭业务单元无须重跑。
            packed = campaign_bundle.verify(dest)
            stored = packed["metadata"]
            require(stored["plan"] == identity and stored["parent"] == parent and stored["index"] == step["index"]
                    and stored["ticket"] == ticket["id"] and stored["row"] == row, "已有包与当前待签收单元不符")
            tip = publish(root, packed)
            return dict(status="sealed", index=step["index"], archive=str(dest), sha256=packed["sha256"], receipt_sha256=tip)
        require(args.db_csv is not None, "新封存必须验证实测数据库时序，请传 --db-csv")
        require(bool(args.client_probes) == bool(args.db_probes), "配对探针需要两端的档案")
        require(not plan["require_paired"] or args.client_probes is not None, "此计划预先要求两端配对探针")
        with tempfile.TemporaryDirectory(dir=path) as tmp:
            scratch = Path(tmp)
            entry = campaign_resources.summarize_unit(run, phase, args.db_csv, scratch, args.client_probes, args.db_probes)
            with (scratch / "db.csv").open(encoding="utf-8", newline="") as source:
                db_sample = next(csv.DictReader(source))
            conditions = dict(build=plan["build"], client=tuning.machine_signature(run / f"machine-{phase}.txt", plan["cpus"]),
                            database=tuning.machine_signature(args.db_machine) if args.db_machine else None,
                            target=params["DB_OBSERVATION_TARGET"], budget=entry["db_cpu_budget_cores"],
                            mask=entry["db_cpu_mask_hex"], db_profile=db_sample.get("bottlenecks_profile"), paired=bool(args.client_probes))
            require(not receipts or conditions == receipts[0]["conditions"], "两次执行的构建、机器、数据库或核心预算不同")
            settings = {k: params[k] for k in ENV_KEYS}
            siblings = [r for r in receipts if r["phase"] == phase]
            require(not siblings or {k: v for k, v in siblings[0]["settings"].items() if k != "MIN_SAMPLES"}
                    == {k: v for k, v in settings.items() if k != "MIN_SAMPLES"}, "同一阶段的有效运行限额发生变化")
            history = []
            prior = ticket["retry_of"]
            while prior:
                history.append(read_json(root / "attempts" / (prior + ".outcome.json")))
                prior = read_json(root / "attempts" / (prior + ".json"))["retry_of"]
            receipt = dict(plan=identity, parent=parent, index=step["index"], ticket=ticket["id"], phase=phase, mode=plan["mode"],
                         round=step["round"], spec=step["spec"], row=row, entry=entry, conditions=conditions,
                         settings=settings, issued_ms=ticket["issued_ms"], has_paired=bool(args.client_probes),
                         process_exit=read_json(path / "exit.json") if (path / "exit.json").is_file() else None,
                         prior_attempts=list(reversed(history)))
            if "budget" in plan:
                receipt["budget_start_ms"] = ticket["budget_start_ms"]
            ensure_directory(dest.parent)
            atomic_json(path / "packing.json", {"ticket": ticket["id"], "archive": str(dest.resolve())}, True)
            packed = campaign_bundle.pack(dest, receipt, chain(formal_files(run, phase, step, plan["mode"] == "allocations"),
                                                            observations(scratch, args),
                                                            [("resources/campaign-plan.json", root / "plan.json")]))
            tip = publish(root, packed)
        return dict(status="sealed", index=step["index"], id=ticket["id"], archive=str(dest), sha256=packed["sha256"],
                    size=packed["size"], receipt_sha256=tip, remaining=len(plan["steps"]) - len(receipts) - 1)


def verify_unit(stores, plan, receipt):
    path = next((p for store in stores if (p:=archive_path(store, plan, receipt)).exists()), None)
    require(path is not None, f"存储中缺少单元 {receipt['index']} 的包")
    info = campaign_bundle.verify(path, receipt["bundle_sha256"])
    meta = {k: v for k, v in receipt.items() if k not in ("bundle_sha256", "bundle_bytes", "inventory_sha256", "members")}
    require(info["metadata"] == meta and info["size"] == receipt["bundle_bytes"] and
            info["inventory_sha256"] == receipt["inventory_sha256"], "包中的计划、单元或原件清单与签收链不符")
    return path


def _assemble_phase(p, steps, data, stores, plan, out):
    from campaign_derived import write_diagnostics

    groups = defaultdict(list)
    paths = {}
    for step, r in zip(steps, data, strict=True):
        require(step["index"] == r["index"] and (step["round"], step["spec"]) == (r["round"], r["spec"]), "阶段顺序与预登记不符")
        paths[r["index"]] = verify_unit(stores, plan, r)
        entry = r["entry"] | {"round": r["round"], "campaign_index": r["index"]}
        key = (entry["workload"], entry["client"], int(entry["inflight"]), int(entry["concurrency"]))
        groups[key].append(entry)
    with (out / f"all-{p}.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=summarize.CSV_HEADER)
        writer.writeheader()
        writer.writerows(r["row"] for r in data)
    summaries = summarize.summarize_groups(groups)
    summarize.write_summary(summaries, out / f"summary-{p}.csv", p, int(data[0]["settings"]["COPY_OUT_ROWS"]),
                            copy_in_rows=int(data[0]["settings"]["COPY_IN_ROWS"]))
    warnings = ["至少一轮触及数据库 CPU 预算阈值，详见 db_saturated 列。"] if any(s["db_saturated"] for s in summaries) else []
    summarize.write_tables(summaries, warnings, "逐单元使用各自实测时钟锚点", out / f"tables-{p}.md", p)

    client_rank = {c: i for i, c in enumerate(summarize.CLIENT_ORDER)}

    def representative():
        for _, entries in sorted(
            groups.items(),
            key=lambda item: (
                item[0][0],
                client_rank.get(item[0][1], len(summarize.CLIENT_ORDER)),
                item[0][2],
                item[0][3],
            ),
        ):
            chosen = sorted(entries, key=lambda e: e["rate"])[len(entries) // 2]
            with campaign_bundle.member(paths[chosen["campaign_index"]], "resources/timeseries.csv") as handle:
                text = io.TextIOWrapper(handle, encoding="utf-8", newline="")
                for row in csv.DictReader(text):
                    yield row | {"round": chosen["round"]}

    summarize.write_timeseries(representative(), out / f"timeseries-{p}.csv")
    write_diagnostics(data, paths, p, out)
    return paths


def _write_ledger_tables(data, out, suffix):
    with (out / f"execution-order{suffix}.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["index", "round", "spec", "connections", "workers", "inflight", "concurrency",
                         "started_unix_ms", "finished_unix_ms", "ticket", "bundle_sha256", "archive_bytes",
                         "prior_attempts", "process_termination", "exit_code"])
        for r in data:
            row = r["row"]
            exit_info = r["process_exit"] or {}
            writer.writerow([r["index"], r["round"], r["spec"], row["connections"], row["workers"],
                             row["inflight"], row["concurrency"], row["started_unix_ms"], row["finished_unix_ms"],
                             r["ticket"], r["bundle_sha256"], r["bundle_bytes"], len(r["prior_attempts"]),
                             exit_info.get("termination", "exit_receipt_unavailable"), exit_info.get("code")])
    with (out / f"prior-attempts{suffix}.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["index", "round", "spec", "ticket", "state", "observed_ms", "reason", "exit_code", "termination"])
        for r in data:
            for attempt in r["prior_attempts"]:
                exit_info = attempt["exit"] or {}
                writer.writerow([r["index"], r["round"], r["spec"], attempt["ticket"], attempt["status"],
                                 attempt["observed_ms"], attempt.get("reason"), exit_info.get("code"), exit_info.get("termination")])


def assemble(root, phase, stores, destination):
    plan, identity, receipts, _, _ = state(root)
    if phase is not None:
        steps = [s for s in plan["steps"] if s["phase"] == phase]
        data = [r for r in receipts if r["phase"] == phase]
        require(steps and len(steps) == len(data), "阶段尚未全部签收")
        selected_phases = [phase]
        phase_batches = [(phase, steps, data)]
    else:
        selected_phases = []
        phase_batches = []
        for p in plan["phases"]:
            p_steps = [s for s in plan["steps"] if s["phase"] == p]
            p_data = [r for r in receipts if r["phase"] == p]
            if p_steps and len(p_steps) == len(p_data):
                selected_phases.append(p)
                phase_batches.append((p, p_steps, p_data))
        require(selected_phases, "尚无已完整签收的阶段可供归并")
    require(not destination.exists(), "请指定全新的汇总目录")
    all_data = [r for _, _, p_data in phase_batches for r in p_data]
    require(all(r["conditions"] == all_data[0]["conditions"] for r in all_data), "跨阶段运行条件不一致")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        out = Path(temp) / "results"
        out.mkdir()
        first_bundle = None
        for p, p_steps, p_data in phase_batches:
            paths = _assemble_phase(p, p_steps, p_data, stores, plan, out)
            if first_bundle is None:
                first_bundle = paths[p_data[0]["index"]]
            _write_ledger_tables(p_data, out, "" if phase is not None else f"-{p}")
        with campaign_bundle.member(first_bundle, "run/build-info.json") as stream:
            build_data = json.load(stream)
        build_info.validate_info(build_data)
        require(digest(build_data) == plan["build"] and build_data["mode"] == plan["mode"]
                and build_data["source_sha256"] == plan["source"], "包内构建清单与计划不符")
        atomic_json(out / "build-info.json", build_data)
        campaign_meta = dict(
            format=1, plan_sha256=identity, campaign=plan["campaign"],
            source=plan["source"], method=plan["method"], build=plan["build"],
            mode=plan["mode"], transport="unix" if "CPG_UNIX_PATH" in plan["overrides"] else "tcp",
            units=len(all_data), conditions=all_data[0]["conditions"],
            last_receipt_sha256=digest(all_data[-1]),
        )
        if phase is not None:
            campaign_meta["phase"] = phase
            campaign_meta["choice_source"] = plan.get("choices", {}).get(phase)
        else:
            campaign_meta["phases"] = selected_phases
            campaign_meta["choice_sources"] = {
                p: plan["choices"][p] for p in selected_phases if p in plan.get("choices", {})
            }
        atomic_json(out / "campaign.json", campaign_meta)
        campaign_bundle.publish_directory(out, destination)
        campaign_bundle.sync_directory(destination.parent)
    if phase is not None:
        return dict(status="assembled", phase=phase, units=len(all_data), output=str(destination))
    return dict(status="assembled", phases=selected_phases, units=len(all_data), output=str(destination))


def rebuild(root, stores, campaign_id, expected_plan, expected_tip, recover_tail=False):
    require(not os.path.lexists(root) and re.fullmatch("[a-f0-9]{32}", campaign_id) and
            re.fullmatch("[a-f0-9]{64}", expected_plan) and re.fullmatch("[a-f0-9]{64}", expected_tip),
            "请指定新计划目录、最初记录的 campaign ID、计划摘要和最近签收摘要")
    packages = {}
    for store in stores:
        for item in (store / campaign_id).glob("*.tar.gz"):
            if item.name in packages:
                require(build_info.digest(item) == build_info.digest(packages[item.name]), "不同存储上的同名单元内容不同")
            else:
                packages[item.name] = item
    require(packages, "归档存储中没有可恢复的单元")
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        staged = Path(tmp) / "catalog"
        staged.mkdir()
        (staged / "accepted").mkdir()
        (staged / "attempts").mkdir()
        previous = expected_plan
        trusted_at = 0 if expected_tip == previous else None
        plan = None
        conditions = None
        last_end = 0
        for index, package in enumerate((packages[n] for n in sorted(packages)), 1):
            info = campaign_bundle.verify(package)
            receipt = info["metadata"]
            if plan is None:
                with campaign_bundle.member(package, "resources/campaign-plan.json") as stream:
                    envelope = json.load(stream)
                plan = envelope["plan"]
                require(envelope["sha256"] == expected_plan == digest(plan) and plan["campaign"] == campaign_id,
                        "包内计划与最初摘要不符")
                atomic_json(staged / "plan.json", envelope)
            require(index <= len(plan["steps"]), "归档单元超过计划范围")
            step = plan["steps"][index - 1]
            require(receipt["plan"] == expected_plan and receipt["parent"] == previous and
                    receipt["index"] == index and receipt["round"] == step["round"] and receipt["spec"] == step["spec"]
                    and receipt["phase"] == step["phase"] and receipt["mode"] == plan["mode"]
                    and package.name == archive_path(package.parent.parent, plan, receipt).name, "归档单元缺失、重复、乱序或来源不符")
            require(conditions is None or receipt["conditions"] == conditions, "包链的运行条件不一致")
            conditions = receipt["conditions"]
            require(int(receipt["row"]["started_unix_ms"]) >= max(plan["created_ms"], last_end), "归档业务窗口重叠或早于计划")
            last_end = int(receipt["row"]["finished_unix_ms"])
            publish(staged, info)
            previous = read_json(staged / "accepted" / f"{index:06}.json")["sha256"]
            if previous == expected_tip:
                trusted_at = index
        require(trusted_at is not None, "包链未到达最近保存的签收摘要，可能缺少尾部归档")
        require(trusted_at == len(packages) or recover_tail,
                "已知签收之后还有完整归档，请确认转存记录后用 --recover-tail 接纳")
        campaign_bundle.publish_directory(staged, root)
        campaign_bundle.sync_directory(root.parent)
    return dict(status="rebuilt", accepted=len(packages), total=len(plan["steps"]),
                recovered_tail=len(packages) - trusted_at, last_receipt_sha256=previous)


def capacity(directory):
    if not directory.exists():
        return None
    result = {"free_bytes": shutil.disk_usage(directory).free}
    if hasattr(os, "statvfs"):
        result["available_inodes"] = os.statvfs(directory).f_favail
    return result


def active_status(ticket, step):
    path = Path(ticket["path"])
    if not path.is_dir():
        return ticket | {"status": "work_directory_missing"}
    attempt_path(ticket)
    phase = step["phase"]
    data = {"work_capacity": capacity(path)}
    if (path / "supervisor.json").is_file():
        data["supervisor"] = read_json(path / "supervisor.json")
    if (path / "retired.json").is_file():
        data["status"] = "retired"
    elif completed_marker(path / "run", step):
        data["status"] = "seal_failed" if (path / "seal-failed.json").exists() else "ready_to_seal"
    elif (path / "exit.json").is_file():
        data.update(status="exited_without_receipt", exit_code=read_json(path / "exit.json")["code"])
    else:
        data["status"] = "started_without_exit" if (path / "started.json").exists() else "prepared"
    raw = path / "run" / ("raw-" + phase)
    if phase == "copy_in":
        ledger = raw / f"segments-round-1-{step['mode']}-d{step['depth']}-c{step['concurrency']}"/"visible-rows.csv"
        if ledger.is_file():
            with ledger.open("rb") as f:
                f.seek(max(0, ledger.stat().st_size - 512))
                records = f.read().split(b"\n")[:-1]
            if records:
                name, _, _ = records[-1].partition(b",")
                data["last_verified_segment"] = int(name) if name.isdigit() else 0
    return ticket | data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("init", "status", "prepare", "run", "seal", "verify", "restore", "assemble", "rebuild", "retire"):
        cmd = actions.add_parser(name)
        cmd.add_argument("campaign", type=Path, help="正式压测计划目录")
        if name == "init":
            cmd.add_argument("--mode", choices=["native", "allocations"], required=True, help="构建模式：native 或 allocations")
            cmd.add_argument("--cpus", required=True, help="客户端绑定的两个 SMT 兄弟核（如 0,1）")
            cmd.add_argument("--phases", help="按执行顺序给出逗号分隔的阶段，默认沿用冻结矩阵")
            cmd.add_argument("--seed", default="0", help="轮次随机种子（默认 0）")
            cmd.add_argument("--rounds", type=int, default=2, help="每阶段成对正反轮次（默认 2，须为偶数）")
            cmd.add_argument("--require-paired", action="store_true", help="要求封存时必须附带配对诊断探针")
            cmd.add_argument("--dry-run", action="store_true", help="只验证和列举实际单元，不建计划或读取二进制")
            cmd.add_argument("--expected-source", help="要求匹配的完整源码 SHA-256")
            cmd.add_argument("--expected-method", help="要求匹配的完整方法 SHA-256")
            cmd.add_argument("--budget-minutes", type=int, help=f"本构建模式全部正式单元共享的墙钟目标（分钟，上限 {MAX_BUDGET_MINUTES}）")
            cmd.add_argument("--max-samples", type=int, default=summarize.FULL_TAIL_SAMPLES, help="预算自动选样时的单轮样本上限")
            cmd.add_argument("--quota-policy", choices=["group", "tiered"], default="tiered", help="预算样本分配策略：tiered（默认，高吞吐冲刺 10^8）或 group（同组等额）")
            cmd.add_argument("--hard-deadline", action="store_true", help="预算到期时停止发压，保留未完成轮次的状态")
            cmd.add_argument("--reserve-percent", type=int, default=20, help="为封存、探针与波动预留的预算百分比")
            cmd.add_argument("--choices", type=Path, action="append", default=[], help="该阶段预先冻结的逐配置 pilot 选择，可重复")
        if name in ("init", "run"):
            cmd.add_argument("--bin-dir", type=Path, help="编译产物目录，默认使用 bench-compare/bin/<mode>")
        if name in ("run", "prepare"):
            cmd.add_argument("--work-root", type=Path, required=True, help="单元运行与互斥锁工作目录")
            cmd.add_argument("--retry", action="store_true", help="重试当前未封存的预约单元")
        if name in ("seal", "restore", "verify", "assemble", "rebuild", "status"):
            cmd.add_argument("--store", type=Path, required=name != "status", help="归档存储目录")
        if name in ("restore", "verify", "assemble", "rebuild"):
            cmd.add_argument("--also-store", type=Path, action="append", default=[], help="另一个已挂载的归档卷，可重复")
        if name == "seal":
            cmd.add_argument("--db-csv", type=Path, help="数据库侧 db_monitor.py 输出 CSV")
            cmd.add_argument("--db-machine", type=Path, help="数据库机硬件快照文件")
            cmd.add_argument("--client-probes", type=Path, help="客户端配对诊断探针目录")
            cmd.add_argument("--db-probes", type=Path, help="数据库侧配对诊断探针目录")
            cmd.add_argument("--ticket", help="指定要封存的预约票据编号")
        if name in ("verify", "restore"):
            cmd.add_argument("--index", type=int, required=name == "restore", help="要校验或还原的单元序号")
        if name in ("assemble", "restore"):
            cmd.add_argument("--output", type=Path, required=True, help="还原或归并输出目录")
        if name == "assemble":
            cmd.add_argument("--phase", choices=tuning.PHASES, help="要归并的基准阶段名；省略时归并全部已签收完成的阶段")
        if name == "rebuild":
            cmd.add_argument("--campaign-id", required=True, help="计划唯一标识")
            cmd.add_argument("--plan-sha256", required=True, help="冻结计划 SHA-256")
            cmd.add_argument("--last-receipt-sha256", required=True, help="最后一条已知签收 SHA-256")
            cmd.add_argument("--recover-tail", action="store_true", help="验证并接纳已知签收之后的唯一连续封包")
        if name == "retire":
            cmd.add_argument("--ticket", required=True, help="要作废的预约票据编号")
            cmd.add_argument("--reason", required=True, choices=["resource_missing", "resource_invalid", "wrong_environment"], help="作废原因分类")
    args = parser.parse_args(argv)
    root = args.campaign.resolve()
    if args.action == "init":
        return init(args)
    if args.action == "status":
        plan, identity, receipts, tip, active = state(root)
        n = len(receipts)
        next_step = plan["steps"][n] if n < len(plan["steps"]) else None
        deadline = None
        first = active or (receipts[0] if receipts else None)
        if first and "budget" in plan:
            deadline = first["budget_start_ms"] + plan["budget"]["minutes"] * 60_000
        return dict(plan_sha256=identity, last_receipt_sha256=tip, campaign_id=plan["campaign"], accepted=n, total=len(plan["steps"]),
                    budget_target_ms=deadline, budget_over_target=bool(next_step and deadline and now() > deadline),
                    complete=next_step is None, next=next_step, active=active_status(active, next_step) if active else None,
                    archived_bytes=sum(r["bundle_bytes"] for r in receipts),
                    storage_capacity=capacity(args.store) if args.store else None)
    if args.action in ("run", "prepare"):
        ensure_directory(args.work_root)
        if args.action == "run":
            return run_unit(root, args.work_root, args.bin_dir, args.retry)
        with lock(args.work_root / "runner.lock"), lock(root / "campaign.lock"):
            return prepare(root, args.work_root, args.retry)
    if args.action == "seal":
        try:
            return seal(root, args.store, args)
        except (OSError, ValueError, KeyError, SystemExit) as error:
            # 仅标记调用者明确选择的当前预约。误传其他编号不会解锁正常的待封存结果；
            # 标记写入本身异常时不得覆盖原始封存错误。
            if args.ticket:
                try:
                    with lock(root / "campaign.lock"):
                        active = state(root)[-1]
                        if active and args.ticket == active["id"]:
                            atomic_json(attempt_path(active) / "seal-failed.json",
                                        {"ticket": active["id"], "failed_ms": now(), "kind": type(error).__name__}, True)
                except (OSError, ValueError, KeyError):
                    pass
            raise
    if args.action == "assemble":
        return assemble(root, args.phase, [args.store, *args.also_store], args.output)
    if args.action == "rebuild":
        return rebuild(root, [args.store, *args.also_store], args.campaign_id, args.plan_sha256, args.last_receipt_sha256, args.recover_tail)
    if args.action == "retire":
        with lock(root / "campaign.lock"):
            current = state(root)[-1]
            require(current and current["id"] == args.ticket, "只能退役当前尚未签收的预约")
            path = attempt_path(current)
            require((path / "seal-failed.json").is_file(), "只允许在资源验收已失败后明确退役业务测量")
            marker = path / "packing.json"
            require(not marker.exists() or not Path(read_json(marker)["archive"]).exists(), "已发布归档须恢复签收")
            atomic_json(path / "retired.json", {"ticket": args.ticket, "reason": args.reason, "retired_ms": now()})
            return dict(status="retired", ticket=args.ticket, reason=args.reason)
    plan, _, receipts, _, _ = state(root)
    selected = [r for r in receipts if args.index is None or r["index"] == args.index]
    require(selected, "没有对应的已签收单元")
    for receipt in selected:
        file = verify_unit([args.store, *args.also_store], plan, receipt)
        if args.action == "restore":
            campaign_bundle.restore(file, args.output, receipt["bundle_sha256"])
    return dict(status="verified" if args.action == "verify" else "restored", units=len(selected))


if __name__ == "__main__":
    try:
        print(json.dumps(main(), ensure_ascii=False))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"归档计划操作失败（{exc}）")
