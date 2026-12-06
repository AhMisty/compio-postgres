#!/usr/bin/env python3
"""在独立目录按阶段预登记、运行短时参数比较并冻结 C/W 选择。"""

import argparse
from bisect import bisect_left, bisect_right
from collections import defaultdict
import csv
import json
import os
from pathlib import Path
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time

import build_info
import campaign
import campaign_bundle
import campaign_process
import clock_probe
import copy_segments
import db_bottlenecks
import db_postgres
import summarize
import topology


HERE = Path(__file__).resolve().parent
MENU = {
    "read": (4, 16, 32), "group_batch": (4, 16, 32), "tls": (4, 16, 32),
    "write": (16, 32, 64), "tx_pipeline": (16, 32, 64), "tls_connect": (2, 4, 8), "copy_in": (2, 4, 8),
    "copy_out": (2, 4, 8), "concurrency": (4, 8, 16),
}
READ_ONLY_PHASES = frozenset({"read", "group_batch", "tls", "copy_out", "concurrency"})
READ_ONLY_WORKLOADS = frozenset({"read", "tls", "copy_out", "concurrency"})
require = campaign.require
TAIL_COUNTS = {"p50_ns": 2, "p99_ns": 100, "p999_ns": 1000}


def method():
    return build_info.fingerprint([Path(__file__).resolve()])


def integers(value):
    numbers = tuple(map(int, value.split(",")))
    require(len(set(numbers)) == len(numbers) and all(n > 0 for n in numbers), "网格必须由不同正整数组成")
    return tuple(sorted(numbers))


def discover(phase, cpus, seed, binary):
    base = dict(phases=[phase], overrides={}, seed=seed, mode="native", cpus=cpus, rounds=2, require_paired=False)
    env = campaign.environment(base, binary) | {"DRY_RUN": "1"}
    result = subprocess.run([os.environ.get("BASH", "bash"), (HERE / "run-all.sh").as_posix()],
                            env=env, capture_output=True, text=True, encoding="utf-8")
    require(result.returncode == 0, "正式矩阵 dry-run 失败")
    modes = {}
    for line in result.stderr.splitlines():
        if item := campaign.UNIT.search(line):
            program = re.search(r"[/\\](compare-[a-z-]+) \d+ \d+ \d+ \d+$", line)
            require(program and program[1].removeprefix("compare-") in build_info.BINARIES, "无法识别正式适配器")
            require(modes.setdefault(item[1], program[1]) == program[1], "同一模式映射到多个程序")
    return [dict(spec=s["spec"], workload=s["workload"], mode=s["mode"], depth=s["depth"],
                 concurrency=s["concurrency"], binary=modes[s["mode"]])
            for s in campaign.parse_schedule(result.stderr, base) if s["round"] == 1]


def schedule(phase, specs, connections, workers, seed, rounds):
    require(rounds >= 2 and rounds % 2 == 0, "镜像调优至少需要两轮且轮数必须为偶数")
    require(len(connections) == 3 and len(workers) == 2 and max(workers) <= min(connections), "需要三种 C 与两种 W")
    require(specs and len({s["spec"] for s in specs}) == len(specs), "正式配置为空或重复")
    # 每轮给每个模式同样的六个组合。相邻两轮顺序完全相反，使每个候选的平均位置一致。
    grid = [s | {"connections": c, "workers": w,
                 "concurrency": s["concurrency"] if phase == "concurrency" else c * s["depth"]}
            for s in specs for c in connections for w in workers]
    return mirrored_steps(phase, grid, seed, rounds)


def mirrored_steps(phase, grid, seed, rounds):
    require(rounds >= 2 and rounds % 2 == 0, "短测需要成对轮次")
    steps = []
    for pair in range(rounds // 2):
        ordered = sorted(grid, key=lambda x: campaign.digest([seed, phase, pair, x["spec"], x["connections"], x["workers"]]))
        for number, items in ((2 * pair + 1, ordered), (2 * pair + 2, reversed(ordered))):
            steps.extend(item | {"round": number, "index": index} for index, item in enumerate(items, len(steps) + 1))
    return steps


def init(args):
    phase, directory = args.phase, args.root / args.phase
    cs = integers(args.connections) if args.connections else MENU[phase]
    ws = integers(args.workers)
    require(re.fullmatch(r"\d+,\d+", args.cpus) and len(topology.cpu_list(args.cpus)) == 2, "需要明确指定两个 SMT 兄弟核")
    unix_path = os.environ.get("CPG_UNIX_PATH", "").strip()
    expected_transport = "unix" if unix_path else "tcp"
    db_cpu_set = None
    if unix_path:
        require(phase not in ("tls", "tls_connect"), "同机 Unix 域套接字不支持 TLS 阶段")
        topology.parse_unix_socket_path(unix_path)
        db_cpus_raw = os.environ.get("CPG_DB_CPUS", "").strip()
        require(bool(db_cpus_raw), "同机 Unix 域套接字短测须显式设置 CPG_DB_CPUS")
        db_cpu_set = topology.cpu_list(db_cpus_raw)
        client_cpu_set = topology.cpu_list(args.cpus)
        require(bool(db_cpu_set) and client_cpu_set.isdisjoint(db_cpu_set) and len(db_cpu_set) >= len(client_cpu_set) * 2,
                "同机 Unix 域套接字的客户端与数据库 CPU 重叠或数据库核数不足客户端的 2 倍")
    require(args.seconds >= 1 and (args.warmup >= 0 if phase == "copy_in" else args.warmup >= 1),
            "测量时长须为正整数；非 copy_in 阶段预热时长须为正整数")
    require(args.seed.isascii() and args.seed.isdecimal(), "种子必须是非负整数")
    require(phase != "copy_in" or all(b > 0 and b % c == 0 and c % w == 0
            for b in (args.copy_batches, args.copy_warmup_batches) for c in cs for w in ws), "COPY 批数与 worker 分配不均")
    mode = "allocations" if args.follow_native else "native"
    binary = args.bin_dir or HERE / "bin" / mode
    specs = discover(phase, args.cpus, args.seed, binary)
    if args.follow_native:
        choice = campaign.read_json(args.follow_native)
        require(choice.get("mode") == "native" and choice.get("format") == 2 and choice["phase"] == phase
                and choice["cpus"] == args.cpus and choice["source_sha256"] == build_info.source_id()
                and choice["method_sha256"] == build_info.method_id()
                and choice.get("pilot_method_sha256") == method(),
                "诊断短测需要相同环境、源码和短测方法的 native 选择")
        if "transport" in choice:
            require(choice["transport"] in ("tcp", "unix") and choice["transport"] == expected_transport,
                    "诊断短测传输赛道与 native 选择不一致")
            raw_choice_db = choice.get("db_cpus")
            if expected_transport == "unix":
                require(isinstance(raw_choice_db, str) and bool(raw_choice_db.strip()),
                        "同机 Unix 域套接字 native 选择缺少 db_cpus")
                try:
                    choice_db_set = topology.cpu_list(raw_choice_db.strip())
                except ValueError as error:
                    raise ValueError("native 选择的 db_cpus 格式无效") from error
                require(choice_db_set == db_cpu_set, "诊断短测与 native 选择的同机 CPG_DB_CPUS 集合不一致")
            else:
                require(raw_choice_db in (None, ""), "TCP 赛道的 native 选择不应包含 db_cpus")
        shapes = {entry["spec"]: (entry["connections"], entry["workers"]) for entry in choice["choices"]}
        require(shapes.keys() == {s["spec"] for s in specs} and len(shapes) == len(choice["choices"]),
                "native 选择未完整覆盖诊断配置")
        grid = []
        for spec in specs:
            c, w = shapes[spec["spec"]]
            require(type(c) is int and type(w) is int and 0 < w <= c, "native 选择的资源参数无效")
            require(phase != "copy_in" or c % w == 0 and all(b % c == 0 for b in
                    (args.copy_batches, args.copy_warmup_batches)), "诊断导入批数须均分至连接")
            k = spec["concurrency"] if phase == "concurrency" else c * spec["depth"]
            grid.append(spec | {"connections": c, "workers": w, "concurrency": k})
        steps = mirrored_steps(phase, grid, args.seed, args.rounds)
    else:
        steps = schedule(phase, specs, cs, ws, args.seed, args.rounds)
    params = dict(format=1, kind="parameter_pilot", phase=phase, seed=args.seed, cpus=args.cpus, seconds=args.seconds,
                  warmup=args.warmup, copy_batches=args.copy_batches, copy_warmup_batches=args.copy_warmup_batches,
                  copy_in_rows=int(os.environ.get("COPY_IN_ROWS", 1000)), copy_out_rows=int(os.environ.get("COPY_OUT_ROWS", 200_000)),
                  write_rows=int(os.environ.get("WRITE_ROWS", 200_000)), rounds=args.rounds,
                  connections=list(cs), workers=list(ws), source=build_info.source_id(), method=build_info.method_id(),
                  pilot_method=method(), mode=mode, throughput_tolerance=0.05, latency_tolerance=0.10,
                  db_cpu_threshold=0.92, min_tail_observations=10, steps=steps)
    require(all(params[key] > 0 for key in ("copy_in_rows", "copy_out_rows", "write_rows")), "夹具与 COPY 行数必须为正整数")
    if args.follow_native:
        require(all(params[k.lower()] == v for k, v in choice["workload_settings"].items()), "诊断夹具与 native 不同")
        params["native_choice_sha256"] = build_info.digest(args.follow_native)
        params["native_conditions"] = (choice["db_observation_target"], choice["db_conditions_sha256"])
    if args.dry_run:
        return dict(phase=phase, mode=mode, units=len(steps), specs=len(specs))
    params["build"] = campaign.snapshot(params, binary)
    campaign.ensure_directory(args.root)
    with tempfile.TemporaryDirectory(dir=args.root) as tmp:
        stage = Path(tmp) / "stage"
        stage.mkdir()
        (stage / "observations").mkdir()
        campaign.atomic_json(stage / "pilot-plan.json", {"sha256": campaign.digest(params), "plan": params})
        campaign_bundle.publish_directory(stage, directory)
        campaign_bundle.sync_directory(args.root)
    return dict(phase=phase, units=len(steps), plan_sha256=campaign.digest(params))


def load_plan(directory):
    frozen = campaign.read_json(directory / "pilot-plan.json")
    plan = frozen["plan"]
    require(frozen["sha256"] == campaign.digest(plan) and plan["kind"] == "parameter_pilot" and plan["phase"] == directory.name,
            "调优计划身份或内容不符")
    return plan, frozen["sha256"]


PG_STRIP_VARS = (
    "PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD",
    "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE", "PGSSLMODE", "PGSSLROOTCERT",
    "PGSSLCERT", "PGSSLKEY", "PGCHANNELBINDING", "PGAPPNAME", "PGCONNECT_TIMEOUT",
    "PGOPTIONS",
)


def sql(statement):
    env = {k: v for k, v in os.environ.items() if k not in PG_STRIP_VARS}
    env.update(PGCONNECT_TIMEOUT="5", PGAPPNAME="cpg_pilot_control",
               PGOPTIONS="-c client_min_messages=warning")
    unix_path = os.environ.get("CPG_UNIX_PATH", "").strip()
    if unix_path:
        unix_dir, unix_port = topology.parse_unix_socket_path(unix_path)
        env["PGHOST"] = unix_dir
        env["PGPORT"] = str(unix_port)
        env["PGUSER"] = os.environ["CPG_USER"]
        env["PGPASSWORD"] = os.environ["CPG_PASSWORD"]
        env["PGDATABASE"] = os.environ.get("CPG_DATABASE") or "postgres"
    else:
        for key in ("HOST", "PORT", "USER", "PASSWORD"):
            env["PG" + key] = os.environ["CPG_" + key]
        env["PGDATABASE"] = os.environ.get("CPG_DATABASE") or "postgres"
        env["PGHOSTADDR"] = os.environ["CPG_HOST"]
    proc = subprocess.run(["psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1"], input=statement, env=env,
                          capture_output=True, text=True, encoding="utf-8", timeout=180)
    require(proc.returncode == 0, "数据库准备、核验或清理失败，须检查专用实例")
    return proc.stdout.strip()


def database_baseline():
    result = re.fullmatch(r"([0-9a-f]{64})\|([0-9a-f]{64})", sql(db_postgres.BASELINE_SQL))
    require(result, "数据库版本、持久化或 TLS 配置不符")
    return result.groups()


def reset_read_table():
    sql("""DROP TABLE IF EXISTS cpg_bench_read;
CREATE TABLE cpg_bench_read (id integer PRIMARY KEY, val integer NOT NULL);
INSERT INTO cpg_bench_read SELECT g,g FROM generate_series(1,200000) g;
VACUUM FREEZE ANALYZE cpg_bench_read;
CHECKPOINT;""")


def reset_copy_out_table(rows):
    sql(db_postgres.reset_copy_out_table(rows))


def cleanup_tables():
    sql("DROP TABLE IF EXISTS cpg_bench_read,cpg_bench_tx,cpg_bench_copy,cpg_bench_copy_out;\nCHECKPOINT;")


def reset(workload, plan):
    if workload == "tls_connect":
        return
    if workload == "copy_out":
        reset_copy_out_table(plan["copy_out_rows"])
        return
    if workload in READ_ONLY_WORKLOADS:
        reset_read_table()
        return
    if workload == "write":
        sql(f"""DROP TABLE IF EXISTS cpg_bench_tx;
CREATE TABLE cpg_bench_tx (id int4 PRIMARY KEY, bal int8 NOT NULL, ver int4 NOT NULL, note text NOT NULL)
WITH (fillfactor=70, autovacuum_enabled=true, autovacuum_vacuum_scale_factor=0.05, autovacuum_vacuum_cost_limit=2000);
INSERT INTO cpg_bench_tx SELECT g,0,0,repeat('w',32) FROM generate_series(1,{plan['write_rows']}) g;
VACUUM FREEZE ANALYZE cpg_bench_tx;
CHECKPOINT;""")
    if workload == "copy_in":
        sql("DROP TABLE IF EXISTS cpg_bench_copy;\nCREATE TABLE cpg_bench_copy (id int4 NOT NULL, tag text NOT NULL, payload text NOT NULL);\nCHECKPOINT;")


def verify_copy(batches, rows):
    visible = sql("SELECT count(*) FROM cpg_bench_copy;")
    require(visible.isascii() and visible.isdecimal() and int(visible) == batches * rows, "COPY 已提交可见行数与固定配额不符")
    sql("TRUNCATE TABLE cpg_bench_copy;\nCHECKPOINT;")
    return int(visible)


def extract(step, plan, row):
    expected = [str(step[k]) for k in ("workload", "mode", "connections", "depth", "concurrency", "workers")]
    require([row[k] for k in summarize.CSV_HEADER[:6]] == expected, "短测输出的适配器或资源参数不符")
    summarize.validate_observations(row, 1)
    summarize.check_payload(row, plan["copy_in_rows"], plan["copy_out_rows"])
    n = int(row["completed"])
    obs = int(row["latency_samples"])
    result = {k: int(row[k]) for k in ("completed", "payload_bytes", "elapsed_ns", "started_unix_ms", "finished_unix_ms")}
    result["active_rate"] = n * 1e9 / result["elapsed_ns"]
    result["quantiles"] = {k: int(row[k]) for k, denominator in TAIL_COUNTS.items()
                           if obs >= plan["min_tail_observations"] * denominator}
    return result


def observe(step, plan, binary, tmp, quota=0):
    hist = tmp / "trial.hist.json"
    quota_rows = quota * plan["copy_in_rows"] if quota else 0
    # 与 run-matrix.sh 及 sql() 保持完全一致：清除会话继承的全部 libpq/PG* 变量，防止干扰 diesel-sync-copy 或 pgx。
    base_env = {k: v for k, v in os.environ.items() if k not in PG_STRIP_VARS}
    max_sec = max(1800 if quota else 120, plan["seconds"] + 60)
    # 每段都从同一组显式参数启动。连接与 TLS 环境来自操作者已建立的私网测试环境。
    env = dict(base_env, CPG_WORKLOAD=step["workload"], CPG_CLIENT_MODE=step["mode"],
               CPG_WORKERS=str(step["workers"]), CPG_CONCURRENCY=str(step["concurrency"]),
               CPG_RECEIVE_MULTI=str(int(step["mode"] == "compio-multishot")),
               CPG_HEAP_TRACE_PATH=str(tmp / "heap.csv") if plan.get("mode") == "allocations" else "",
               CPG_WRITE_ROWS=str(plan["write_rows"]), CPG_COPY_IN_ROWS=str(plan["copy_in_rows"]),
               CPG_COPY_OUT_ROWS=str(plan["copy_out_rows"]), CPG_MIN_SAMPLES=str(quota_rows),
               CPG_MAX_SECONDS=str(max_sec), CPG_COPY_IN_SEGMENT=str(int(bool(quota))),
               CPG_HISTOGRAM_PATH=str(hist) if quota else "")
    actual = binary / step["binary"]
    cmd = ["taskset", "-c", plan["cpus"], str(actual), str(step["connections"]), str(step["depth"]),
           str(plan["seconds"]), str(0 if quota else plan["warmup"])]
    with (tmp / "raw.csv").open("xb") as output:
        client = subprocess.Popen(cmd, env=env, stdout=output, stderr=subprocess.DEVNULL)
        try:
            monitor = subprocess.Popen([sys.executable, "-B", str(HERE / "client_monitor.py"), str(client.pid),
                                        str(tmp / "affinity.csv")], env=env, stderr=subprocess.DEVNULL)
            try:
                require(client.wait(timeout=int(env["CPG_MAX_SECONDS"]) + plan["warmup"] + 30) == 0,
                        "客户端运行失败，请检查预登记条件及正式适配器")
                require(monitor.wait(timeout=10) == 0, "客户端线程亲和性或采样核验失败")
            finally:
                if monitor.poll() is None:
                    monitor.kill()
                    monitor.wait()
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()
    row, = summarize.load_rows(tmp / "raw.csv")
    sample = extract(step, plan, row)
    if plan.get("mode") == "allocations":
        for _ in summarize.heap_samples(tmp / "heap.csv", row):
            pass
    if quota:
        require(sample["completed"] == quota_rows, "COPY 完成行数与预登记不符")
        copy_segments.Histogram().add(hist, row, quota, summarize.PERCENTILES)
    else:
        require(plan["seconds"] * 10**9 <= sample["elapsed_ns"] <= int(env["CPG_MAX_SECONDS"]) * 10**9,
                "短测窗口时长与预登记不符")
    span, gap_ms, edge_ms = summarize.client_window(tmp / "affinity.csv", row)
    return sample | {"client_observed_s": span, "client_max_gap_ms": gap_ms, "client_edge_gap_ms": edge_ms}


def trial(directory, index, binary, target, conditions):
    plan, digest = load_plan(directory)
    step = plan["steps"][index - 1]
    require(step["index"] == index and database_baseline() == (target, conditions), "数据库目标、设置或计划序号改变")
    info = campaign.read_json(binary / "build-info.json")
    binary_digest = info["binaries"][step["binary"]]
    require(campaign.digest(info) == plan["build"] and build_info.digest(binary / step["binary"]) == binary_digest,
            "待运行的适配器或构建记录与预登记不符")
    snapshot = directory / "observations" / f"{index:05d}.json"
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        stage = Path(tmp)
        clock = stage / f"clock-offset-{plan['phase']}.csv"
        copy = step["workload"] == "copy_in"
        read_only = plan["phase"] in READ_ONLY_PHASES and step["workload"] in READ_ONLY_WORKLOADS
        trial_start = time.monotonic_ns()
        try:
            if not read_only:
                reset(step["workload"], plan)
            if copy:
                (stage / "warm").mkdir()
                observe(step, plan, binary, stage / "warm", plan["copy_warmup_batches"])
                warm_visible = verify_copy(plan["copy_warmup_batches"], plan["copy_in_rows"])
            clock_probe.append_group(clock)
            wall_start = time.monotonic_ns()
            sample = observe(step, plan, binary, stage, plan["copy_batches"] if copy else 0)
            if copy:
                sample["visible_rows"] = verify_copy(plan["copy_batches"], plan["copy_in_rows"])
                sample["warmup_visible_rows"] = warm_visible
                sample["inclusive_elapsed_ns"] = time.monotonic_ns() - wall_start
            clock_probe.append_group(clock)
            alignment, _ = summarize.detect_clock_offset_ms(stage / "raw.csv", plan["phase"], None)
            lower, upper = summarize.diagnostic_window(sample, alignment)
            require(lower < upper, "时钟不确定性过大，短测没有可归属的业务窗口")
        finally:
            if not read_only and step["workload"] != "tls_connect":
                cleanup_tables()
        require(database_baseline() == (target, conditions) and build_info.digest(binary / step["binary"]) == binary_digest,
                "测量期间数据库目标或可执行文件改变")
        sample["trial_elapsed_ns"] = time.monotonic_ns() - trial_start
        sample["selection_rate"] = sample["completed"] * 1e9 / sample.get("inclusive_elapsed_ns", sample["elapsed_ns"])
        item = dict(plan_sha256=digest, target=target, step=step, sample=sample,
                    clock_csv=clock.read_text(encoding="ascii"))
        campaign.atomic_json(snapshot, {"sha256": campaign.digest(item), "observation": item})


def receipt(path, step, digest):
    result = campaign.read_json(path)
    item = result["observation"]
    require(result["sha256"] == campaign.digest(item) and item["plan_sha256"] == digest and item["step"] == step,
            "短测回执不属于此计划或内容损坏")
    return item


def run(args):
    directory = args.root / args.phase
    plan, digest = load_plan(directory)
    binary = args.bin_dir or HERE / "bin" / plan["mode"]
    require(plan["source"] == build_info.source_id() and plan["method"] == build_info.method_id()
            and plan["pilot_method"] == method() and plan["build"] == campaign.snapshot(plan, binary),
            "短测工具、正式方法、源码或构建与预登记不符")
    original = os.sched_getaffinity(0)
    unix_path = os.environ.get("CPG_UNIX_PATH", "").strip()
    if unix_path:
        require(args.phase not in ("tls", "tls_connect"), "同机 Unix 域套接字不支持 TLS 阶段")
        require(all(os.environ.get(k) for k in ("CPG_USER", "CPG_PASSWORD", "CPG_DB_CPUS")),
                "同机 Unix 域套接字缺少数据库连接环境或 CPG_DB_CPUS")
        _, unix_port = topology.validate_unix_socket(unix_path)
        env_port = os.environ.get("CPG_PORT", "").strip()
        require(not env_port or env_port == str(unix_port), "CPG_PORT 与 CPG_UNIX_PATH 套接字端口不一致")
        resolved_cpus, outside = topology.same_host_plan(plan["cpus"], os.environ["CPG_DB_CPUS"], allowed=original)
        require(resolved_cpus == plan["cpus"], "同机核隔离方案与计划不符")
        os.environ["CPG_PORT"] = str(unix_port)
        os.environ.setdefault("CPG_DATABASE", "postgres")
        iface = "unix"
    else:
        require(sys.platform.startswith("linux") and topology.sibling_pair(plan["cpus"]) == plan["cpus"], "SMT 兄弟核不符")
        outside = min(original - topology.cpu_list(plan["cpus"]))
        require(all(os.environ.get("CPG_" + k) for k in ("HOST", "PORT", "USER", "PASSWORD")), "缺少数据库连接环境")
        os.environ.setdefault("CPG_DATABASE", "postgres")
        os.environ.setdefault("CPG_TLS_CA_PEM", "/root/cpg-bench/tls/ca.pem")
        os.environ.setdefault("CPG_TLS_SERVER_NAME", "postgres.local")
        iface = topology.private_interface()
    os.environ.update(CLIENT_CPUS=plan["cpus"], CPG_CLK_TCK=str(os.sysconf("SC_CLK_TCK")), CPG_INTERFACE=iface)
    campaign.ensure_directory(args.work_root)
    with campaign.lock(args.work_root / "runner.lock") as shared, campaign.lock(directory / "pilot.lock") as local:
        os.sched_setaffinity(0, {outside})
        try:
            target, conditions = database_baseline()
            require("native_conditions" not in plan or list((target, conditions)) == plan["native_conditions"],
                    "诊断短测环境与 native 选型不同")
            host = directory / "environment.json"
            environment = dict(
                target=target,
                conditions=conditions,
                observer_cpu=outside,
                client_cpus=plan["cpus"],
                transport="unix" if unix_path else "tcp",
                unix_path=unix_path or None,
                db_cpus=os.environ["CPG_DB_CPUS"].strip() if unix_path else None,
                client_boot_sha256=build_info.digest(Path("/proc/sys/kernel/random/boot_id")),
            )
            if host.exists():
                saved_env = campaign.read_json(host)
                require({k: v for k, v in saved_env.items() if k != "stage_reset_seconds"} == environment,
                        "续跑时客户端或数据库实例、绑核发生改变")
                stage_reset_seconds = float(saved_env.get("stage_reset_seconds") or 0.0)
            else:
                stage_reset_seconds = 0.0
                campaign.atomic_json(host, environment)
            read_only = args.phase in READ_ONLY_PHASES
            read_table_ready = False
            try:
                for step in plan["steps"]:
                    index = step["index"]
                    path = directory / "observations" / f"{index:05d}.json"
                    if path.is_file():
                        require(receipt(path, step, digest)["target"] == target, "回执的数据库目标改变")
                        continue
                    if read_only and not read_table_ready:
                        reset_started = time.monotonic_ns()
                        if args.phase == "copy_out":
                            reset_copy_out_table(plan["copy_out_rows"])
                        else:
                            reset_read_table()
                        measured_reset = max(0.0, (time.monotonic_ns() - reset_started) / 1e9)
                        stage_reset_seconds = max(stage_reset_seconds, measured_reset)
                        campaign.atomic_json(host, environment | {"stage_reset_seconds": stage_reset_seconds}, True)
                        read_table_ready = True
                    print(f"{args.phase} {index}/{len(plan['steps'])} {step['spec']} C={step['connections']} W={step['workers']}",
                          file=sys.stderr, flush=True)
                    cmd = [sys.executable, "-B", str(Path(__file__).resolve()), "_trial", str(directory), str(index),
                           str(binary.resolve()), target, conditions]
                    code, cause = campaign_process.run(cmd, dict(os.environ), (shared.fileno(), local.fileno()))
                    require(code == 0 and cause == "exited" and path.is_file(), f"短测单元 {index} 未正常完成，可原计划续跑")
            finally:
                if read_table_ready:
                    cleanup_tables()
        finally:
            os.sched_setaffinity(0, original)
    return dict(phase=args.phase, units=len(plan["steps"]))


def db_observation(db, budget, window, limit, *, workload=None, connections=0, seconds=None):
    times = db["unix_ms"]
    lo, hi = bisect_left(times, window[0]), bisect_right(times, window[1]) - 1
    require(times[0] <= window[0] < window[1] <= times[-1] and hi > lo, "短测业务窗口缺少配对数据库资源点")
    mono, cpu = db["monotonic_ns"], db["cpu_usec"]
    span = (mono[hi] - mono[lo]) / 1e9
    used = (cpu[hi] - cpu[lo]) / 1e6
    above = 0
    gap = 0
    for i in range(lo + 1, hi + 1):
        dt = mono[i] - mono[i - 1]
        gap = max(gap, dt)
        if (cpu[i] - cpu[i - 1]) * 1000 >= limit * budget * dt:
            above += dt
    # 扣除 db_monitor.py 默认 200 ms 采样周期在短窗口两端的离散边界量化余量。
    window_seconds = (window[1] - window[0]) / 1000.0
    effective_seconds = max(0.2, (window_seconds if seconds is None else min(seconds, window_seconds)) - 0.25)
    pressure = summarize.point_backend_fraction(db, lo, hi, workload, connections, budget, effective_seconds)
    return dict(point_near_connections_fraction=pressure, cpu_budget_cores=budget, mean_cores=used / span, mean_cpu_budget_fraction=used / span / budget,
                observed_s=span, largest_gap_ms=gap / 1e6, intervals=hi-lo, cpu_near_budget_fraction=above / (span * 1e9))


def database_evidence(rows, plan, source, tmp, *, db_cpus=None):
    db = summarize.load_db(source)
    effective_db_cpus = (db_cpus or "").strip()
    if not effective_db_cpus and os.environ.get("CPG_UNIX_PATH", "").strip():
        effective_db_cpus = os.environ.get("CPG_DB_CPUS", "").strip()
    if effective_db_cpus:
        summarize.verify_db_cpu_affinity(
            {"CPG_DB_CPUS": effective_db_cpus, "CLIENT_CPUS": plan["cpus"]}, db
        )
    budget = summarize.measured_cpu_budget(db)
    windows = []
    clock = tmp / f"clock-offset-{plan['phase']}.csv"
    for item in rows:
        clock.write_text(item["clock_csv"], encoding="ascii")
        alignment, _ = summarize.detect_clock_offset_ms(tmp / "raw.csv", plan["phase"], None)
        windows.append(summarize.diagnostic_window(item["sample"], alignment))
    out = [db_observation(db, budget, window, plan["db_cpu_threshold"], workload=item["step"]["workload"],
                          connections=item["step"]["connections"], seconds=item["sample"]["elapsed_ns"] / 1e9)
           for window, item in zip(windows, rows, strict=True)]
    detail = db_bottlenecks.PROFILE_COLUMN in db
    if detail:
        base = source.with_suffix("") if source.suffix == ".gz" else source
        side = db_bottlenecks.archive_path(base)
        require(side.is_file(), "详细数据库采样缺少配套归档")
        rounds = []
        for item, window in zip(rows, windows, strict=True):
            step = item["step"]
            identity = tuple(step[k] for k in ("workload", "mode", "connections", "workers", "depth", "concurrency", "round"))
            rounds.append((identity, item["sample"]["elapsed_ns"] / 1e9, [window]))
        report = tmp / "db-pressure.csv"
        require(db_bottlenecks.archive_target(base, db) == rows[0]["target"], "详细数据库采样与短测数据库身份不符")
        db_bottlenecks.write_report(side, db, rounds, report, expected_target=rows[0]["target"])
        by_key = {tuple(map(str, identity)): evidence for (identity, _, _), evidence in zip(rounds, out, strict=True)}
        with report.open(encoding="utf-8", newline="") as handle:
            for r in csv.DictReader(handle):
                metric = r["metric"]
                selected = ((metric == "busy_pct" and r["device_roles"]) or
                            (r["scope"] == "service" and metric in {"io_full_pct", "cpu_full_pct", "io_some_pct"}))
                if selected:
                    identity = tuple(r[k] for k in ("workload", "client", "connections", "workers", "inflight", "concurrency", "round"))
                    by_key[identity].setdefault("pressure", []).append(dict(metric=metric, scope=r["scope"],
                        device_roles=r["device_roles"], coverage=float(r["coverage"]), status=r["status"],
                        mean=float(r["weighted_mean"]) if r["weighted_mean"] else None))
    meta = {"series_sha256": build_info.digest(source), "target_evidence": "postgres_diagnostics" if detail else "operator_selected_cpu_csv"}
    if detail:
        meta["diagnostics_sha256"] = build_info.digest(side)
    return out, meta


def io_signal(items):
    observed_all = True
    for item in items:
        valid = [m for m in item["database"].get("pressure", []) if m["metric"] in {"busy_pct", "io_full_pct"}
                 and m["mean"] is not None and m["coverage"] >= .5]
        if any(m["mean"] >= (90 if m["metric"] == "busy_pct" else 10) for m in valid):
            return True
        observed_all = observed_all and bool(valid)
    return False if observed_all else None


def select_shapes(plan, rows, stage_reset_seconds=0.0):
    grouped = defaultdict(lambda: defaultdict(dict))
    for item in rows:
        s = item["step"]
        rounds = grouped[s["spec"]][s["connections"], s["workers"]]
        require(s["round"] not in rounds, "短测候选轮次重复")
        rounds[s["round"]] = item
    expected = {(c, w) for c in plan["connections"] for w in plan["workers"]}
    numbers = set(range(1, plan["rounds"] + 1))
    require(set(grouped) == {s["spec"] for s in plan["steps"]}, "配置覆盖不完整")
    extra_setup = max(0.0, float(stage_reset_seconds)) if plan.get("phase") in READ_ONLY_PHASES else 0.0
    choices = []
    for spec, shapes in sorted(grouped.items()):
        if "native_choice_sha256" in plan:
            require(len(shapes) == 1, "诊断短测应只包含已冻结的 native 参数")
        else:
            require(set(shapes) == expected, "候选形态不齐全")
        require(all(set(rs) == numbers for rs in shapes.values()), "所有候选完成镜像轮次后才能选型")
        # 同步 libpq 的每连接线程独占，W 不改变执行形态。每轮用 W 重复测量的中位数，
        # 不让某份等价重复候选单独参与胜负，也保留所有原始观测与数据库压力信号。
        equivalent = spec.split(":")[0] == "diesel-sync-copy" and "native_choice_sha256" not in plan
        trials = {cw: {r: [item] for r, item in rs.items()} for cw, rs in shapes.items()}
        if equivalent:
            trials = {(c, min(plan["workers"])): {r: [shapes[c, w][r] for w in plan["workers"]] for r in numbers}
                      for c in plan["connections"]}
        rates_by_shape = {cw: {n: statistics.median(i["sample"]["selection_rate"] for i in items)
                               for n, items in rs.items()} for cw, rs in trials.items()}
        # 同轮中位数消除轮间整体漂移，不让单点尖峰改变所有候选的基准。
        rates = {n: statistics.median(rs[n] for rs in rates_by_shape.values()) for n in numbers}
        relative = {cw: min(v / rates[n] for n, v in rs.items()) for cw, rs in rates_by_shape.items()}
        near = [cw for cw in trials if relative[cw] >= max(relative.values()) * (1 - plan["throughput_tolerance"])]
        have = [k for k in ("p99_ns", "p50_ns") if all(k in item["sample"]["quantiles"] for rs in shapes.values() for item in rs.values())]
        rank = have[0] if have else None
        if rank:
            worst = {cw: max(statistics.median(i["sample"]["quantiles"][rank] for i in items)
                             for items in trials[cw].values()) for cw in near}
            near = [cw for cw in near if worst[cw] <= min(worst.values()) * (1 + plan["latency_tolerance"])]
        c, w = min(near)
        selected = [item for items in trials[c, w].values() for item in items]
        entry = dict(spec=spec, connections=c, workers=w, latency_rank=rank,
                     worst_relative_rate=relative[c, w], cpu_near_budget_in_any_round=any(
                         item["database"]["cpu_near_budget_fraction"] >= 0.5 for item in selected),
                     point_backend_limit_hint=summarize.any_backend_hint(
                         [item["database"].get("point_near_connections_fraction") for item in selected]),
                     io_signals_in_any_round=io_signal(selected))
        samples = [item["sample"] for item in selected]
        if all("trial_elapsed_ns" in s and "active_rate" in s for s in samples):
            entry["timing"] = {
                "active_rate": min(s["active_rate"] for s in samples),
                "unit_rate": min(s["selection_rate"] for s in samples),
                "setup_seconds": max(
                    (s["trial_elapsed_ns"] - s.get("inclusive_elapsed_ns", s["elapsed_ns"])) / 1e9
                    for s in samples
                ) + extra_setup,
                "warmup": plan["warmup"],
                "segment_batches": plan["copy_batches"],
                "warmup_batches": plan["copy_warmup_batches"],
            }
        choices.append(entry)
    return choices


def publish(path, data):
    if path.is_file():
        require(campaign.read_json(path) == data, "已冻结的文件与本次结果不同，请检查输入")
    else:
        campaign.atomic_json(path, data)


def select(args):
    directory = args.root / args.phase
    plan, digest = load_plan(directory)
    require(plan["pilot_method"] == method() and plan["method"] == build_info.method_id(), "短测或统计方法与预登记不符")
    with campaign.lock(directory / "pilot.lock"), tempfile.TemporaryDirectory(dir=directory) as tmp:
        receipts = []
        for step in plan["steps"]:
            path = directory / "observations" / f"{step['index']:05d}.json"
            require(path.is_file(), f"短测单元 {step['index']} 尚未完成")
            receipts.append(receipt(path, step, digest))
        environment = campaign.read_json(directory / "environment.json")
        target = environment["target"]
        require(all(item["target"] == target for item in receipts), "数据库目标发生变化")
        require(environment.get("transport", "tcp") != "unix" or bool((environment.get("db_cpus") or "").strip()),
                "Unix 短测环境记录缺少 db_cpus")
        resources, db = database_evidence(receipts, plan, args.db_csv, Path(tmp), db_cpus=environment.get("db_cpus"))
        observations = [r | {"database": d} for r, d in zip(receipts, resources, strict=True)]
        stage_reset_seconds = float(environment.get("stage_reset_seconds") or 0.0)
        choices = select_shapes(plan, observations, stage_reset_seconds=stage_reset_seconds)
        evidence = dict(phase=args.phase, pilot_plan_sha256=digest, database=db, observations=observations)
        report_path = directory / "pilot-evidence.json"
        publish(report_path, evidence)
        out = args.output or directory / "choices.json"
        row_setting = campaign.FIXTURE_ROWS.get(args.phase)
        workload_settings = {row_setting: plan[row_setting.lower()]} if row_setting else {}
        publish(out, dict(format=2, phase=args.phase, source_sha256=plan["source"], method_sha256=plan["method"],
                          pilot_method_sha256=method(),
                          cpus=plan["cpus"], transport=environment.get("transport", "tcp"),
                          db_cpus=environment.get("db_cpus"), mode=plan["mode"], build_sha256=plan["build"],
                          pilot_plan_sha256=digest,
                          db_observation_target=target, db_conditions_sha256=environment["conditions"],
                          workload_settings=workload_settings, pilot_evidence_sha256=build_info.digest(report_path),
                          native_choice_sha256=plan.get("native_choice_sha256"), choices=choices))
        return dict(phase=args.phase, configurations=len(choices), choices_sha256=build_info.digest(out))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("init", "run", "select"):
        sub = actions.add_parser(name)
        sub.add_argument("root", type=Path, help="短时调优根目录")
        sub.add_argument("--phase", required=True, choices=MENU, help="基准阶段名")
        if name in ("init", "run"):
            sub.add_argument("--bin-dir", type=Path, help="编译产物目录，默认按构建模式选择")
        if name == "init":
            sub.add_argument("--follow-native", type=Path, help="读取 native 选择并对分配构建的相同参数做独立成对短测")
            sub.add_argument("--cpus", required=True, help="客户端绑定的两个 SMT 兄弟核（如 0,1）")
            sub.add_argument("--connections", help="阶段共用的三种连接数，以逗号分隔")
            sub.add_argument("--workers", default="1,2", help="候选 worker 线程数列表（默认 1,2）")
            sub.add_argument("--seconds", type=int, default=1, help="每个短测单元时长（秒，默认 1）")
            sub.add_argument("--warmup", type=int, default=1, help="每个短测单元预热时长（秒，默认 1）")
            sub.add_argument("--rounds", type=int, default=2, help="镜像调优轮数（偶数，默认 2）")
            sub.add_argument("--seed", default="0", help="轮次随机种子（默认 0）")
            sub.add_argument("--copy-batches", type=int, default=10000, help="copy_in 每段测量批数（与正式分段一致）")
            sub.add_argument("--copy-warmup-batches", type=int, default=10000, help="copy_in 预热批数（与正式分段一致）")
            sub.add_argument("--dry-run", action="store_true", help="只检查网格与正式配置范围，不写入计划")
        if name == "run":
            sub.add_argument("--work-root", type=Path, required=True, help="与正式运行器相同的互斥工作目录")
        if name == "select":
            sub.add_argument("--db-csv", type=Path, required=True, help="完整覆盖本阶段的数据库侧采样流")
            sub.add_argument("--output", type=Path, help="输出 choices JSON 路径，默认写入阶段目录中的 choices.json")
    args = parser.parse_args(argv)
    print(json.dumps({"init": init, "run": run, "select": select}[args.action](args), ensure_ascii=False))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if sys.argv[1:2] == ["_trial"]:
            _, _, directory, index, binary, target, conditions = sys.argv
            for sig in (signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, signal.default_int_handler)
            trial(Path(directory), int(index), Path(binary), target, conditions)
        else:
            main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        # 进程参数和外部错误输出可能包含测试环境信息。
        sys.exit(str(error) if isinstance(error, ValueError) else f"调优未完成（{type(error).__name__}）")
