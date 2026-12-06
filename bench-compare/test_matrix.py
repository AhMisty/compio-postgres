"""在 Linux 上运行真正的矩阵编排、监视器和报告验收。数据库、客户端与机器拓扑使用隔离夹具。

直方图由确定性的合成计数构成，用于校验发布门槛和跨段合并，不代表真实数据库性能。
"""

import csv
import gzip
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import unittest

import copy_segments
import summarize
import build_info


HERE = Path(__file__).resolve().parent
ADMISSION = 100_000_000
SEGMENT = ADMISSION // 2


def record(kind, **fields):
    with Path(os.environ["MATRIX_EVENTS"]).open("a", encoding="utf-8") as out:
        print(json.dumps({"event": kind, **fields}), file=out)


def mock_database(arguments):
    if "--version" in arguments:
        print("psql (PostgreSQL) 19.0")
        return 0
    commands = [arguments[i + 1] for i, arg in enumerate(arguments) if arg == "-c"]
    sql = " ".join(commands) if commands else sys.stdin.read()
    if "server_version_num" in sql:
        print("a" * 64 + "|" + "b" * 64)
    elif "clock_timestamp()" in sql:
        print(time.time_ns() // 1_000_000)
    elif "DROP TABLE IF EXISTS cpg_bench_read," in sql:
        suffix = "-" + os.environ["PHASE"] if os.environ.get("PHASE") else ""
        with Path(os.environ["OUT_DIR"], f"all{suffix}.csv").open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        record("cleanup", checkpoint="CHECKPOINT" in sql, registered=len(rows))
        if os.environ["MATRIX_FAULT"] == "cleanup":
            return 1
    elif "CREATE TABLE cpg_bench_copy (" in sql:
        record("reset-copy", rebuilt="DROP TABLE IF EXISTS cpg_bench_copy;" in sql,
               checkpoint="CHECKPOINT" in sql)
    elif "CREATE TABLE cpg_bench_copy_out (" in sql:
        record("reset-copy-out", rebuilt="DROP TABLE IF EXISTS cpg_bench_copy_out;" in sql,
               populated="INSERT INTO cpg_bench_copy_out" in sql, checkpoint="CHECKPOINT" in sql)
    elif "SELECT count(*)" in sql and "FROM cpg_bench_copy;" in sql:
        parameters = dict(arguments[i + 1].split("=", 1) for i, arg in enumerate(arguments) if arg == "-v")
        expected = int(parameters["batches"]) * int(parameters["batch_rows"])
        entries = map(json.loads, Path(os.environ["MATRIX_EVENTS"]).read_text(encoding="utf-8").splitlines())
        last = [e for e in entries if e["event"] == "client"][-1]
        visible = last["quota"]
        if os.environ["MATRIX_FAULT"] == "visible-" + last["name"]:
            visible -= 1
        record("verify", name=last["name"], expected=expected, visible=visible)
        print(f"{visible}|{expected}")
    elif "TRUNCATE TABLE cpg_bench_copy" in sql:
        record("truncate", checkpoint="CHECKPOINT" in sql)
        if os.environ["MATRIX_FAULT"] == "truncate":
            return 1
    elif "CREATE TABLE cpg_bench_read" in sql:
        record("reset-read", checkpoint="CHECKPOINT" in sql)
    else:
        raise ValueError("模拟数据库收到未知 SQL")
    return 0


def mock_client(arguments):
    # 让生产监视器识别此 Python 客户端夹具的主线程。
    Path("/proc/self/comm").write_text("compare-fixture", encoding="utf-8")
    conns, depth, _, warmup = arguments
    env = os.environ
    quota = int(env["CPG_MIN_SAMPLES"])
    segmented = env["CPG_COPY_IN_SEGMENT"] == "1"
    path = Path(env["CPG_HISTOGRAM_PATH"]) if segmented else None
    name = path.name.split(".")[0] if path else "ordinary"
    record("client", name=name, quota=quota, warmup=int(warmup), segmented=segmented)
    fault = env["MATRIX_FAULT"]
    if fault == "monitor":
        time.sleep(2)
        record("continued-after-monitor-failure")
    if fault == "exit" and name == "000002":
        return 17
    if (fault == "short-warmup" and name == "warmup") or (
        fault == "short-segment" and name == "000001"
    ) or (fault == "short-round" and not segmented):
        quota -= 1

    # 两个样本等量的正式段使用不同延迟；预热使用独立的高值，便于检测误纳入统计。
    value = {"warmup": 900, "000001": 11, "000002": 37}.get(name, 19)
    duration = 500_000_000 if segmented else 1_000_000_000
    start = time.time_ns() // 1_000_000
    time.sleep(1.1 if fault == "timeout" else duration / 1_000_000_000)
    batch_rows = int(env.get("CPG_COPY_IN_ROWS", 1))
    batches = quota // batch_rows if env["CPG_WORKLOAD"] == "copy_in" else quota
    if path is not None:
        buckets = [0] * copy_segments.BUCKET_COUNT
        buckets[value] = batches
        if (fault, name) in {("histogram", "000001"), ("warmup-histogram", "warmup")}:
            buckets[value] -= 1
        raw = dict(buckets=buckets, tail=[value] * min(batches, copy_segments.EXACT_TAIL),
                   total=batches, sum=str(value * batches), max=value)
        path.write_text(json.dumps(raw), encoding="utf-8")

    payload = (
        batches * summarize.copy_payload(batch_rows)
        if env["CPG_WORKLOAD"] == "copy_in"
        else quota * {"read": 4, "tls_connect": 0, "copy_out": 73}[env["CPG_WORKLOAD"]]
    )
    row = dict.fromkeys(summarize.CSV_HEADER, 0)
    row.update(workload=env["CPG_WORKLOAD"], client=env["CPG_CLIENT_MODE"],
               connections=conns, inflight=depth, concurrency=env["CPG_CONCURRENCY"],
               workers=env["CPG_WORKERS"], completed=quota, latency_samples=max(1, batches),
               payload_bytes=payload, rate=quota * 1e9 / duration,
               elapsed_ns=duration, started_unix_ms=start, finished_unix_ms=start + duration // 1_000_000,
               mean_ns=value, max_ns=value, alloc_count="", alloc_bytes="")
    if (fault, name) in {("warmup-payload", "warmup"), ("segment-payload", "000001")}:
        row["payload_bytes"] += 1
    if heap := env.get("CPG_HEAP_TRACE_PATH"):
        row.update(alloc_count=2, alloc_bytes=128)
        with Path(heap).open("w", newline="", encoding="utf-8") as out:
            writer = csv.writer(out)
            writer.writerow(summarize.HEAP_HEADER)
            writer.writerows(((start, 1, 1, 64), (start + duration // 1_000_000, 1 + duration, 3, 192)))
    for column, _, _ in summarize.PERCENTILES:
        row[f"{column}_ns"] = value
    writer = csv.DictWriter(sys.stdout, fieldnames=summarize.CSV_HEADER, lineterminator="\n")
    writer.writeheader()
    writer.writerow(row)
    return 0


@unittest.skipUnless(sys.platform.startswith("linux"), "矩阵编排使用 Linux /proc 与 CPU 亲和性")
class MatrixTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.out = self.directory / "out"
        self.events = self.directory / "events"
        self.events.touch()
        python = shlex.quote(sys.executable)
        module = shlex.quote(str(Path(__file__).resolve()))
        for name, mode in (("psql", "database"), ("compare-compio", "client")):
            self.command(name, f'exec {python} -B {module} {mode} "$@"')
        cpu = min(os.sched_getaffinity(0))
        # 选用容器获准的真实 CPU，替代双机专用 SMT 与内网路由探测。实际 taskset 与 /proc 监视仍运行。
        self.command("python3", f"""
case "$1" in
    */client_monitor.py)
        if [ "$MATRIX_FAULT" = monitor ]; then exit 17; fi
        case "$MATRIX_FAULT:$3" in
            empty-segment:*/000001.cpu.csv) echo '{",".join(summarize.TS_CLIENT_HEADER)}' > "$3"; exit 0 ;;
        esac
        exec {python} -B "$@"
        ;;
    */topology.py)
        case "${{2-}}" in
            --monitor) echo 'taskset -c {cpu}' ;;
            --interface) echo lo ;;
            *) echo {cpu} ;;
        esac
        ;;
    *) exec {python} -B "$@" ;;
esac""")

    def command(self, name, script):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + script + "\n", encoding="utf-8")
        path.chmod(0o700)

    def run_matrix(self, workload="copy_in", fault="", entry="run-matrix.sh", **settings):
        env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}", "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1", "BIN_DIR": str(self.bin), "OUT_DIR": str(self.out),
            "MATRIX_EVENTS": str(self.events), "MATRIX_FAULT": fault,
            "CPG_HOST": "fixture.invalid", "CPG_PORT": "5432", "CPG_USER": "fixture",
            "CPG_PASSWORD": secrets.token_hex(12), "WORKLOAD": workload, "CONFIGS": "compio:1",
            "CONNECTIONS": "2", "WORKERS": "1", "ROUNDS": "1", "MEASURE_SECONDS": "1",
            "MAX_SECONDS": "120", "COPY_IN_SEGMENT_BATCHES": str(SEGMENT), "COPY_IN_ROWS": "1",
            **settings,
        }
        return subprocess.run(["bash", str(HERE / entry)], env=env, cwd=self.directory,
                              capture_output=True, text=True, encoding="utf-8", timeout=150)

    def journal(self):
        return [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()]

    def registered(self):
        with (self.out / "all.csv").open(encoding="utf-8", newline="") as handle:
            return list(csv.DictReader(handle))

    def test_pilot_database_mismatch_stops_before_reset(self):
        result = self.run_matrix(CPG_PILOT_DB_CONDITIONS="c" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("与选参时不同", result.stderr)
        self.assertFalse(self.journal())

    def test_complete_phase_records_build_and_order(self):
        for name in build_info.BINARIES:
            if name != "compio":
                self.command("compare-" + name, "exit 1")
        data = dict(source_sha256=build_info.source_id(), mode="native", binaries=build_info.binary_ids(self.bin),
                    flags_sha256="0" * 64, rustc="fixture", cargo="fixture", go="fixture", libpq="fixture")
        (self.bin / "build-info.json").write_text(json.dumps(data), encoding="utf-8")
        result = self.run_matrix(workload="read", entry="run-all.sh", PHASES="read", READ_CONFIGS="compio:1,compio-pool:1",
                                 READ_ROUNDS="2", READ_SECONDS="1", READ_CONNECTIONS="2", READ_WORKERS="1", ORDER_SEED="replay")
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = self.out / "run-read.txt"
        params = summarize.phase_parameters(manifest)
        self.assertEqual(params["DB_OBSERVATION_TARGET"], "a" * 64)
        self.assertEqual(params["DB_CONDITIONS_SHA256"], "b" * 64)
        self.assertEqual(build_info.check_archive(self.out, params), data)
        rows = summarize.load_rows(self.out / "all-read.csv")
        summarize.check_phase(rows, manifest)
        summarize.verify_rounds(rows, self.out / "raw-read", manifest)
        rows[0]["max_ns"] = "12345"
        with self.assertRaisesRegex(SystemExit, "原始记录"):
            summarize.verify_rounds(rows, self.out / "raw-read", manifest)
        with self.assertRaises(ValueError):
            build_info.check_archive(self.out, params | dict(COMPLETE_METHOD_SHA256="changed"))
        self.command("compare-compio", "exit 2")
        check = subprocess.run([sys.executable, "-B", str(HERE / "build_info.py"), "verify", str(self.bin), "native"],
                               capture_output=True, text=True, encoding="utf-8")
        self.assertNotEqual(check.returncode, 0)

    def test_phase_list_is_checked_before_any_stage_or_output(self):
        for phases in ("", "read,read", "read,absent", "read,,tls", "read,", ",read", "read\ntls"):
            with self.subTest(phases=phases):
                proc = self.run_matrix(entry="run-all.sh", PHASES=phases)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertFalse(self.out.exists())
                self.assertEqual(self.journal(), [])
        extra = subprocess.run(["bash", str(HERE / "run-all.sh"), "--unknown"],
                               cwd=self.directory, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(extra.returncode, 2, extra.stderr)
        self.assertFalse(self.out.exists())

    def test_counterbalanced_order_is_used_by_normal_entry(self):
        proc = self.run_matrix(workload="read", ROUNDS="2", CONFIGS="compio-pool:1,compio:1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        clients = [row["client"] for row in self.registered()]
        self.assertCountEqual(clients[:2], ["compio", "compio-pool"])
        self.assertEqual(clients[:2], clients[2:][::-1])

    def test_ordinary_run_passes_default_sample_gate_and_warmup(self):
        proc = self.run_matrix(workload="read")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([e["event"] for e in self.journal()], ["reset-read", "client", "cleanup"])
        call, cleanup = self.journal()[1:]
        expected_quota = summarize.MIN_SAMPLES
        self.assertEqual((call["quota"], call["warmup"], call["segmented"]), (expected_quota, 5, False))
        self.assertEqual((cleanup["checkpoint"], cleanup["registered"]), (True, 0))
        self.assertEqual([r["latency_samples"] for r in self.registered()], [str(expected_quota)])

    def test_new_connections_archive_tcp_pressure(self):
        proc = self.run_matrix(workload="tls_connect")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([e["event"] for e in self.journal()], ["client"])
        raw = self.out / "raw"
        for moment in ("before", "after"):
            snapshot = (raw / f"tcp-{moment}-round-1-compio-d1-c2.txt").read_text(encoding="utf-8")
            self.assertIn("TCP:", snapshot)
            self.assertIn("TcpExt:", snapshot)

    def test_segmented_round_merges_raw_histograms_after_maintenance(self):
        proc = self.run_matrix()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        events = self.journal()
        self.assertEqual([e["event"] for e in events],
                         ["reset-copy", "client", "verify", "truncate", "client", "verify",
                          "truncate", "client", "verify", "truncate", "cleanup"])
        self.assertTrue(events[0]["rebuilt"])
        self.assertTrue(all(e["checkpoint"] for e in events if e["event"] in {"reset-copy", "truncate", "cleanup"}))
        self.assertEqual([(e["name"], e["expected"], e["visible"]) for e in events if e["event"] == "verify"],
                         [(name, SEGMENT, SEGMENT) for name in ("warmup", "000001", "000002")])
        self.assertEqual(events[-1]["registered"], 0)
        self.assertEqual([(e["name"], e["quota"], e["warmup"], e["segmented"]) for e in events
                          if e["event"] == "client"],
                         [(name, SEGMENT, 0, True) for name in ("warmup", "000001", "000002")])
        [row] = self.registered()
        self.assertEqual([int(row[k]) for k in ("completed", "latency_samples", "elapsed_ns",
                          "payload_bytes", "p50_ns", "p90_ns", "p99999999_ns", "max_ns", "mean_ns")],
                         [ADMISSION, ADMISSION, 1_000_000_000, 73 * ADMISSION, 11, 37, 37, 37, 24])
        [plan] = self.out.glob("raw/segments-*/round.json")
        round_info = json.loads(plan.read_text(encoding="utf-8"))
        with gzip.open(plan.with_name("histogram.json.gz"), "rt", encoding="utf-8") as compact:
            histogram = json.load(compact)
        self.assertEqual((histogram["total"], histogram["max"], int(histogram["sum"])),
                         (ADMISSION, 37, ADMISSION * 24))
        self.assertEqual((sum(histogram["buckets"]), len(histogram["tail"])),
                         (ADMISSION, copy_segments.EXACT_TAIL))

        self.assertEqual((round_info["count"], round_info["quota"], round_info["batch_rows"]), (2, SEGMENT, 1))
        self.assertGreater(round_info["wall_ns"], int(row["elapsed_ns"]))
        manifest = self.directory / "run-copy.txt"
        manifest.write_text(f"COPY_IN_SEGMENT_BATCHES={SEGMENT}\nCOPY_IN_ROWS=1\nMAX_SECONDS=120\n", encoding="utf-8")
        summarize.verify_rounds([row], self.out / "raw", manifest)
        ledger = plan.with_name("visible-rows.csv")
        original = ledger.read_text(encoding="utf-8")
        ledger.write_text(original.replace(f"000001,{SEGMENT},{SEGMENT}", f"000001,{SEGMENT},0"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "可见行数"):
            summarize.verify_rounds([row], self.out / "raw", manifest)
        ledger.write_text(original, encoding="utf-8")
        warmup_path = plan.with_name("warmup.hist.json")
        warmup = json.loads(warmup_path.read_text(encoding="utf-8"))
        warmup["max"] -= 1
        warmup_path.write_text(json.dumps(warmup), encoding="utf-8")
        with self.assertRaises(ValueError):
            summarize.verify_rounds([row], self.out / "raw", manifest)

    def test_segmented_copy_in_reports_committed_rows_and_batch_latencies(self):
        proc = self.run_matrix(COPY_IN_SEGMENT_BATCHES="50000", COPY_IN_ROWS="1000", MIN_SAMPLES=str(ADMISSION))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        [row] = self.registered()
        self.assertEqual((int(row["completed"]), int(row["latency_samples"])), (ADMISSION, 100_000))
        manifest = self.directory / "run-copy-rows.txt"
        manifest.write_text("COPY_IN_SEGMENT_BATCHES=50000\nCOPY_IN_ROWS=1000\nMAX_SECONDS=120\n", encoding="utf-8")
        summarize.verify_rounds([row], self.out / "raw", manifest)

    def test_copy_out_only_initializes_its_persistent_source(self):
        proc = self.run_matrix(workload="copy_out", COPY_OUT_ROWS="1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        events = self.journal()
        self.assertEqual([e["event"] for e in events], ["reset-copy-out", "client", "cleanup"])
        self.assertTrue(events[0]["rebuilt"] and events[0]["populated"] and events[0]["checkpoint"])
        self.assertEqual(events[-1]["registered"], 0)
        [row] = self.registered()
        self.assertEqual((int(row["completed"]), int(row["payload_bytes"])), (summarize.MIN_SAMPLES, 73 * summarize.MIN_SAMPLES))

    def assert_aborted(self, reason, **kwargs):
        proc = self.run_matrix(**kwargs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(reason, proc.stderr, proc.stderr)
        self.assertEqual(self.registered(), [])
        events = self.journal()
        self.assertEqual(events[-1]["event"], "cleanup")
        if kwargs.get("workload", "copy_in") == "copy_in":
            self.assertNotIn("reset-read", [e["event"] for e in events])

    def test_diagnostic_round_accepts_subthreshold_segments(self):
        proc = self.run_matrix(ALLOC_TIMESERIES="1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        [row] = self.registered()
        self.assertEqual((row["alloc_count"], row["alloc_bytes"]), ("4", "256"))
        [directory] = self.out.glob("raw/segments-*")
        self.assertEqual(sorted(p.stem for p in directory.glob("*.heap.csv")),
                         ["000001.heap", "000002.heap", "warmup.heap"])

    def test_short_ordinary_run_is_not_registered(self):
        self.assert_aborted("采样无效", workload="read", fault="short-round")

    def test_sufficient_count_with_short_measurement_is_rejected(self):
        self.assert_aborted("最短", workload="read", MEASURE_SECONDS="3")

    def test_failed_segment_is_not_registered(self):
        self.assert_aborted("退出状态 17", fault="exit")

    def test_bad_segment_quota_is_rejected(self):
        self.assert_aborted("配额", fault="short-segment")

    def test_invalid_segment_payload_stops_early(self):
        self.assert_aborted("载荷", fault="segment-payload")
        self.assertEqual([e["name"] for e in self.journal() if e["event"] == "client"], ["warmup", "000001"])

    def test_invalid_warmup_payload_stops_early(self):
        self.assert_aborted("载荷", fault="warmup-payload")
        self.assertEqual([e["name"] for e in self.journal() if e["event"] == "client"], ["warmup"])

    def test_monitor_failure_stops_client(self):
        self.assert_aborted("资源监视器失败", workload="read", fault="monitor")
        self.assertNotIn("continued-after-monitor-failure", [e["event"] for e in self.journal()])

    def test_missing_segment_samples_stop_before_next_copy(self):
        self.assert_aborted("窗口内仅 0 个样本", fault="empty-segment")
        self.assertEqual([e["name"] for e in self.journal() if e["event"] == "client"], ["warmup", "000001"])

    def test_bad_raw_histogram_is_rejected(self):
        self.assert_aborted("分段观测与计划不符", fault="histogram")
        self.assertEqual([e["name"] for e in self.journal() if e["event"] == "client"], ["warmup", "000001"])

    def test_round_timeout_is_not_registered(self):
        self.assert_aborted("整轮超时", fault="timeout", MAX_SECONDS="1")

    def test_cleanup_failure_is_not_registered(self):
        self.assert_aborted("收尾失败", workload="read", fault="cleanup")

    def test_truncate_failure_prevents_next_segment(self):
        self.assert_aborted("清表失败", fault="truncate")
        self.assertEqual([e["name"] for e in self.journal() if e["event"] == "client"], ["warmup"])

    def test_short_visible_warmup_stops_before_truncate(self):
        self.assert_aborted("实际可见行数", fault="visible-warmup")
        self.assertEqual([e["event"] for e in self.journal()], ["reset-copy", "client", "verify", "cleanup"])

    def test_short_visible_segment_stops_before_next_load(self):
        self.assert_aborted("实际可见行数", fault="visible-000001")
        self.assertEqual([e["event"] for e in self.journal()],
                         ["reset-copy", "client", "verify", "truncate", "client", "verify", "cleanup"])

    def test_short_warmup_is_not_accepted(self):
        self.assert_aborted("预热验证失败", fault="short-warmup")
        self.assertEqual([e["name"] for e in self.journal() if e["event"] == "client"], ["warmup"])

    def test_corrupt_warmup_histogram_is_not_accepted(self):
        self.assert_aborted("预热验证失败", fault="warmup-histogram")
        self.assertEqual([e["name"] for e in self.journal() if e["event"] == "client"], ["warmup"])

    def test_invalid_plans_are_rejected_before_database_access(self):
        for setting in ({"COPY_IN_SEGMENT_BATCHES": str(SEGMENT + 1)}, {"CONNECTIONS": "3", "WORKERS": "2"},
                        {"MIN_SAMPLES": str(summarize.MIN_SAMPLES - 1)}):
            with self.subTest(setting=setting):
                proc = self.run_matrix(**setting)
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse(self.out.exists())
                self.assertEqual(self.journal(), [])


if __name__ == "__main__":
    if sys.argv[1:2] == ["database"]:
        sys.exit(mock_database(sys.argv[2:]))
    if sys.argv[1:2] == ["client"]:
        sys.exit(mock_client(sys.argv[2:]))
    unittest.main()
