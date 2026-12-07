"""以隔离的合成原始计数验证调优规程，测试不运行真实数据库或远程主机。"""

import contextlib
import csv
import gzip
import io
import json
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

import db_bottlenecks
import db_postgres
import summarize
import tuning


def sample_plan():
    return dict(version=1, study_id="c" * 32, phase="read", configs=["compio:1", "tokio:1"],
                connections=[2, 4], workers=[1], cpus="0,2", seed="grid", rounds=2,
                seconds=1, warmup=1, max_seconds=60, min_samples=summarize.FULL_TAIL_SAMPLES,
                copy_in_rows=1000, copy_out_rows=200000, segment_batches=10000, write_rows=200000,
                tail="all")


def csv_file(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


def resources(header, times):
    for t in times:
        row = dict.fromkeys(header, 1)
        row.update(unix_ms=t, monotonic_ns=t * 1_000_000, cpu_usec=t * 100,
                   user_usec=t * 60, sys_usec=t * 40,
                   rx_bytes=t * 200_000, tx_bytes=t * 100_000)
        if "cpu_budget_cores" in header:
            row["cpu_budget_cores"] = 8
            row["cpu_mask_hex"] = "ff"
        yield row


def fixture(study, plan, stage, base, selection_id=None):
    phase = plan["phase"]
    directory = study / stage
    directory.mkdir()
    (directory / "machine-db.txt").write_text(
        "内核：test\n架构：x86\nModel name: test db cpu\nnproc：8\nSMT 状态：1\nMemTotal: 32 kB\n"
        "0 core=0 siblings=0,2\n2 core=0 siblings=0,2\n", encoding="utf-8")
    t = base + 200
    for c, w in tuning.points(plan, stage):
        cell = directory / tuning.cell_name(c, w)
        raw = cell / f"raw-{phase}"
        raw.mkdir(parents=True)
        start_cell = t
        params = tuning.parameters(plan, stage, c, w)
        params.update(DB_OBSERVATION_TARGET="a" * 64, SOURCE_SHA256="1" * 64, METHOD_SHA256="2" * 64,
                      COMPLETE_SOURCE_SHA256="1" * 64, COMPLETE_METHOD_SHA256="2" * 64)
        (cell / f"run-{phase}.txt").write_text("".join(f"{k}={v}\n" for k, v in params.items()), encoding="utf-8")
        bins = {f"compare-{name}": "3" * 64 for name in tuning.build_info.BINARIES}
        (cell / "binaries.sha256").write_text("".join(f"{h}  {k}\n" for k, h in bins.items()), encoding="utf-8")
        tuning.save_new(cell / "build-info.json", dict(mode="native", binaries=bins, flags_sha256="5" * 64,
                        source_sha256=params["SOURCE_SHA256"], rustc="rustc", cargo="cargo", go="go", libpq="libpq"))

        (cell / f"machine-{phase}.txt").write_text(
            "内核：test\n架构：x86\nModel name: test cpu\nnproc：4\nSMT 状态：1\nMemTotal: 16 kB\n"
            "0 core=0 siblings=0,2\n2 core=0 siblings=0,2\nserver_version=19.0\njit=off\n"
            "synchronous_commit=on\nautovacuum=on\nssl=on\nssl_min_protocol_version=TLSv1.3\n"
            "max_connections=500\nshared_buffers=100\n", encoding="utf-8")
        rows = []
        for n in range(1, plan["rounds"] + 1):
            for spec in summarize.round_order(params["CONFIGS"], c, params["ORDER_SEED"], phase, n):
                mode, depth = spec.split(":")
                # 两遍刻意反转最快候选，检测报告是否偷看确认数据重新选型。
                fast = (stage == "calibration") == (c == 2)
                duration = 1000 if fast else 2000
                row = dict.fromkeys(summarize.CSV_HEADER, "1")
                row.update(workload=tuning.workload(plan), client=mode, connections=c, workers=w, inflight=depth, concurrency=c,
                           completed=100_000_000, latency_samples=100_000_000, elapsed_ns=duration * 1_000_000,
                           rate=100_000_000_000 / duration, payload_bytes=400_000_000, alloc_count="", alloc_bytes="",
                           started_unix_ms=t, finished_unix_ms=t + duration, max_ns=100, mean_ns=10)
                if mode.startswith("pgx"):
                    row.update(alloc_count=20, alloc_bytes=1024)
                if phase == "copy_out":
                    exports = int(row["completed"]) // plan["copy_out_rows"]
                    row["payload_bytes"] = exports * summarize.copy_payload(plan["copy_out_rows"])
                for j, (field, _, _) in enumerate(summarize.PERCENTILES):
                    row[field + "_ns"] = (10 if fast else 20) + j
                row.update(client_cores=2000 / duration, client_us_per_query=0.02)
                rows.append(row)
                csv_file(raw / f"round-{n}-{mode}-d{depth}-c{c}.log", summarize.CSV_HEADER, [row])
                intervals = range(t - 200, t + duration + 201, 200)
                name = f"ts-round-{n}-{mode}-d{depth}-c{c}.csv"
                csv_file(raw / name, summarize.TS_CLIENT_HEADER, resources(summarize.TS_CLIENT_HEADER, intervals))
                t += duration + 200
        anchors = []
        for anchor in (start_cell - 50, t + 25):
            for i in range(3):
                stamp = anchor + i * 3
                anchors.append(dict(anchor=anchor, client_send_ms=stamp, db_ms=stamp+1, client_receive_ms=stamp+2))
        csv_file(cell / f"clock-offset-{phase}.csv", list(anchors[0]), anchors)
        csv_file(cell / f"all-{phase}.csv", summarize.CSV_HEADER, rows)
        tuning.save_new(cell / "tuning-cell.json", dict(plan=tuning.digest(plan), stage=stage,
                        connections=c, workers=w, start_ms=start_cell - 1, end_ms=t, selection=selection_id))
    times = range(base, t + 401, 200)
    db = directory / "db.csv"
    csv_file(db, summarize.DB_HEADER, resources(summarize.DB_HEADER, times))
    return db


def diagnostics(path, target="a" * 64):
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    profile = dict(format=db_bottlenecks.FORMAT, period_ms=200, cpu_mask_hex="ff",
                   pss=False, devices={"data": [], "wal": []})
    column = db_bottlenecks.PROFILE_COLUMN
    csv_file(path, [*summarize.DB_HEADER, column], [r | {column: db_bottlenecks.profile_id(profile)} for r in rows])
    with gzip.open(db_bottlenecks.archive_path(path), "wt", encoding="utf-8") as f:
        db_bottlenecks.record(f, profile)
        for tick, row in enumerate(rows):
            wall, mono = int(row["unix_ms"]), int(row["monotonic_ns"])
            pg = db_postgres.empty_sample("partial") | dict(pg_target_id=target, pg_server_start_us=1,
                                                          pg_lock_waiters=1)
            kernel = dict(cpus={}, levels={}, block={}, pressure_usec={}, tcp={"status": "missing"},
                          io_stat_status="empty")
            db_bottlenecks.record(f, dict(tick=tick, unix_ms=wall, mono_ns=mono, end_ms=wall+2,
                                         end_ns=mono+2_000_000, postgres=pg, kernel=kernel))


class TuningTests(unittest.TestCase):
    def test_grid_and_controls_are_explicit(self):
        p = tuning.checked_plan(sample_plan())
        reversed_grid = list(reversed(tuning.points(p, "calibration")))
        self.assertEqual(reversed_grid, tuning.points(p, "confirmation"))
        env = tuning.environment(p, "confirmation", 4, 1, Path("cell"), True)
        self.assertEqual((env["READ_CONFIGS"], env["READ_CONNECTIONS"], env["READ_WORKERS"],
                          env["ALLOC_TIMESERIES"], env["CLIENT_CPUS"], env["DRY_RUN"]),
                         ("compio:1,tokio:1", "4", "1", "0", "0,2", "1"))
        for updates in ({"configs": ["foreign-driver:1"]}, {"configs": ["compio:1", "compio:1"]}, {"workers": [1, 1]},
                        {"connections": [1], "workers": [2]}, {"phase": "concurrency"},
                        {"cpus": "0,2,4"}, {"min_samples": summarize.MIN_SAMPLES - 1},
                        {"configs": ["compio:64", "tokio:64"], "min_samples": summarize.MIN_SAMPLES - 1},
                        {"phase": "write", "min_samples": summarize.MIN_SAMPLES - 1},
                        {"phase": "tls_connect", "min_samples": summarize.MIN_SAMPLES - 1},
                        {"phase": "copy_in", "warmup": 0, "min_samples": summarize.MIN_SAMPLES - 1},
                        {"phase": "copy_in", "connections": [3], "warmup": 0}):
            with self.subTest(updates=updates), self.assertRaises((ValueError, SystemExit)):
                tuning.checked_plan(p | updates)
        tuning.checked_plan(p | {"min_samples": 100_000_000})
        tuning.checked_plan(p | {"configs": ["compio:64", "tokio:64"], "min_samples": 100_000_000})
        tuning.checked_plan(p | {"phase": "concurrency", "configs": ["compio-pool:1:64"]})
        tuning.checked_plan(p | {"phase": "write", "min_samples": 100_000_000})
        tuning.checked_plan(p | {"phase": "tls_connect", "min_samples": 100_000_000})
        copy_plan = tuning.checked_plan(p | {"phase": "copy_in", "warmup": 0, "min_samples": 100_000_000})
        self.assertEqual(tuning.selection_tails(copy_plan), ["p99", "p99.9", "p99.99", "p99.999"])

    def test_dry_run_never_opens_a_database_or_creates_a_cell(self):
        p = sample_plan()
        with tempfile.TemporaryDirectory() as td, patch.object(tuning, "run_cell") as runner:
            study = Path(td)
            for stage in tuning.PASSES:
                tuning.run_grid(study, p, stage, True)
            self.assertEqual(runner.call_count, 4)
            self.assertTrue(all(call.args[-1] for call in runner.call_args_list))
            self.assertEqual(list(study.iterdir()), [])

    def test_confirmation_needs_frozen_complete_calibration(self):
        p = sample_plan()
        with tempfile.TemporaryDirectory() as td, patch.object(tuning, "run_cell") as runner:
            study = Path(td)
            with self.assertRaises(OSError):
                tuning.run_grid(study, p, "confirmation", False)
            self.assertTrue(all(call.args[-1] for call in runner.call_args_list))
            self.assertFalse((study / "confirmation").exists())
            db = fixture(study, p, "calibration", 10000)
            tuning.select(study, p, db)
            (study / "calibration" / "c2-w1" / "tuning-cell.json").unlink()
            with self.assertRaises(tuning.Invalid):
                tuning.run_grid(study, p, "confirmation", False)
            self.assertFalse((study / "confirmation").exists())

    def test_two_passes_only_compare_jointly_resolvable_tails(self):
        plan = sample_plan() | {"min_samples": 10_000}
        self.assertEqual(tuning.selection_tails(plan), ["p99", "p99.9", "p99.99"])
        with self.assertRaises(tuning.Invalid):
            tuning.checked_plan(plan | {"tail": "p99.999"})
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            calibration = fixture(study, plan, "calibration", 10000)
            choice = tuning.select(study, plan, calibration)
            confirmation = fixture(study, plan, "confirmation", 90000, tuning.digest(choice))
            cell = study / "confirmation/c2-w1"
            path = cell / "all-read.csv"
            rows = summarize.load_rows(path)
            for row in rows:
                if row["client"] == "compio":
                    row.update(completed="10000", latency_samples="10000", payload_bytes="40000",
                               rate=str(10000 * 1e9 / int(row["elapsed_ns"])), client_us_per_query="200")
            csv_file(path, summarize.CSV_HEADER, rows)
            round_index = {}
            for row in rows:
                client = row["client"]
                round_index[client] = round_index.get(client, 0) + 1
                csv_file(cell / "raw-read" / f"round-{round_index[client]}-{client}-d1-c2.log", summarize.CSV_HEADER, [row])
            compared = tuning.report(study, plan, confirmation, calibration)
            for row in compared:
                self.assertEqual(row["selection_tails"], "p99,p99.9,p99.99")
                self.assertIn("p99.99", row["comparable_tails"])
                for prefix in ("calibration", "confirmation", "calibration_candidate", "confirmation_candidate"):
                    self.assertEqual(row[prefix + "_p99.999999_us"] is None, row["mode"] == "compio")

    def test_tradeoffs_stay_within_the_mode_and_target(self):
        tails = dict.fromkeys(tuning.TAILS, 10.0)
        base = dict(mode="x", depth=1, actual_k=2, target_k=16, connections=2, workers=1,
                    db_saturated=False, throughput=10.0, tails_us=tails)
        rows = [base, base | {"workers": 2, "throughput": 11.0, "tails_us": tails | {"p99": 8.0, "p99.999999": 20.0}},
                base | {"connections": 4, "throughput": 9.0}, base | {"connections": 8, "db_saturated": True,
                                                                      "throughput": 99.0, "tails_us": dict.fromkeys(tuning.TAILS, 1.0)},
                base | {"mode": "other", "throughput": 1.0}, base | {"target_k": 32, "throughput": 1.0}]
        chosen = {tuple(k) for k in tuning.choose(rows, tuple(tuning.TAILS))}
        self.assertEqual(chosen, {tuning.key(rows[i]) for i in (0, 1, 4, 5)})
        self.assertEqual({tuple(k) for k in tuning.choose(rows, ("p99",))}, {tuning.key(rows[i]) for i in (1, 4, 5)})

    def test_sync_copy_combines_rounds_before_pareto_selection(self):
        def cell(connections, workers, rates, tails):
            trials = [dict(throughput=rate, tails_us=dict.fromkeys(tuning.TAILS, tail))
                      for rate, tail in zip(rates, tails)]
            return dict(mode="diesel-sync-copy", depth=1, target_k=None, actual_k=connections,
                        connections=connections, workers=workers, rounds=len(trials), db_saturated=False,
                        throughput=summarize.median(rates), tails_us=dict.fromkeys(tuning.TAILS, summarize.median(tails)),
                        repeat_rounds=trials)

        records = [
            cell(2, 1, [10, 100], [1, 10]), cell(2, 2, [11, 12], [9, 8]),
            cell(4, 1, [20, 20], [8, 8]), cell(4, 2, [20, 20], [8, 8]),
        ]
        score = tuning.candidate_scores(records)[("diesel-sync-copy", 1, None, 2, None)]
        self.assertEqual((score["throughput"], score["tails_us"]["p99.999999"]), (11.5, 8.5))
        self.assertEqual(tuning.choose(records, tuple(tuning.TAILS)), [["diesel-sync-copy", 1, None, 4, None]])
        records[-1]["db_saturated"] = True
        self.assertEqual(tuning.choose(records, ("p99",)), [["diesel-sync-copy", 1, None, 2, None]])

    def test_sync_copy_keeps_each_worker_cell_and_carries_confirmation_saturation(self):
        p = sample_plan() | dict(phase="copy_out", configs=["diesel-sync-copy:1", "pgx:1"], workers=[1, 2])
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            cal = fixture(study, p, "calibration", 10_000)
            selection = tuning.select(study, p, cal)
            self.assertEqual({tuple(k) for k in selection["selected"]}, {
                ("diesel-sync-copy", 1, None, 2, None), ("pgx", 1, None, 2, 1), ("pgx", 1, None, 2, 2),
            })
            confirm = fixture(study, p, "confirmation", 190_000, tuning.digest(selection))
            # 只有一个 W 重复单元在确认轮达到数据库 CPU 阈值。另一个单元保留自身的 CPU 观测。
            receipt = tuning.read_json(study / "confirmation" / "c2-w1" / "tuning-cell.json")
            with confirm.open(newline="", encoding="utf-8") as stream:
                db_rows = list(csv.DictReader(stream))
            for row in db_rows:
                t = int(row["unix_ms"])
                extra = max(0, min(t, receipt["end_ms"]) - receipt["start_ms"]) * 7_600
                for field in ("cpu_usec", "user_usec"):
                    row[field] = int(row[field]) + extra
            csv_file(confirm, summarize.DB_HEADER, db_rows)

            report = tuning.report(study, p, confirm, cal)
            diesel = [r for r in report if r["mode"] == "diesel-sync-copy"]
            self.assertEqual(len(diesel), 4)
            self.assertTrue(all(r["effective_workers"] == "N/A" and r["candidate_grid_cells"] == 2 for r in diesel))
            selected = [r for r in diesel if r["selected"]]
            self.assertEqual({(r["connections"], r["workers"]) for r in selected}, {(2, 1), (2, 2)})
            self.assertEqual({r["confirmation_db_cpu_threshold_reached"] for r in selected}, {0, 1})
            self.assertTrue(all(r["confirmation_candidate_db_cpu_threshold_reached"] and not r["selected_and_below_db_cpu_threshold"] for r in selected))
            self.assertEqual(len({r["calibration_raw"] for r in diesel}), 4)
            self.assertEqual(len({r["confirmation_raw"] for r in diesel}), 4)
            self.assertTrue(all(r["effective_workers"] == r["workers"] and r["candidate_grid_cells"] == 1
                                for r in report if r["mode"] == "pgx"))

    def test_confirmation_rejects_different_database_sampler_load(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            calibration = fixture(study, plan, "calibration", 10000)
            selected = tuning.select(study, plan, calibration)
            confirmation = fixture(study, plan, "confirmation", 90000, tuning.digest(selected))
            diagnostics(confirmation)
            with self.assertRaises(tuning.Invalid):
                tuning.report(study, plan, confirmation, calibration)
            self.assertFalse((study / "comparison.csv").exists())

    def test_pipeline_replays_diagnostics_and_rejects_wrong_database(self):
        plan = sample_plan()
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            db = fixture(study, plan, "calibration", 10000)
            cell = study / "calibration/c2-w1"
            out = cell / "summary"
            args = ["summarize.py", "--input", str(cell / "all-read.csv"), "--db-csv", str(db),
                    "--raw-dir", str(cell / "raw-read"), "--phase", "read", "--out-dir", str(out)]
            diagnostics(db)
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()):
                summarize.main()
            report = out / "bottlenecks-read.csv"
            with report.open(encoding="utf-8", newline="") as f:
                metrics = [r for r in csv.DictReader(f) if r["metric"] == "pg_lock_waiters_sample_mean"]
            self.assertEqual({(r["client"],r["round"]) for r in metrics},
                             {("compio","1"), ("compio","2"), ("tokio","1"), ("tokio","2")})
            self.assertTrue(all(r["point_peak"] == "1" for r in metrics))
            original = report.read_bytes()
            diagnostics(db, target="b" * 64)
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaisesRegex(SystemExit, "不同的实例或数据库"):
                summarize.main()
            self.assertEqual(report.read_bytes(), original)
            with self.assertRaisesRegex(tuning.Invalid, "标识不符"):
                tuning.select(study, plan, db)
            db_bottlenecks.archive_path(db).unlink()
            with self.assertRaisesRegex(tuning.Invalid, "诊断原件"):
                tuning.select(study, plan, db)

    def test_raw_confirmation_does_not_reselect(self):
        p = sample_plan()
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            cal = fixture(study, p, "calibration", 10000)
            selected = tuning.select(study, p, cal)
            self.assertEqual({k[3] for k in selected["selected"]}, {2})
            confirmation = fixture(study, p, "confirmation", 90000, tuning.digest(selected))
            report = tuning.report(study, p, confirmation, cal)
            self.assertEqual(len(report), 4)
            self.assertEqual({r["connections"] for r in report if r["selected"]}, {2})
            self.assertTrue((study / "comparison.csv").exists())
            self.assertTrue(all(r["selected_and_below_db_cpu_threshold"] == r["selected"] for r in report))
            self.assertEqual(tuning.report(study, p, confirmation, cal), report)
            self.assertTrue(all(f"calibration_{q}_us" in row and f"confirmation_{q}_us" in row
                                for q in tuning.TAILS for row in report))
            self.assertTrue(all(r["confirmation_rate"] < r["calibration_rate"] for r in report if r["selected"]))
            with self.assertRaises(tuning.Invalid):
                tuning.select(study, p, cal)
            for stage in tuning.PASSES:
                self.assertEqual(len(list((study / stage).glob("*/all-read.csv"))), 2)

    def test_missing_mixed_or_reused_raw_runs_are_rejected(self):
        p = sample_plan()
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            db = fixture(study, p, "calibration", 1000)
            first = study / "calibration" / tuning.cell_name(*tuning.points(p, "calibration")[0])
            for name, old, new in (("run-read.txt", "CLIENT_CPUS=0,2", "CLIENT_CPUS=1,3"),
                                   ("run-read.txt", "ROUNDS=2", "ROUNDS=2\nROUNDS=2"),
                                   ("run-read.txt", "WORKERS=1", "WORKERS=2"),
                                   ("machine-read.txt", "shared_buffers=100", "shared_buffers=101"),
                                   ("binaries.sha256", "3" * 64, "6" * 64),
                                   ("all-read.csv", "100000000,", "99999999,")):
                file = first / name
                origin = file.read_text(encoding="utf-8")
                with self.subTest(name=name, old=old):
                    self.assertIn(old, origin)
                    try:
                        file.write_text(origin.replace(old, new, 1), encoding="utf-8")
                        with self.assertRaises((tuning.Invalid, SystemExit)):
                            tuning.select(study, p, db)
                        self.assertFalse((study / "selection.json").exists())
                    finally:
                        file.write_text(origin, encoding="utf-8")
            (study / "calibration" / "c4-w1-duplicate").mkdir()
            with self.assertRaises(tuning.Invalid):
                tuning.select(study, p, db)

    def test_declared_duration_is_checked_against_actual_samples(self):
        p = sample_plan() | {"seconds": 10}
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            db = fixture(study, p, "calibration", 10000)
            with self.assertRaisesRegex(SystemExit, "最短"):
                tuning.select(study, p, db)
            self.assertFalse((study / "selection.json").exists())

    def test_report_revalidates_calibration_and_the_confirmation_receipt(self):
        p = sample_plan()
        with tempfile.TemporaryDirectory() as td:
            study = Path(td)
            cal = fixture(study, p, "calibration", 10000)
            selected = tuning.select(study, p, cal)
            confirm = fixture(study, p, "confirmation", 90000, tuning.digest(selected))
            cell = study / "confirmation" / tuning.cell_name(*tuning.points(p, "confirmation")[0])
            receipt = cell / "tuning-cell.json"
            old = json.loads(receipt.read_text(encoding="utf-8"))
            receipt.write_text(json.dumps(old | {"selection": "unrelated"}), encoding="utf-8")
            with self.assertRaises(tuning.Invalid):
                tuning.report(study, p, confirm, cal)
            receipt.write_text(json.dumps(old), encoding="utf-8")
            db_info = confirm.parent / "machine-db.txt"
            machine = db_info.read_text(encoding="utf-8")
            db_info.write_text(machine.replace("test db cpu", "different model"), encoding="utf-8")
            with self.assertRaises(tuning.Invalid):
                tuning.report(study, p, confirm, cal)
            db_info.write_text(machine, encoding="utf-8")
            (study / "calibration" / "c2-w1" / "all-read.csv").unlink()
            with self.assertRaises((OSError, SystemExit)):
                tuning.report(study, p, confirm, cal)
            self.assertFalse((study / "comparison.csv").exists())

    def test_unix_plan_cli_env_validation_and_db_cpu_affinity_check(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cli_study = root / "unix-cli"
            with contextlib.redirect_stdout(io.StringIO()):
                tuning.main([
                    "plan", str(cli_study), "--phase", "read", "--configs", "compio:1,tokio:1",
                    "--connections", "2,4", "--workers", "1", "--cpus", "0,2",
                    "--unix-path", "/var/run/postgresql/.s.PGSQL.55432", "--db-cpus", "4-11",
                ])
            frozen_cli = tuning.read_json(cli_study / "plan.json")
            self.assertEqual(frozen_cli["transport"], "unix")
            self.assertEqual(frozen_cli["unix_path"], "/var/run/postgresql/.s.PGSQL.55432")
            self.assertEqual(frozen_cli["db_cpus"], "4-11")

            env_study = root / "unix-env"
            with patch.dict(os.environ, {
                "CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432",
                "CPG_DB_CPUS": "4-11",
            }, clear=False), contextlib.redirect_stdout(io.StringIO()):
                tuning.main([
                    "plan", str(env_study), "--phase", "read", "--configs", "compio:1,tokio:1",
                    "--connections", "2,4", "--workers", "1", "--cpus", "0,2",
                ])
            self.assertEqual(tuning.read_json(env_study / "plan.json")["transport"], "unix")

            for bad_args in (
                ["plan", str(root / "bad-only-db"), "--phase", "read", "--configs", "compio:1",
                 "--connections", "2", "--workers", "1", "--cpus", "0,2", "--db-cpus", "4-11"],
                ["plan", str(root / "bad-tls"), "--phase", "tls", "--configs", "compio:1",
                 "--connections", "2", "--workers", "1", "--cpus", "0,2",
                 "--unix-path", "/var/run/postgresql/.s.PGSQL.55432", "--db-cpus", "4-11"],
                ["plan", str(root / "bad-tls-conn"), "--phase", "tls_connect", "--configs", "compio:1",
                 "--connections", "2", "--workers", "1", "--cpus", "0,2",
                 "--unix-path", "/var/run/postgresql/.s.PGSQL.55432", "--db-cpus", "4-11"],
                ["plan", str(root / "bad-sock"), "--phase", "read", "--configs", "compio:1",
                 "--connections", "2", "--workers", "1", "--cpus", "0,2",
                 "--unix-path", "relative/.s.PGSQL.55432", "--db-cpus", "4-11"],
                ["plan", str(root / "bad-overlap"), "--phase", "read", "--configs", "compio:1",
                 "--connections", "2", "--workers", "1", "--cpus", "0,2",
                 "--unix-path", "/var/run/postgresql/.s.PGSQL.55432", "--db-cpus", "2-9"],
            ):
                with self.subTest(bad_args=bad_args), contextlib.redirect_stdout(io.StringIO()), \
                     self.assertRaises(tuning.Invalid):
                    tuning.main(bad_args)

            # observations() 必须通过 summarize.verify_db_cpu_affinity 复核数据库实测 CPU 掩码。
            obs_study = root / "unix-obs"
            obs_study.mkdir()
            unix_plan = tuning.checked_plan(sample_plan() | {
                "transport": "unix",
                "unix_path": "/var/run/postgresql/.s.PGSQL.55432",
                "db_cpus": "4-11",
            })
            db = fixture(obs_study, unix_plan, "calibration", 10_000)
            # 默认夹具 cpu_mask_hex="ff" 包含客户端核 0,2，必须拒绝。
            with self.assertRaises(SystemExit):
                tuning.select(obs_study, unix_plan, db)
            # 将数据库实测掩码修正为 4-11（0xff0）后可通过选型。
            with db.open(newline="", encoding="utf-8") as stream:
                db_rows = list(csv.DictReader(stream))
            for r in db_rows:
                r["cpu_mask_hex"] = "ff0"
            csv_file(db, summarize.DB_HEADER, db_rows)
            selected = tuning.select(obs_study, unix_plan, db)
            self.assertEqual(len(selected["selected"]), 2)


if __name__ == "__main__":
    unittest.main()
