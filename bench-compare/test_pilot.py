"""短时调优的顺序、预算、生成物及恢复边界。"""

import csv
import gzip
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import campaign
import pilot
import summarize


def point(mode="tokio", depth=1, k=2):
    return dict(spec=f"{mode}:{depth}", mode=mode, depth=depth, binary="compare-tokio",
                workload="read", concurrency=k)


def settings(mode="tokio"):
    steps = pilot.schedule("read", [point(mode)], (2, 4, 8), (1, 2), "17", 2)
    return dict(steps=steps, rounds=2, connections=[2, 4, 8], workers=[1, 2], phase="read",
                throughput_tolerance=.05, latency_tolerance=.10, min_tail_observations=10,
                db_cpu_threshold=.90, copy_out_rows=200000, copy_in_rows=1000)


def item(s, rate=100, p99=40, p50=10):
    return {"step": s, "sample": {"selection_rate": rate, "quantiles": {"p50_ns": p50, "p99_ns": p99}},
            "database": {"cpu_near_budget_fraction": 0}}


def metric_row(n):
    row = dict.fromkeys(summarize.CSV_HEADER, "0")
    row.update(workload="read", client="tokio", connections="2", workers="1", inflight="1", concurrency="2",
               completed=str(n), latency_samples=str(n), elapsed_ns="1000000000", rate=str(n),
               started_unix_ms="1000", finished_unix_ms="2000", payload_bytes=str(4*n),
               alloc_count="", alloc_bytes="", max_ns="3", mean_ns="1")
    for name, _, _ in summarize.PERCENTILES:
        row[name + "_ns"] = "2"
    return row


def clocks(*anchors):
    data = pilot.clock_probe.HEADER
    for anchor in anchors:
        for i in range(3):
            t = anchor + 3*i
            data += f"{anchor},{t},{t+1},{t+2}\n"
    return data


class PilotTests(unittest.TestCase):
    def test_seeded_balanced_schedule_covers_every_cell_and_preserves_fixed_k(self):
        def order(seed):
            return pilot.schedule("concurrency", [point("tokio-mux", 64, 16), point("pgx-mux", 64, 64)],
                                  (4, 8, 16), (1, 2), seed, 2)
        steps = order("A")
        self.assertEqual(len(steps), 24)
        self.assertNotEqual(steps, order("B"))
        self.assertEqual(steps, order("A"))
        ids = [(s["spec"], s["connections"], s["workers"]) for s in steps]
        self.assertEqual(ids[:12], ids[12:][::-1])
        self.assertEqual(len(set(ids)), 12)
        self.assertEqual([s["index"] for s in steps], list(range(1, 25)))
        self.assertTrue(all(s["concurrency"] == (16 if s["mode"] == "tokio-mux" else 64) for s in steps))
        with self.assertRaises(ValueError):
            pilot.schedule("read", [point(), point()], (4, 8, 16), (1, 2), "2", 2)

    def test_insufficient_tail_population_and_wrong_identity(self):
        step = point() | dict(workers=1, connections=2)
        self.assertEqual(set(pilot.extract(step, settings(), metric_row(999))["quantiles"]), {"p50_ns"})
        self.assertEqual(set(pilot.extract(step, settings(), metric_row(1000))["quantiles"]), {"p50_ns", "p99_ns"})
        self.assertEqual(set(pilot.extract(step, settings(), metric_row(10000))["quantiles"]), set(pilot.TAIL_COUNTS))
        with self.assertRaises(ValueError):
            pilot.extract(step | {"workers": 2}, settings(), metric_row(1000))

    def test_partial_duplicate_and_unstable_grid(self):
        plan = settings()
        rows = [item(s) for s in plan["steps"]]
        with self.assertRaises(ValueError):
            pilot.select_shapes(plan, rows[:-1])
        with self.assertRaises(ValueError):
            pilot.select_shapes(plan, rows + rows[:1])
        for r in rows:
            if r["step"]["connections"] == 8:
                r["sample"]["selection_rate"] = 205 if r["step"]["round"] == 1 else 55
        best, = pilot.select_shapes(plan, rows)
        self.assertEqual((best["connections"], best["workers"]), (2, 1))
        self.assertIsNone(best["io_signals_in_any_round"])

    def test_shared_resolvable_rank_ties_and_independent_db_signal(self):
        plan = settings()
        rows = [item(s, 96 if s["connections"] == 2 else 100, p99=5 if s["connections"] == 4 else 10)
                for s in plan["steps"]]
        for r in rows:
            r["database"]["cpu_near_budget_fraction"] = 1
            r["database"]["pressure"] = [dict(metric="busy_pct", coverage=.8, mean=96)]
        best, = pilot.select_shapes(plan, rows)
        self.assertEqual((best["connections"], best["workers"], best["latency_rank"]), (4, 1, "p99_ns"))
        self.assertTrue(best["cpu_near_budget_in_any_round"])
        self.assertTrue(best["io_signals_in_any_round"])
        del rows[0]["sample"]["quantiles"]["p99_ns"]
        best, = pilot.select_shapes(plan, rows)
        self.assertEqual((best["connections"], best["workers"], best["latency_rank"]), (2, 1, "p50_ns"))

    def test_point_backend_hint_survives_selection_below_server_cpu_budget(self):
        plan = settings()
        rows = [item(s) for s in plan["steps"]]
        times = [i * 200 for i in range(6)]
        db = dict(unix_ms=times, monotonic_ns=[t * 10**6 for t in times], cpu_usec=[1990 * t for t in times])
        for row in rows:
            row["database"] = pilot.db_observation(db, 30, (0, 1000), .92, workload="read",
                                                   connections=row["step"]["connections"], seconds=1)
        selected, = pilot.select_shapes(plan, rows)
        self.assertEqual(selected["connections"], 2)
        self.assertTrue(selected["point_backend_limit_hint"])
        self.assertFalse(selected["cpu_near_budget_in_any_round"])

    def test_one_second_shrunk_window_with_200ms_samples_emits_boolean_backend_hint(self):
        # 200 ms 采样下收缩窗口 (12, 988) 内仅落入 200..800 ms 共 4 个点（span = 0.6s），而 elapsed_ns = 1.003s。
        plan = settings()
        times = [0, 200, 400, 600, 800, 1000]
        elapsed_s = 1_003_000_000 / 1e9
        saturated_db = dict(unix_ms=times, monotonic_ns=[t * 10**6 for t in times], cpu_usec=[1990 * t for t in times])
        saturated_rows = [item(s) for s in plan["steps"]]
        for row in saturated_rows:
            obs = pilot.db_observation(saturated_db, 30, (12, 988), .92, workload="read",
                                       connections=row["step"]["connections"], seconds=elapsed_s)
            self.assertIsNotNone(obs["point_near_connections_fraction"])
            row["database"] = obs
        selected_hi, = pilot.select_shapes(plan, saturated_rows)
        self.assertIs(selected_hi["point_backend_limit_hint"], True)

        idle_db = dict(unix_ms=times, monotonic_ns=[t * 10**6 for t in times], cpu_usec=[200 * t for t in times])
        idle_rows = [item(s) for s in plan["steps"]]
        for row in idle_rows:
            obs = pilot.db_observation(idle_db, 30, (12, 988), .92, workload="read",
                                       connections=row["step"]["connections"], seconds=elapsed_s)
            self.assertEqual(obs["point_near_connections_fraction"], 0.0)
            row["database"] = obs
        selected_lo, = pilot.select_shapes(plan, idle_rows)
        self.assertIs(selected_lo["point_backend_limit_hint"], False)

    def test_sync_copy_workers_are_repeats(self):
        plan = settings("diesel-sync-copy")
        rows = [item(s, 150 if s["workers"] == 2 and s["connections"] == 4 else 100) for s in plan["steps"]]
        best, = pilot.select_shapes(plan, rows)
        self.assertEqual((best["connections"], best["workers"]), (4, 1))

    def test_copy_in_allows_zero_warmup_while_read_requires_positive(self):
        base = dict(root=Path("."), connections="2,4,8", workers="1,2", cpus="0,1", seed="17",
                    seconds=5, warmup=0, rounds=2, copy_batches=1000, copy_warmup_batches=1000,
                    follow_native=None, bin_dir=None, dry_run=True)
        with patch.object(pilot, "discover", return_value=[point("compio", 1, 4)]):
            out = pilot.init(SimpleNamespace(phase="copy_in", **base))
            self.assertEqual(out["phase"], "copy_in")
            with self.assertRaises(ValueError):
                pilot.init(SimpleNamespace(phase="read", **base))

    def test_visible_rows_before_cleanup(self):
        with patch.object(pilot, "sql", side_effect=["1024", ""]) as db:
            self.assertEqual(pilot.verify_copy(16, 64), 1024)
            self.assertIn("TRUNCATE", db.call_args.args[0])
        with patch.object(pilot, "sql", return_value="1023") as db, self.assertRaises(ValueError):
            pilot.verify_copy(16, 64)
        self.assertEqual(db.call_count, 1)

    def test_pinned_window_uses_only_inside_pairs(self):
        db = dict(unix_ms=[0,100,200,300,400], monotonic_ns=[0,100_000_000,200_000_000,300_000_000,400_000_000],
                  cpu_usec=[0,1000,201000,401000,402000])
        result = pilot.db_observation(db, 2, (50,350), .9)
        self.assertEqual(result["mean_cores"], 2)
        self.assertEqual(result["cpu_near_budget_fraction"], 1)
        self.assertEqual(result["intervals"], 2)
        with self.assertRaises(ValueError):
            pilot.db_observation(db, 2, (210,340), .9)

    def test_atomic_reuse_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "signed.json"
            step = settings()["steps"][0]
            data = dict(step=step, plan_sha256="abc", sample={"completed": 100})
            rec = dict(sha256=campaign.digest(data), observation=data)
            pilot.publish(path, rec)
            pilot.publish(path, rec)
            self.assertEqual(pilot.receipt(path, step, "abc"), data)
            with self.assertRaises(ValueError):
                pilot.publish(path, {})
            data["sample"]["completed"] += 1
            path.write_text(json.dumps(rec), encoding="utf-8")
            with self.assertRaises(ValueError):
                pilot.receipt(path, step, "abc")

    def test_incomplete_trial_does_not_leave_a_signed_cell_and_retry_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "read"
            directory.mkdir()
            (directory / "observations").mkdir()
            plan = settings() | dict(kind="parameter_pilot")
            s = plan["steps"][0]
            (directory / s["binary"]).write_bytes(b"fixture")
            checksum = pilot.build_info.digest(directory / s["binary"])
            info = {"binaries": {s["binary"]:checksum}}
            campaign.atomic_json(directory / "build-info.json", info)
            plan["build"] = campaign.digest(info)
            frozen = dict(sha256=campaign.digest(plan), plan=plan)
            campaign.atomic_json(directory / "pilot-plan.json", frozen)
            def clock(path):
                path.write_text(clocks(500, 2500), encoding="utf-8")
            with (patch.object(pilot, "sql"), patch.object(pilot, "database_baseline", return_value=("target", "conditions")),
                  patch.object(pilot.clock_probe, "append_group", side_effect=clock),
                  patch.object(pilot, "observe", side_effect=[ValueError("incomplete"), {"completed":100, "elapsed_ns":10**9,
                               "started_unix_ms":1000, "finished_unix_ms":2000}])):
                with self.assertRaises(ValueError):
                    pilot.trial(directory, 1, directory, "target", "conditions")
                path = directory / "observations/00001.json"
                self.assertFalse(path.exists())
                pilot.trial(directory, 1, directory, "target", "conditions")
                self.assertEqual(pilot.receipt(path, s, frozen["sha256"])["sample"]["selection_rate"], 100)

    def test_phase_selection_consumed_by_formal_builder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "read"
            obs = directory / "observations"
            obs.mkdir(parents=True)
            plan = settings() | dict(warmup=2, copy_batches=10000, copy_warmup_batches=10000, kind="parameter_pilot", cpus="6,7", mode="native", build="b"*64,
                                     source="a"*64, method=pilot.build_info.method_id(), pilot_method=pilot.method())
            digest = campaign.digest(plan)
            campaign.atomic_json(directory / "pilot-plan.json", dict(sha256=digest, plan=plan))
            campaign.atomic_json(directory / "environment.json", {"target":"c"*64, "conditions":"d"*64})
            db = root / "series.csv.gz"
            with gzip.open(db, "wt", newline="", encoding="utf-8") as out:
                writer = csv.DictWriter(out, fieldnames=summarize.DB_HEADER)
                writer.writeheader()
                for t in range(1000, 30100, 100):
                    row = dict.fromkeys(summarize.DB_HEADER, 0)
                    writer.writerow(row | dict(unix_ms=t,monotonic_ns=t*10**6,cpu_usec=t*100,
                                               user_usec=t*60,sys_usec=t*40,cpu_mask_hex="f",cpu_budget_cores=4))
            for s in plan["steps"]:
                t = 1000 + s["index"] * 2000
                sample = item(s)["sample"] | dict(active_rate=100, trial_elapsed_ns=2*10**9, elapsed_ns=10**9,started_unix_ms=t,finished_unix_ms=t+1000)
                observed = dict(plan_sha256=digest, target="c"*64, step=s, sample=sample, clock_csv=clocks(t-100, t+1100))
                campaign.atomic_json(obs / f"{s['index']:05d}.json", dict(sha256=campaign.digest(observed), observation=observed))
            out = directory / "choices.json"
            args = SimpleNamespace(root=root, phase="read", db_csv=db, output=out)
            self.assertEqual(pilot.select(args), pilot.select(args))
            choice = campaign.read_json(out)
            self.assertEqual(choice["choices"][0]["spec"], "tokio:1")
            self.assertEqual(choice["transport"], "tcp")
            self.assertIsNone(choice["db_cpus"])
            self.assertEqual(choice["pilot_method_sha256"], pilot.method())
            self.assertEqual(choice["pilot_evidence_sha256"], pilot.build_info.digest(directory / "pilot-evidence.json"))
            step = point() | dict(phase="read", connections=2, workers=1, round=1)
            formal = dict(phases=["read"], source=plan["source"], method=plan["method"], mode="native", cpus="6,7",
                          seed="17", rounds=2, steps=[step], build=plan["build"], choices={}, overrides={})
            campaign.apply_choices(formal, root, [out])
            self.assertEqual(len(formal["steps"]), 2)
            self.assertFalse(any("sample" in cell for cell in formal["steps"]))
            self.assertEqual(formal["choices"]["read"]["db_conditions_sha256"], "d"*64)
            self.assertEqual(formal["choices"]["read"]["pilot_method_sha256"], pilot.method())

    @unittest.skipUnless(sys.platform.startswith("linux"), "正式 Bash 矩阵需要 Linux")
    def test_actual_formal_schedule(self):
        expected = {"read": 28, "group_batch": 7, "write": 18, "tx_pipeline": 3, "tls": 28, "tls_connect": 10, "copy_in": 9, "copy_out": 9, "concurrency": 32}
        for phase, n in expected.items():
            specs = pilot.discover(phase, "6,7", "17", Path("/tmp/pilot-preview"))
            self.assertEqual(len(specs), n)
            steps = pilot.schedule(phase, specs, pilot.MENU[phase], (1, 2), "17", 2)
            self.assertEqual(len(steps), n * 12)

    @unittest.skipUnless(sys.platform.startswith("linux"), "亲和性实时核验需要 Linux /proc")
    def test_observe_uses_pinned_process_and_live_monitor(self):
        available = os.sched_getaffinity(0)
        if len(available) < 2:
            self.skipTest("需另一个观测核")
        cpu = min(available)
        plan = settings() | dict(cpus=str(cpu), seconds=1, warmup=1, write_rows=200000)
        step = point() | dict(connections=2, workers=1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / step["binary"]
            script.write_text(f"""#!{sys.executable}
import csv, os, sys, time
from pathlib import Path
Path('/proc/self/comm').write_text('compare-fixture', encoding='utf-8')
if os.sched_getaffinity(0) != {{{cpu}}} or os.environ['CPG_MIN_SAMPLES'] != '0':
    sys.exit(2)
row = {metric_row(2000)!r}
t = time.time_ns() // 1000000
time.sleep(1.2)
row.update(started_unix_ms=t, finished_unix_ms=time.time_ns() // 1000000)
writer = csv.DictWriter(sys.stdout, fieldnames=list(row))
writer.writeheader()
writer.writerow(row)
""", encoding="utf-8")
            script.chmod(0o700)
            try:
                os.sched_setaffinity(0, {max(available)})
                with patch.dict(os.environ, CPG_INTERFACE="lo", CLIENT_CPUS=str(cpu)):
                    record = pilot.observe(step, plan, root, root)
                self.assertGreater(record["client_observed_s"], .1)
                self.assertEqual(record["completed"], 2000)
            finally:
                os.sched_setaffinity(0, available)


    def test_unix_socket_run_validates_single_arg_and_port_consistency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "read"
            (directory / "observations").mkdir(parents=True)
            plan = dict(
                kind="parameter_pilot",
                phase="read",
                mode="native",
                cpus="0,16",
                steps=[],
                source=pilot.build_info.source_id(),
                method=pilot.build_info.method_id(),
                pilot_method=pilot.method(),
                build="b" * 64,
            )
            campaign.atomic_json(directory / "pilot-plan.json", dict(sha256=campaign.digest(plan), plan=plan))
            boot = root / "boot_id"
            boot.write_text("11111111-1111-1111-1111-111111111111\n", encoding="utf-8")
            args = SimpleNamespace(root=root, phase="read", bin_dir=root, work_root=root / "work")
            base_env = {
                "CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432",
                "CPG_USER": "cpg",
                "CPG_PASSWORD": "secret",
                "CPG_DB_CPUS": "2-15,18-31",
            }
            orig_digest = pilot.build_info.digest

            def fake_digest(path):
                return orig_digest(boot if str(path).endswith("boot_id") else path)

            with (
                patch.object(pilot.campaign, "snapshot", return_value="b" * 64),
                patch.object(pilot.os, "sched_getaffinity", return_value=set(range(32)), create=True),
                patch.object(pilot.os, "sched_setaffinity", create=True),
                patch.object(pilot.os, "sysconf", return_value=100, create=True),
                patch.object(pilot.topology, "validate_unix_socket", return_value=("/var/run/postgresql", 55432)) as check_sock,
                patch.object(pilot.topology, "same_host_plan", return_value=("0,16", 1)),
                patch.object(pilot, "database_baseline", return_value=("c" * 64, "d" * 64)),
                patch.object(pilot.build_info, "digest", side_effect=fake_digest),
            ):
                with patch.dict(os.environ, base_env, clear=True):
                    summary = pilot.run(args)
                    self.assertEqual(summary, {"phase": "read", "units": 0})
                    check_sock.assert_called_once_with("/var/run/postgresql/.s.PGSQL.55432")
                    self.assertEqual(os.environ["CPG_PORT"], "55432")
                    self.assertEqual(os.environ["CPG_INTERFACE"], "unix")
                    frozen_env = campaign.read_json(directory / "environment.json")
                    self.assertEqual(frozen_env["transport"], "unix")
                    self.assertEqual(frozen_env["unix_path"], "/var/run/postgresql/.s.PGSQL.55432")
                    self.assertEqual(frozen_env["db_cpus"], "2-15,18-31")
                with patch.dict(os.environ, base_env | {"CPG_PORT": "5432"}, clear=True):
                    with self.assertRaisesRegex(ValueError, "CPG_PORT"):
                        pilot.run(args)
                tls_dir = root / "tls"
                tls_dir.mkdir()
                tls_plan = plan | {"phase": "tls"}
                campaign.atomic_json(tls_dir / "pilot-plan.json", dict(sha256=campaign.digest(tls_plan), plan=tls_plan))
                with patch.dict(os.environ, base_env, clear=True):
                    with self.assertRaisesRegex(ValueError, "TLS"):
                        pilot.run(SimpleNamespace(root=root, phase="tls", bin_dir=root, work_root=root / "work"))

    def test_cli_defaults_unix_init_and_frozen_select_affinity(self):
        captured = {}
        with patch.object(pilot, "init", side_effect=lambda a: (captured.update(args=a), {"ok": True})[1]), \
             patch("builtins.print"):
            pilot.main(["init", "pilot-root", "--phase", "read", "--cpus", "0,1", "--dry-run"])
        parsed = captured["args"]
        self.assertEqual((parsed.seconds, parsed.warmup, parsed.copy_batches, parsed.copy_warmup_batches),
                         (1, 1, 10000, 10000))
        with patch.object(pilot, "init", side_effect=lambda a: (captured.update(args=a), {"ok": True})[1]), \
             patch("builtins.print"):
            pilot.main(["init", "pilot-root", "--phase", "read", "--cpus", "0,1", "--seconds", "2", "--dry-run"])
        self.assertEqual(captured["args"].seconds, 2)

        # 验证 --follow-native 正反例：合法 format=2 native 选择冻结相同 (C, W) 形态并进入单候选选型，错配项全部拒绝。
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            native_choice_path = root / "native-choices.json"
            valid_choice = dict(
                format=2,
                phase="write",
                mode="native",
                cpus="0,16",
                source_sha256=pilot.build_info.source_id(),
                method_sha256=pilot.build_info.method_id(),
                pilot_method_sha256=pilot.method(),
                pilot_plan_sha256="1" * 64,
                pilot_evidence_sha256="2" * 64,
                db_observation_target="3" * 64,
                db_conditions_sha256="4" * 64,
                build_sha256="5" * 64,
                workload_settings={"WRITE_ROWS": 200_000},
                choices=[
                    dict(spec="compio:1", connections=32, workers=2),
                    dict(spec="tokio:1", connections=16, workers=1),
                ],
            )
            native_choice_path.write_text(json.dumps(valid_choice), encoding="utf-8")
            follow_base = dict(
                root=root / "alloc-pilot", connections=None, workers="1,2", cpus="0,16", seed="17",
                seconds=1, warmup=1, rounds=2, copy_batches=10000, copy_warmup_batches=10000,
                follow_native=native_choice_path, bin_dir=root / "bins", dry_run=False,
            )
            discovered = [
                dict(spec="compio:1", mode="compio", depth=1, binary="compare-compio", workload="write", concurrency=16),
                dict(spec="tokio:1", mode="tokio", depth=1, binary="compare-tokio", workload="write", concurrency=16),
            ]
            with patch.object(pilot, "discover", return_value=discovered), \
                 patch.object(pilot.campaign, "snapshot", return_value="6" * 64):
                init_out = pilot.init(SimpleNamespace(phase="write", **follow_base))
            self.assertEqual(init_out["units"], 4)
            alloc_plan, _ = pilot.load_plan(root / "alloc-pilot" / "write")
            self.assertEqual(alloc_plan["mode"], "allocations")
            self.assertEqual(alloc_plan["native_choice_sha256"], pilot.build_info.digest(native_choice_path))
            self.assertEqual(alloc_plan["native_conditions"], ["3" * 64, "4" * 64])
            shapes_in_plan = {(s["spec"], s["connections"], s["workers"], s["concurrency"]) for s in alloc_plan["steps"]}
            self.assertEqual(shapes_in_plan, {("compio:1", 32, 2, 32), ("tokio:1", 16, 1, 16)})
            selected_alloc = pilot.select_shapes(alloc_plan, [item(s) for s in alloc_plan["steps"]])
            self.assertEqual(
                [(c["spec"], c["connections"], c["workers"]) for c in selected_alloc],
                [("compio:1", 32, 2), ("tokio:1", 16, 1)],
            )

            for bad_patch in (
                {"mode": "allocations"},
                {"phase": "read"},
                {"cpus": "2,18"},
                {"pilot_method_sha256": "9" * 64},
                {"choices": valid_choice["choices"][:1]},
                {"workload_settings": {"WRITE_ROWS": 100_000}},
            ):
                with self.subTest(bad_patch=bad_patch):
                    native_choice_path.write_text(json.dumps(valid_choice | bad_patch), encoding="utf-8")
                    with patch.object(pilot, "discover", return_value=discovered):
                        with self.assertRaises(ValueError):
                            pilot.init(SimpleNamespace(phase="write", **(follow_base | {"dry_run": True})))

            # --follow-native 强制核对 transport 与同机 CPG_DB_CPUS 赛道绑定。
            native_choice_path.write_text(
                json.dumps(valid_choice | {"transport": "unix", "db_cpus": "2-15,18-31"}), encoding="utf-8"
            )
            with patch.object(pilot, "discover", return_value=discovered):
                with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(ValueError, "传输赛道"):
                    pilot.init(SimpleNamespace(phase="write", **(follow_base | {"dry_run": True})))
                with patch.dict(os.environ, {
                    "CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432",
                    "CPG_DB_CPUS": "2-15,18-29",
                }, clear=True), self.assertRaisesRegex(ValueError, "CPG_DB_CPUS"):
                    pilot.init(SimpleNamespace(phase="write", **(follow_base | {"dry_run": True})))
                # 等价 CPU 集合表示（展开列表 vs 区间）允许通过。
                expanded_cpus = ",".join(str(c) for c in [*range(2, 16), *range(18, 32)])
                with patch.dict(os.environ, {
                    "CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432",
                    "CPG_DB_CPUS": expanded_cpus,
                }, clear=True):
                    unix_follow = pilot.init(SimpleNamespace(phase="write", **(follow_base | {"dry_run": True})))
                    self.assertEqual(unix_follow["units"], 4)
            native_choice_path.write_text(
                json.dumps(valid_choice | {"transport": "tcp", "db_cpus": None}), encoding="utf-8"
            )
            with patch.object(pilot, "discover", return_value=discovered), \
                 patch.dict(os.environ, {
                     "CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432",
                     "CPG_DB_CPUS": "2-15,18-31",
                 }, clear=True), self.assertRaisesRegex(ValueError, "传输赛道"):
                pilot.init(SimpleNamespace(phase="write", **(follow_base | {"dry_run": True})))

        base = dict(root=Path("."), connections="2,4,8", workers="1,2", cpus="0,16", seed="17",
                    seconds=2, warmup=1, rounds=2, copy_batches=10000, copy_warmup_batches=10000,
                    follow_native=None, bin_dir=None, dry_run=True)
        with patch.object(pilot, "discover", return_value=[point("compio", 1, 4)]):
            with patch.dict(os.environ, {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": "2-15,18-31"}, clear=True):
                self.assertEqual(pilot.init(SimpleNamespace(phase="read", **base))["phase"], "read")
                for bad_phase in ("tls", "tls_connect"):
                    with self.assertRaisesRegex(ValueError, "TLS"):
                        pilot.init(SimpleNamespace(phase=bad_phase, **base))
            for bad_db in ("", "0,2-15", "2,18"):
                with patch.dict(os.environ, {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": bad_db}, clear=True):
                    with self.assertRaises(ValueError):
                        pilot.init(SimpleNamespace(phase="read", **base))

        # select() 必须从冻结的 environment.json 读取 db_cpus 强制校验数据库亲和集，即使调用环境未导出 CPG_UNIX_PATH。
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "read"
            obs = directory / "observations"
            obs.mkdir(parents=True)
            plan = settings() | dict(warmup=1, copy_batches=10000, copy_warmup_batches=10000, kind="parameter_pilot",
                                     cpus="0,2", mode="native", build="b" * 64, source="a" * 64,
                                     method=pilot.build_info.method_id(), pilot_method=pilot.method())
            digest = campaign.digest(plan)
            campaign.atomic_json(directory / "pilot-plan.json", dict(sha256=digest, plan=plan))
            campaign.atomic_json(directory / "environment.json", dict(
                target="c" * 64, conditions="d" * 64, transport="unix",
                unix_path="/var/run/postgresql/.s.PGSQL.55432", db_cpus="4-11",
                stage_reset_seconds=1.25,
            ))
            for s in plan["steps"]:
                t = 1000 + s["index"] * 2000
                sample = item(s)["sample"] | dict(active_rate=100, trial_elapsed_ns=2 * 10**9,
                                                  elapsed_ns=10**9, started_unix_ms=t, finished_unix_ms=t + 1000)
                observed = dict(plan_sha256=digest, target="c" * 64, step=s, sample=sample,
                                clock_csv=clocks(t - 100, t + 1100))
                campaign.atomic_json(obs / f"{s['index']:05d}.json", dict(sha256=campaign.digest(observed), observation=observed))
            bad_db = root / "bad-db.csv"
            good_db = root / "good-db.csv"
            for db_path, mask in ((bad_db, "ff"), (good_db, "ff0")):
                with db_path.open("w", newline="", encoding="utf-8") as out:
                    writer = csv.DictWriter(out, fieldnames=summarize.DB_HEADER)
                    writer.writeheader()
                    for t in range(1000, 30100, 100):
                        row = dict.fromkeys(summarize.DB_HEADER, 0)
                        writer.writerow(row | dict(unix_ms=t, monotonic_ns=t * 10**6, cpu_usec=t * 100,
                                                   user_usec=t * 60, sys_usec=t * 40, cpu_mask_hex=mask, cpu_budget_cores=4))
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(SystemExit):
                    pilot.select(SimpleNamespace(root=root, phase="read", db_csv=bad_db, output=directory / "bad-choices.json"))
                ok = pilot.select(SimpleNamespace(root=root, phase="read", db_csv=good_db, output=directory / "choices.json"))
                self.assertEqual(ok["configurations"], 1)
                unix_choice = campaign.read_json(directory / "choices.json")
                self.assertEqual(unix_choice["transport"], "unix")
                self.assertEqual(unix_choice["db_cpus"], "4-11")
                # 只读阶段 setup_seconds 包含 trial 准备时长 1.0s 与阶段级建表+检查点耗时 1.25s。
                self.assertAlmostEqual(unix_choice["choices"][0]["timing"]["setup_seconds"], 2.25)

    def test_read_only_phase_initializes_once_while_mutating_workloads_reset_per_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) read 阶段在 run() 中只预建一次 cpg_bench_read 并收尾一次，已全部完成续跑时零 SQL 重建。
            read_dir = root / "read"
            (read_dir / "observations").mkdir(parents=True)
            two_steps = settings()["steps"][:2]
            read_plan = dict(
                kind="parameter_pilot", phase="read", mode="native", cpus="0,16", steps=two_steps,
                source=pilot.build_info.source_id(), method=pilot.build_info.method_id(),
                pilot_method=pilot.method(), build="b" * 64,
            )
            read_digest = campaign.digest(read_plan)
            campaign.atomic_json(read_dir / "pilot-plan.json", dict(sha256=read_digest, plan=read_plan))
            boot = root / "boot_id"
            boot.write_text("11111111-1111-1111-1111-111111111111\n", encoding="utf-8")
            orig_digest = pilot.build_info.digest

            def fake_digest(path):
                return orig_digest(boot if str(path).endswith("boot_id") else path)

            def fake_child(cmd, *_):
                idx = int(cmd[5])
                step = two_steps[idx - 1]
                obs = dict(plan_sha256=read_digest, target="c" * 64, step=step, sample={"completed": 100}, clock_csv="")
                campaign.atomic_json(read_dir / "observations" / f"{idx:05d}.json",
                                     dict(sha256=campaign.digest(obs), observation=obs))
                return 0, "exited"

            env = {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_USER": "cpg",
                   "CPG_PASSWORD": "secret", "CPG_DB_CPUS": "2-15,18-31"}
            args = SimpleNamespace(root=root, phase="read", bin_dir=root, work_root=root / "work")
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(pilot.campaign, "snapshot", return_value="b" * 64),
                patch.object(pilot.os, "sched_getaffinity", return_value=set(range(32)), create=True),
                patch.object(pilot.os, "sched_setaffinity", create=True),
                patch.object(pilot.os, "sysconf", return_value=100, create=True),
                patch.object(pilot.topology, "validate_unix_socket", return_value=("/var/run/postgresql", 55432)),
                patch.object(pilot.topology, "same_host_plan", return_value=("0,16", 1)),
                patch.object(pilot, "database_baseline", return_value=("c" * 64, "d" * 64)),
                patch.object(pilot.build_info, "digest", side_effect=fake_digest),
                patch.object(pilot.campaign_process, "run", side_effect=fake_child),
                patch.object(pilot, "reset_read_table") as init_read,
                patch.object(pilot, "cleanup_tables") as clean_read,
            ):
                pilot.run(args)
                self.assertEqual(init_read.call_count, 1)
                self.assertEqual(clean_read.call_count, 1)
                # 全部单元已有回执后再次运行，不得再次重建或清理。
                pilot.run(args)
                self.assertEqual(init_read.call_count, 1)
                self.assertEqual(clean_read.call_count, 1)

            # copy_out 阶段同样属于只读阶段，在 run() 中一次性调用 reset_copy_out_table(plan["copy_out_rows"]) 并记录 stage_reset_seconds。
            cout_dir = root / "copy_out"
            (cout_dir / "observations").mkdir(parents=True)
            cout_steps = [s | {"workload": "copy_out"} for s in two_steps]
            cout_plan = read_plan | {"phase": "copy_out", "copy_out_rows": 123_456, "steps": cout_steps}
            cout_digest = campaign.digest(cout_plan)
            campaign.atomic_json(cout_dir / "pilot-plan.json", dict(sha256=cout_digest, plan=cout_plan))

            def fake_cout_child(cmd, *_):
                idx = int(cmd[5])
                step = cout_steps[idx - 1]
                obs = dict(plan_sha256=cout_digest, target="c" * 64, step=step, sample={"completed": 123_456}, clock_csv="")
                campaign.atomic_json(cout_dir / "observations" / f"{idx:05d}.json",
                                     dict(sha256=campaign.digest(obs), observation=obs))
                return 0, "exited"

            cout_args = SimpleNamespace(root=root, phase="copy_out", bin_dir=root, work_root=root / "work")
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(pilot.campaign, "snapshot", return_value="b" * 64),
                patch.object(pilot.os, "sched_getaffinity", return_value=set(range(32)), create=True),
                patch.object(pilot.os, "sched_setaffinity", create=True),
                patch.object(pilot.os, "sysconf", return_value=100, create=True),
                patch.object(pilot.topology, "validate_unix_socket", return_value=("/var/run/postgresql", 55432)),
                patch.object(pilot.topology, "same_host_plan", return_value=("0,16", 1)),
                patch.object(pilot, "database_baseline", return_value=("c" * 64, "d" * 64)),
                patch.object(pilot.build_info, "digest", side_effect=fake_digest),
                patch.object(pilot.campaign_process, "run", side_effect=fake_cout_child),
                patch.object(pilot.time, "monotonic_ns", side_effect=[1_000_000_000, 2_500_000_000]),
                patch.object(pilot, "reset_copy_out_table") as init_cout,
                patch.object(pilot, "cleanup_tables") as clean_cout,
            ):
                pilot.run(cout_args)
                init_cout.assert_called_once_with(123_456)
                self.assertEqual(clean_cout.call_count, 1)
                saved_cout_env = campaign.read_json(cout_dir / "environment.json")
                self.assertAlmostEqual(saved_cout_env["stage_reset_seconds"], 1.5)

            # 2) trial() 在只读阶段（含 copy_out）不重建表，在 tx_pipeline（写负载）阶段严格逐次 reset + cleanup。
            for phase_name, wl, expect_reset in (("read", "read", 0), ("copy_out", "copy_out", 0), ("tx_pipeline", "write", 1)):
                p_dir = root / "trials" / phase_name
                (p_dir / "observations").mkdir(parents=True)
                step = dict(index=1, round=1, spec="compio:1", mode="compio", depth=1,
                            connections=2, workers=1, concurrency=2, workload=wl, binary="compare-compio")
                (p_dir / "compare-compio").write_bytes(b"fixture")
                bin_hash = pilot.build_info.digest(p_dir / "compare-compio")
                info = {"binaries": {"compare-compio": bin_hash}}
                campaign.atomic_json(p_dir / "build-info.json", info)
                t_plan = settings() | dict(kind="parameter_pilot", phase=phase_name, steps=[step],
                                           write_rows=200000, build=campaign.digest(info))
                campaign.atomic_json(p_dir / "pilot-plan.json", dict(sha256=campaign.digest(t_plan), plan=t_plan))
                with (
                    patch.object(pilot, "database_baseline", return_value=("target", "conditions")),
                    patch.object(pilot.clock_probe, "append_group", side_effect=lambda c: c.write_text(clocks(500, 2500), encoding="utf-8")),
                    patch.object(pilot, "observe", return_value={"completed": 100, "elapsed_ns": 10**9,
                                                                 "started_unix_ms": 1000, "finished_unix_ms": 2000}),
                    patch.object(pilot, "reset") as reset_fn,
                    patch.object(pilot, "cleanup_tables") as cleanup_fn,
                ):
                    pilot.trial(p_dir, 1, p_dir, "target", "conditions")
                    self.assertEqual(reset_fn.call_count, expect_reset)
                    self.assertEqual(cleanup_fn.call_count, expect_reset)


if __name__ == "__main__":
    unittest.main()
