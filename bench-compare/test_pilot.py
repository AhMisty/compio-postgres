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
                path.write_text(clocks(500, 2500), encoding="ascii")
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
            self.assertEqual(choice["pilot_evidence_sha256"], pilot.build_info.digest(directory / "pilot-evidence.json"))
            step = point() | dict(phase="read", connections=2, workers=1, round=1)
            formal = dict(phases=["read"], source=plan["source"], method=plan["method"], mode="native", cpus="6,7",
                          seed="17", rounds=2, steps=[step], build=plan["build"], choices={}, overrides={})
            campaign.apply_choices(formal, root, [out])
            self.assertEqual(len(formal["steps"]), 2)
            self.assertFalse(any("sample" in cell for cell in formal["steps"]))
            self.assertEqual(formal["choices"]["read"]["db_conditions_sha256"], "d"*64)

    @unittest.skipUnless(sys.platform.startswith("linux"), "正式 Bash 矩阵需要 Linux")
    def test_actual_formal_schedule(self):
        expected = {"read":24, "group_batch":6, "write":15, "tls":24, "tls_connect":9, "copy_in":10, "copy_out":10, "concurrency":24}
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
Path('/proc/self/comm').write_text('compare-fixture')
if os.sched_getaffinity(0) != {{{cpu}}} or os.environ['CPG_MIN_SAMPLES'] != '0':
    sys.exit(2)
row = {metric_row(2000)!r}
t = time.time_ns() // 1000000
time.sleep(1.2)
row.update(started_unix_ms=t, finished_unix_ms=time.time_ns() // 1000000)
writer = csv.DictWriter(sys.stdout, fieldnames=list(row))
writer.writeheader()
writer.writerow(row)
""", encoding="utf8")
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
            boot.write_text("11111111-1111-1111-1111-111111111111\n", encoding="ascii")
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


if __name__ == "__main__":
    unittest.main()
