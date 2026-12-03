"""验证独立正式单元的预约、完整封存、恢复与跨轮汇总。"""

import csv
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import campaign
from test_tuning import fixture, sample_plan


class CampaignTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.catalog = self.root / "catalog"
        self.work = self.root / "work"
        self.store = self.root / "store"
        self.template = sample_plan() | dict(configs=["compio:1"], connections=[2], workers=[1], rounds=1)
        import tuning
        self.seed = tuning.parameters(self.template, "calibration", 2, 1)["ORDER_SEED"]
        self.fixtures = []
        for i in range(4):
            case = self.root / f"fixture-{i}"
            case.mkdir()
            db = fixture(case, self.template, "calibration", 10000 * (i + 1))
            self.fixtures.append((case / "calibration" / "c2-w1", db))
        first, _ = self.fixtures[0]
        self.catalog.mkdir()
        for name in ("accepted", "attempts"):
            (self.catalog / name).mkdir()
        steps = [dict(index=i + 1, round=i + 1, spec="compio:1", phase="read", workload="read", mode="compio",
                    connections=2, workers=1, concurrency=2, depth=1, warmup=1, seconds=1, minimum=100_000_000)
               for i in range(4)]
        self.plan = dict(format=1, campaign="a" * 32, created_ms=1, source="1" * 64, method="2" * 64, mode="native",
                       build=campaign.digest(campaign.read_json(first / "build-info.json")), seed=self.seed,
                       rounds=4, phases=["read"], cpus="0,2", steps=steps, overrides={}, require_paired=False)
        self.identity = campaign.digest(self.plan)
        campaign.atomic_json(self.catalog / "plan.json", dict(plan=self.plan, sha256=self.identity))
        version = patch("campaign.check_version")
        version.start()
        self.addCleanup(version.stop)

    def cli(self, *args):
        return campaign.main([str(a) for a in args])

    def stage(self, i):
        source, db = self.fixtures[i]
        with patch("campaign.now", return_value=10000 * (i + 1) - 1):
            ticket = self.cli("prepare", self.catalog, "--work-root", self.work)
        path = Path(ticket["path"])
        shutil.copytree(source, path / "run")
        campaign.atomic_json(path / "started.json", {"ticket": ticket["id"], "start_ms": 10000 * (i + 1)})
        return ticket, db

    def seal(self, ticket, db, root=None):
        return self.cli("seal", root or self.catalog, "--ticket", ticket["id"], "--store", self.store, "--db-csv", db)

    def test_resume_catalog_from_moved_packages_and_assemble_actual_rounds(self):
        for i in range(4):
            ticket, db = self.stage(i)
            answer = self.seal(ticket, db)
            self.assertEqual(answer["status"], "sealed")
            self.assertEqual(self.seal(ticket, db)["status"], "already_sealed")
        destination = self.root / "other-store"
        shutil.copytree(self.store, destination)
        extra = self.root / "second-volume"
        (extra / self.plan["campaign"]).mkdir(parents=True)
        for archive in sorted((destination / self.plan["campaign"]).glob("*.tar.gz"))[2:]:
            archive.rename(extra / self.plan["campaign"] / archive.name)
        restored = self.root / "restored-catalog"
        tip = self.cli("status", self.catalog)["last_receipt_sha256"]
        with self.assertRaisesRegex(ValueError, "尾部归档"):
            self.cli("rebuild", restored, "--store", destination, "--campaign-id", self.plan["campaign"],
                     "--plan-sha256", self.identity, "--last-receipt-sha256", tip)
        self.cli("rebuild", restored, "--store", destination, "--also-store", extra, "--campaign-id", self.plan["campaign"],
                 "--plan-sha256", self.identity, "--last-receipt-sha256", tip)
        self.assertTrue(self.cli("status", restored)["complete"])
        self.assertEqual(self.cli("verify", restored, "--store", destination, "--also-store", extra)["units"], 4)
        result = self.root / "summary"
        self.cli("assemble", restored, "--phase", "read", "--store", destination, "--also-store", extra, "--output", result)
        with (result / "execution-order.csv").open() as f:
            self.assertEqual([r["round"] for r in csv.DictReader(f)], ["1", "2", "3", "4"])
        with (result / "summary-read.csv").open() as f:
            row, = csv.DictReader(f)
        self.assertEqual((row["rounds"], row["samples"]), ("4", "100000000"))
        raw = self.root / "restored-unit"
        self.cli("restore", restored, "--store", destination, "--index", 2, "--output", raw)
        self.assertTrue((raw / "run" / "run-read.txt").is_file())
        self.assertTrue((raw / "resources" / "db.csv").is_file())
        self.assertFalse((raw / "run" / "tuning-cell.json").exists())

    def test_resumes_after_bundle_publication_without_a_second_measurement(self):
        ticket, db = self.stage(0)
        with patch("campaign.publish", side_effect=OSError("simulated stop")):
            with self.assertRaises(OSError):
                self.seal(ticket, db)
        self.assertEqual(self.cli("status", self.catalog)["accepted"], 0)
        with self.assertRaisesRegex(ValueError, "已有包"):
            self.cli("prepare", self.catalog, "--work-root", self.work, "--retry")
        recovered = self.cli("seal", self.catalog, "--ticket", ticket["id"], "--store", self.store)
        self.assertEqual(recovered["status"], "sealed")
        self.assertEqual(self.cli("status", self.catalog)["accepted"], 1)

    def test_resource_problem_does_not_authorize_repeating_successful_business(self):
        ticket, db = self.stage(0)
        with self.assertRaises((OSError, ValueError)):
            self.seal(ticket, db.with_name("absent.csv"))
        with self.assertRaisesRegex(ValueError, "业务测量已完成"):
            self.cli("prepare", self.catalog, "--work-root", self.work, "--retry")
        self.cli("retire", self.catalog, "--ticket", ticket["id"], "--reason", "resource_missing")
        with self.assertRaisesRegex(ValueError, "已显式退役"):
            self.seal(ticket, db)
        fresh = self.cli("prepare", self.catalog, "--work-root", self.work, "--retry")
        self.assertNotEqual(fresh["id"], ticket["id"])
        failure = campaign.read_json(self.catalog / "attempts" / (ticket["id"] + ".outcome.json"))
        self.assertEqual((failure["status"], failure["reason"]), ("retired", "resource_missing"))

    def test_retry_uses_new_directory_and_cannot_admit_stale_rows_or_a_wrong_target(self):
        ticket, db = self.stage(0)
        path = Path(ticket["path"])
        original = campaign.read_json(path / "started.json")
        campaign.atomic_json(path / "started.json", original | dict(start_ms=999999), True)
        with self.assertRaisesRegex(ValueError, "执行窗口"):
            self.seal(ticket, db)
        with patch("campaign.now", return_value=9999):
            fresh = self.cli("prepare", self.catalog, "--work-root", self.work, "--retry")
        self.assertNotEqual(fresh["path"], ticket["path"])
        self.assertEqual(fresh["retry_of"], ticket["id"])
        self.assertTrue((path / "run").is_dir())
        new_path = Path(fresh["path"])
        shutil.copytree(self.fixtures[0][0], new_path / "run")
        campaign.atomic_json(new_path / "started.json", dict(ticket=fresh["id"], start_ms=10000))
        with self.assertRaisesRegex(ValueError, "匹配"):
            self.seal(ticket, db)
        self.seal(fresh, db)
        second, db = self.stage(1)
        manifest = Path(second["path"]) / "run" / "run-read.txt"
        manifest.write_text(manifest.read_text(encoding="utf8").replace("a" * 64, "b" * 64), encoding="utf8")
        with self.assertRaisesRegex(ValueError, "数据库"):
            self.seal(second, db)
        self.assertEqual(self.cli("status", self.catalog)["accepted"], 1)

    def test_wrong_build_tampering_and_noncontiguous_vault_rejected(self):
        ticket, db = self.stage(0)
        source = Path(ticket["path"]) / "run" / "build-info.json"
        original = source.read_bytes()
        obj = json.loads(original)
        source.write_text(json.dumps(obj | dict(flags_sha256="9" * 64)))
        with self.assertRaisesRegex(ValueError, "其他构建"):
            self.seal(ticket, db)
        source.write_bytes(original)
        result = self.seal(ticket, db)
        second, db = self.stage(1)
        self.seal(second, db)
        Path(result["archive"]).unlink()
        with self.assertRaisesRegex(ValueError, "缺失"):
            self.cli("rebuild", self.root / "reject", "--store", self.store, "--campaign-id", self.plan["campaign"],
                     "--plan-sha256", self.identity, "--last-receipt-sha256", self.cli("status", self.catalog)["last_receipt_sha256"])
        self.assertFalse((self.root / "reject").exists())

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "实际冻结运行器使用 Bash")
    def test_frozen_runner_supplies_counterbalanced_grid(self):
        with patch.dict(os.environ, {"READ_CONFIGS": "compio:1,tokio:1"}, clear=False):
            result = self.cli("init", self.root / "preview", "--mode", "native", "--phases", "read",
                            "--cpus", "0,2", "--dry-run")
        self.assertEqual(result["by_phase"], {"read": 4})
        self.assertFalse((self.root / "preview").exists())

    def test_per_client_choices_freeze_shapes_and_keep_each_pair_counterbalanced(self):
        base = self.plan["steps"][0]
        plan = self.plan | {"choices": {}, "steps": [base | {"round": r, "spec": name+":1", "mode": name}
                                                     for r in range(1,5) for name in ("compio","tokio")]}
        chosen = dict(format=1, phase="read", source_sha256=plan["source"], method_sha256=plan["method"],
                      pilot_plan_sha256="e"*64, choices=[
                          {"spec":"compio:1","connections":4,"workers":2},
                          {"spec":"tokio:1","connections":8,"workers":1},
                      ])
        choice_path = self.root / "choices.json"
        choice_path.write_text(json.dumps(chosen))
        with patch("campaign.dry_schedule") as check:
            campaign.apply_choices(plan, self.root, [choice_path])
        self.assertEqual(check.call_count,2)
        for i in (0,4):
            names=[s["spec"] for s in plan["steps"][i:i+4]]
            self.assertEqual(names[:2],names[2:][::-1])
        self.assertEqual([(s["mode"],s["connections"],s["workers"],s["concurrency"])
                          for s in sorted(plan["steps"][:2],key=lambda s:s["mode"])],
                         [("compio",4,2,4),("tokio",8,1,8)])
        self.assertEqual(plan["choices"]["read"]["file_sha256"],campaign.build_info.digest(choice_path))
        for bad in (chosen | dict(method_sha256="7"*64), chosen | dict(cpus="1,3"), chosen | dict(build_sha256="2"*64),
                    chosen | dict(choices=chosen["choices"][:1]),
                    chosen | dict(choices=chosen["choices"]*2)):
            before=campaign.digest(plan)
            choice_path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                campaign.apply_choices(plan,self.root,[choice_path])
            self.assertEqual(campaign.digest(plan),before)

    def test_copy_selection_preserves_batch_size_and_detects_an_explicit_mismatch(self):
        step = self.plan["steps"][0] | {"phase": "copy_in", "workload": "copy_in"}
        plan = self.plan | {"phases": ["copy_in"], "steps": [step], "choices": {}}
        choice = dict(format=2, phase="copy_in", source_sha256=plan["source"], method_sha256=plan["method"],
                      pilot_plan_sha256="1"*64, pilot_evidence_sha256="2"*64, db_observation_target="3"*64,
                      db_conditions_sha256="4"*64, cpus=plan["cpus"], mode="native", build_sha256=plan["build"],
                      workload_settings={"COPY_IN_ROWS": 2000}, choices=[dict(spec="compio:1", connections=2, workers=1)])
        path = self.root / "choices.json"
        path.write_text(json.dumps(choice))
        with self.assertRaisesRegex(ValueError, "COPY_IN_ROWS"):
            campaign.apply_choices(plan | {"overrides": {"COPY_IN_ROWS":"1000"}}, self.root, [path])
        campaign.apply_choices(plan, self.root, [path])
        self.assertEqual(plan["overrides"], {"COPY_IN_ROWS": "2000"})
        self.assertEqual(plan["steps"][0]["minimum"], 100_000_000)
        alloc_plan = self.plan | {"mode": "allocations", "phases": ["copy_in"], "steps": [step], "choices": {}}
        campaign.apply_choices(alloc_plan, self.root, [path])
        self.assertEqual(alloc_plan["steps"][0]["minimum"], 100_000_000)

    def test_soft_target_preserves_retries_and_hard_deadline_keeps_first_clock(self):
        for hard in (False, True):
            catalog = self.root / str(hard)
            work = self.root / (str(hard) + "-work")
            plan = self.plan | {"budget": {"minutes": 1, "hard_deadline": hard}}
            campaign.publish_plan(catalog, plan)
            with patch("campaign.now", return_value=1000):
                first = self.cli("prepare", catalog, "--work-root", work)
            with patch("campaign.now", return_value=62000):
                state = self.cli("status", catalog)
                self.assertTrue(state["budget_over_target"])
                self.assertEqual(state["budget_target_ms"], 61000)
                if hard:
                    with self.assertRaisesRegex(ValueError, "预算已用尽"):
                        self.cli("prepare", catalog, "--work-root", work, "--retry")
                else:
                    second = self.cli("prepare", catalog, "--work-root", work, "--retry")
                    self.assertEqual(second["budget_start_ms"], first["budget_start_ms"])
                    self.assertEqual(second["retry_of"], first["id"])

    def test_budget_uses_mode_specific_rates_and_shared_quotas(self):
        steps = [self.plan["steps"][0] | {"spec": mode+":1", "mode": mode, "round": n, "phase": "read"}
                 for n in (1, 2) for mode in ("compio", "tokio")]
        plan = self.plan | {"steps": steps, "phases": ["read"]}
        timing = {"active_rate": 2000, "unit_rate": 2000, "setup_seconds": 4, "warmup": 1}
        file = self.root / "selected.json"
        data = dict(mode="native", phase="read", choices=[
            dict(spec=mode+":1", timing=timing | dict(active_rate=rate, unit_rate=rate))
            for mode, rate in (("compio", 2000), ("tokio", 1000))])
        file.write_text(json.dumps(data))
        result = campaign.budget_steps(plan, [file], 2, 20)
        self.assertEqual(len({s["minimum"] for s in steps}), 1)
        self.assertGreater(steps[0]["minimum"], campaign.summarize.MIN_SAMPLES)
        self.assertAlmostEqual(result["estimated_seconds"], 96, delta=.1)
        with self.assertRaises(ValueError):
            campaign.budget_steps(plan, [file], 1, 95)
        with self.assertRaises(ValueError):
            campaign.budget_steps(plan | {"mode": "allocations"}, [file], 2, 20)

    def test_min_samples_auto_override_is_accepted_and_matches_unit_evidence(self):
        ticket, _ = self.stage(0)
        plan = self.plan | {"overrides": {"MIN_SAMPLES": "auto"}}
        row, params = campaign.unit_evidence(Path(ticket["path"]), plan, plan["steps"][0], ticket)
        self.assertEqual(row["client"], "compio")
        self.assertEqual(params["MIN_SAMPLES"], "100000000")
        # 全局 MIN_SAMPLES 与分阶段 READ_MIN_SAMPLES 并存时，以当前步骤冻结的 step["minimum"] 为准。
        plan_override = self.plan | {"overrides": {"MIN_SAMPLES": "10000", "READ_MIN_SAMPLES": "100000000"}}
        row2, params2 = campaign.unit_evidence(Path(ticket["path"]), plan_override, plan_override["steps"][0], ticket)
        self.assertEqual((row2["client"], params2["MIN_SAMPLES"]), ("compio", "100000000"))
        # budget_steps 必须同时拦截分阶段显式 <PHASE>_MIN_SAMPLES 覆写。
        budget_file = self.root / "phase-min-override.json"
        budget_file.write_text(json.dumps({"mode": "native", "phase": "read", "choices": []}))
        with self.assertRaisesRegex(ValueError, "MIN_SAMPLES"):
            campaign.budget_steps(plan_override, [budget_file], 10, 20)
        with patch.dict(os.environ, {"MIN_SAMPLES": "auto"}), \
             patch("campaign.dry_schedule", return_value=self.plan["steps"]):
            res = self.cli("init", self.root / "auto-plan", "--mode", "native", "--cpus", "0,2",
                           "--phases", "read", "--dry-run")
            self.assertEqual(res["units"], 4)
        with patch.dict(os.environ, {"MIN_SAMPLES": "bogus"}):
            with self.assertRaisesRegex(ValueError, "MIN_SAMPLES"):
                self.cli("init", self.root / "bad-plan", "--mode", "native", "--cpus", "0,2",
                         "--phases", "read", "--dry-run")
        # Unix 计划未显式指定 CPG_DB_CPUS 时 init 必须立即拦截，空 CPG_UNIX_PATH= 不得污染 TCP 计划。
        with patch.dict(os.environ, {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": ""}):
            with self.assertRaisesRegex(ValueError, "CPG_DB_CPUS"):
                self.cli("init", self.root / "unix-no-db-cpus", "--mode", "native", "--cpus", "0,2",
                         "--phases", "read", "--dry-run")
        with patch.dict(os.environ, {"CPG_UNIX_PATH": "", "CPG_DB_CPUS": "2-15,18-31"}), \
             patch("campaign.dry_schedule", return_value=self.plan["steps"]):
            tcp_res = self.cli("init", self.root / "tcp-clean-plan", "--mode", "native", "--cpus", "0,2",
                               "--phases", "read", "--dry-run")
            self.assertEqual(tcp_res["units"], 4)

    @unittest.skipUnless(sys.platform.startswith("linux"), "真实 Bash、/proc 与 taskset 用例需要 Linux")
    def test_normal_entry_runs_one_fresh_signed_unit_and_retries_a_failed_tool(self):
        from test_matrix import MatrixTests
        import build_info

        case = MatrixTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        allowed = sorted(os.sched_getaffinity(0))
        if len(allowed) < 2:
            self.skipTest("编排夹具需要两个获准的 CPU")
        cpus = ",".join(str(n) for n in allowed[:2])
        helper = case.bin / "python3"
        behavior = helper.read_text().replace(f"*) echo {allowed[0]} ;;", f"*) echo {cpus} ;;")
        helper.write_text(behavior)
        for mode in build_info.BINARIES:
            if mode != "compio":
                case.command("compare-" + mode, "exit 17")
        info = dict(source_sha256=build_info.source_id(), mode="native", binaries=build_info.binary_ids(case.bin),
                  flags_sha256="0" * 64, rustc="fixture", cargo="fixture", go="fixture", libpq="fixture")
        (case.bin / "build-info.json").write_text(json.dumps(info))
        env = dict(PATH=str(case.bin) + os.pathsep + os.environ["PATH"], CPG_HOST="fixture.invalid", CPG_USER="fixture",
                 CPG_PORT="5432", CPG_DATABASE="fixture", CPG_PASSWORD="fixture", READ_CONFIGS="compio:1",
                 READ_CONNECTIONS="2", READ_WORKERS="1", READ_SECONDS="1", READ_WARMUP="0",
                 MATRIX_EVENTS=str(case.events), MATRIX_FAULT="short-round", PYTHONDONTWRITEBYTECODE="1")
        catalog = self.root / "running"
        with patch.dict(os.environ, env):
            choice_path=self.root/"choices.json"
            choice_path.write_text(json.dumps(dict(format=1,phase="read",source_sha256=build_info.source_id(),
                method_sha256=build_info.method_id(),pilot_plan_sha256="4"*64,
                choices=[dict(spec="compio:1",connections=1,workers=1)])))
            self.cli("init", catalog, "--mode", "native", "--phases", "read", "--cpus", cpus, "--bin-dir", case.bin,
                     "--choices",choice_path)
            command = ("run", catalog, "--work-root", self.work, "--bin-dir", case.bin)
            with self.assertRaisesRegex(ValueError, "单元失败"):
                self.cli(*command)
            self.assertEqual(self.cli("status", catalog)["active"]["status"], "exited_without_receipt")
            os.environ["MATRIX_FAULT"] = ""
            done = self.cli(*command, "--retry")
            self.assertEqual(done["status"], "ready_to_seal")
            params=campaign.summarize.phase_parameters(Path(done["path"])/"run"/"run-read.txt")
            self.assertEqual((params["CONNECTIONS"],params["WORKERS"],params["MIN_SAMPLES"]),("1","1",str(campaign.summarize.MIN_SAMPLES)))
            attempts = list((catalog / "attempts").glob("?"*32 + ".json"))
            self.assertEqual(len(attempts), 2)
            self.assertEqual(self.cli(*command)["id"], done["id"])
            self.assertEqual(len(list((catalog / "attempts").glob("?"*32 + ".json"))), 2)
            with self.assertRaisesRegex(ValueError, "业务测量已完成"):
                self.cli(*command, "--retry")


if __name__ == "__main__":
    unittest.main()
