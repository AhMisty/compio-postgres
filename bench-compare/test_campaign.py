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
import pilot
from test_build_info import has_runner_bash
from test_tuning import fixture, sample_plan


class CampaignTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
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
        with (result / "execution-order.csv").open(encoding="utf-8", newline="") as f:
            self.assertEqual([r["round"] for r in csv.DictReader(f)], ["1", "2", "3", "4"])
        with (result / "summary-read.csv").open(encoding="utf-8", newline="") as f:
            row, = csv.DictReader(f)
        self.assertEqual((row["rounds"], row["samples"]), ("4", "100000000"))
        self.assertAlmostEqual(float(row["db_rx_bytes_per_query"]), 2.0)
        self.assertAlmostEqual(float(row["db_tx_bytes_per_query"]), 1.0)
        with (result / "timeseries-read.csv").open(encoding="utf-8", newline="") as f:
            ts_rows = list(csv.DictReader(f))
        self.assertTrue(ts_rows)
        for ts_point in ts_rows:
            self.assertAlmostEqual(float(ts_point["db_rx_mib_s"]), 190.73)
            self.assertAlmostEqual(float(ts_point["db_tx_mib_s"]), 95.37)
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
        manifest.write_text(manifest.read_text(encoding="utf-8").replace("a" * 64, "b" * 64), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "数据库"):
            self.seal(second, db)
        self.assertEqual(self.cli("status", self.catalog)["accepted"], 1)

    def test_wrong_build_tampering_and_noncontiguous_vault_rejected(self):
        ticket, db = self.stage(0)
        source = Path(ticket["path"]) / "run" / "build-info.json"
        original = source.read_bytes()
        obj = json.loads(original)
        source.write_text(json.dumps(obj | dict(flags_sha256="9" * 64)), encoding="utf-8")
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

    @unittest.skipUnless(has_runner_bash(), "实际冻结运行器使用 Bash 4.4+ 与 python3")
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
        choice_path.write_text(json.dumps(chosen), encoding="utf-8")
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
        for bad in (chosen | dict(method_sha256="7"*64), chosen | dict(pilot_method_sha256="9"*64),
                    chosen | dict(cpus="1,3"), chosen | dict(build_sha256="2"*64),
                    chosen | dict(choices=chosen["choices"][:1]),
                    chosen | dict(choices=chosen["choices"]*2)):
            before=campaign.digest(plan)
            choice_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(ValueError):
                campaign.apply_choices(plan,self.root,[choice_path])
            self.assertEqual(campaign.digest(plan),before)

    def test_copy_selection_preserves_batch_size_and_detects_an_explicit_mismatch(self):
        step = self.plan["steps"][0] | {"phase": "copy_in", "workload": "copy_in"}
        plan = self.plan | {"phases": ["copy_in"], "steps": [step], "choices": {}}
        choice = dict(format=2, phase="copy_in", source_sha256=plan["source"], method_sha256=plan["method"],
                      pilot_method_sha256=pilot.method(),
                      pilot_plan_sha256="1"*64, pilot_evidence_sha256="2"*64, db_observation_target="3"*64,
                      db_conditions_sha256="4"*64, cpus=plan["cpus"], mode="native", build_sha256=plan["build"],
                      workload_settings={"COPY_IN_ROWS": 2000}, choices=[dict(spec="compio:1", connections=2, workers=1)])
        path = self.root / "choices.json"
        path.write_text(json.dumps(choice | dict(pilot_method_sha256="9"*64)), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "短测方法摘要"):
            campaign.apply_choices(plan | {"choices": {}}, self.root, [path])
        path.write_text(json.dumps(choice), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "COPY_IN_ROWS"):
            campaign.apply_choices(plan | {"overrides": {"COPY_IN_ROWS":"1000"}}, self.root, [path])
        campaign.apply_choices(plan, self.root, [path])
        self.assertEqual(plan["overrides"], {"COPY_IN_ROWS": "2000"})
        self.assertEqual(plan["steps"][0]["minimum"], 100_000_000)
        alloc_plan = self.plan | {"mode": "allocations", "phases": ["copy_in"], "steps": [step], "choices": {}}
        campaign.apply_choices(alloc_plan, self.root, [path])
        self.assertEqual(alloc_plan["steps"][0]["minimum"], 100_000_000)

        # choices.json 携带 transport 与 db_cpus 时强制校验与当前计划的传输模式及同机数据库 CPU 集合一致。
        path.write_text(json.dumps(choice | {"transport": "unix", "db_cpus": "4-11"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "传输赛道"):
            campaign.apply_choices(self.plan | {"phases": ["copy_in"], "steps": [step], "choices": {}}, self.root, [path])
        unix_plan_base = self.plan | {
            "phases": ["copy_in"],
            "steps": [step],
            "choices": {},
            "overrides": {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": "4-15"},
        }
        with self.assertRaisesRegex(ValueError, "CPU 集合不一致"):
            campaign.apply_choices(dict(unix_plan_base, choices={}), self.root, [path])
        unix_plan_ok = dict(
            unix_plan_base,
            choices={},
            overrides={"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": "4,5,6,7,8,9,10,11"},
        )
        campaign.apply_choices(unix_plan_ok, self.root, [path])
        self.assertEqual(unix_plan_ok["overrides"]["COPY_IN_ROWS"], "2000")
        path.write_text(json.dumps(choice | {"transport": "tcp", "db_cpus": None}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "传输赛道"):
            campaign.apply_choices(dict(unix_plan_base, choices={}), self.root, [path])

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
        file.write_text(json.dumps(data), encoding="utf-8")
        result = campaign.budget_steps(plan, [file], 2, 20)
        self.assertEqual(len({s["minimum"] for s in steps}), 1)
        self.assertGreater(steps[0]["minimum"], campaign.summarize.MIN_SAMPLES)
        self.assertAlmostEqual(result["estimated_seconds"], 96, delta=.1)
        with self.assertRaises(ValueError):
            campaign.budget_steps(plan, [file], 1, 95)
        with self.assertRaises(ValueError):
            campaign.budget_steps(plan | {"mode": "allocations"}, [file], 2, 20)

    def test_tiered_quota_policy_locks_high_throughput_full_tail_and_shares_serial_quota(self):
        # 表驱动核验 is_high_throughput_tail_step 的全阶段与深度分支。
        for phase_name, depth, expected_high in (
            ("read", 1, False),
            ("read", 64, True),
            ("read", 256, True),
            ("group_batch", 1, False),
            ("group_batch", 64, True),
            ("group_batch", 256, True),
            ("tls", 1, False),
            ("tls", 64, True),
            ("write", 1, False),
            ("tx_pipeline", 1, True),
            ("tls_connect", 1, False),
            ("copy_in", 1, True),
            ("copy_out", 1, True),
            ("concurrency", 1, False),
            ("concurrency", 8, True),
            ("concurrency", 64, True),
        ):
            with self.subTest(phase=phase_name, depth=depth):
                self.assertEqual(
                    campaign.is_high_throughput_tail_step({"phase": phase_name, "depth": depth}),
                    expected_high,
                )

        base = self.plan["steps"][0]
        steps = [
            base | {"index": 1, "round": 1, "spec": "compio:1", "mode": "compio", "depth": 1, "concurrency": 16, "phase": "read"},
            base | {"index": 2, "round": 1, "spec": "tokio:1", "mode": "tokio", "depth": 1, "concurrency": 16, "phase": "read"},
            base | {"index": 3, "round": 1, "spec": "compio:64", "mode": "compio", "depth": 64, "concurrency": 1024, "phase": "read"},
            base | {"index": 4, "round": 1, "spec": "diesel:64", "mode": "diesel", "depth": 64, "concurrency": 1024, "phase": "read"},
        ]
        plan = self.plan | {"steps": steps, "phases": ["read"]}
        file = self.root / "tiered-choices.json"
        file.write_text(json.dumps(dict(mode="native", phase="read", choices=[
            dict(spec="compio:1", timing={"active_rate": 30_000, "unit_rate": 30_000, "setup_seconds": 2, "warmup": 1}),
            dict(spec="tokio:1", timing={"active_rate": 25_000, "unit_rate": 25_000, "setup_seconds": 2, "warmup": 1}),
            dict(spec="compio:64", timing={"active_rate": 800_000, "unit_rate": 800_000, "setup_seconds": 2, "warmup": 1}),
            dict(spec="diesel:64", timing={"active_rate": 100_000, "unit_rate": 100_000, "setup_seconds": 2, "warmup": 1}),
        ])), encoding="utf-8")
        res = campaign.budget_steps(plan, [file], 10, 20, quota_policy="tiered")
        self.assertEqual(res["quota_policy"], "tiered")
        by_spec = {s["spec"]: s["minimum"] for s in plan["steps"]}
        self.assertEqual(by_spec["compio:64"], campaign.summarize.FULL_TAIL_SAMPLES)
        self.assertGreater(by_spec["diesel:64"], campaign.summarize.MIN_SAMPLES)
        self.assertLess(by_spec["diesel:64"], campaign.summarize.FULL_TAIL_SAMPLES)
        self.assertEqual(by_spec["compio:1"], by_spec["tokio:1"])
        self.assertGreater(by_spec["compio:1"], campaign.summarize.MIN_SAMPLES)
        self.assertLess(by_spec["compio:1"], campaign.summarize.FULL_TAIL_SAMPLES)

        # allocations 轨道按最短有效窗口冻结样本，不盲目放大耗时。
        alloc_steps = [s.copy() for s in steps]
        alloc_plan = self.plan | {"mode": "allocations", "steps": alloc_steps, "phases": ["read"]}
        alloc_file = self.root / "tiered-alloc-choices.json"
        alloc_file.write_text(
            json.dumps(dict(mode="allocations", phase="read", choices=json.loads(file.read_text(encoding="utf-8"))["choices"])),
            encoding="utf-8",
        )
        campaign.budget_steps(alloc_plan, [alloc_file], 5, 20, quota_policy="tiered")
        self.assertEqual({s["spec"]: s["minimum"] for s in alloc_plan["steps"]},
                         {"compio:1": 30_000, "tokio:1": 25_000, "compio:64": 800_000, "diesel:64": 100_000})

        # 预算上限 MAX_BUDGET_MINUTES = 600 分钟（10 小时）硬性校验；双客户端串行组共享同组等时长配额且直达 10^8。
        with self.assertRaisesRegex(ValueError, "600"):
            campaign.budget_steps(plan, [file], campaign.MAX_BUDGET_MINUTES + 1, 20, quota_policy="tiered")
        fast_steps = [
            base | {"index": 1, "round": 1, "spec": "compio:1", "mode": "compio", "depth": 1, "concurrency": 32, "phase": "read"},
            base | {"index": 2, "round": 1, "spec": "tokio:1", "mode": "tokio", "depth": 1, "concurrency": 32, "phase": "read"},
            base | {"index": 3, "round": 1, "spec": "compio-tx-pipeline:1", "mode": "compio-tx-pipeline",
                    "depth": 1, "concurrency": 32, "phase": "tx_pipeline", "workload": "write"},
        ]
        fast_plan = self.plan | {"steps": fast_steps, "phases": ["read", "tx_pipeline"]}
        fast_read = self.root / "fast-read.json"
        fast_tx = self.root / "fast-tx.json"
        fast_read.write_text(json.dumps(dict(mode="native", phase="read", choices=[
            dict(spec="compio:1", timing={"active_rate": 1_500_000, "unit_rate": 1_500_000, "setup_seconds": 2, "warmup": 1}),
            dict(spec="tokio:1", timing={"active_rate": 1_200_000, "unit_rate": 1_200_000, "setup_seconds": 2, "warmup": 1}),
        ])), encoding="utf-8")
        fast_tx.write_text(json.dumps(dict(mode="native", phase="tx_pipeline", choices=[
            dict(spec="compio-tx-pipeline:1", timing={"active_rate": 800_000, "unit_rate": 800_000, "setup_seconds": 2, "warmup": 1}),
        ])), encoding="utf-8")
        # 中等预算（4 分钟）下，双客户端串行组按较慢端共享同一 > 10^7 的配额，而 tx_pipeline 借助 20s..300s 候选时间帽锁定 10^8。
        mid_steps = [s.copy() for s in fast_steps]
        mid_plan = fast_plan | {"steps": mid_steps}
        mid_res = campaign.budget_steps(mid_plan, [fast_read, fast_tx], 4, 20, quota_policy="tiered")
        self.assertGreaterEqual(mid_res["high_throughput_cap_seconds"], 20.0)
        mid_by_spec = {s["spec"]: s["minimum"] for s in mid_steps}
        self.assertEqual(mid_by_spec["compio:1"], mid_by_spec["tokio:1"])
        self.assertGreater(mid_by_spec["compio:1"], 10_000_000)
        self.assertLess(mid_by_spec["compio:1"], campaign.summarize.FULL_TAIL_SAMPLES)
        self.assertEqual(mid_by_spec["compio-tx-pipeline:1"], campaign.summarize.FULL_TAIL_SAMPLES)

        # 充裕预算（600 分钟）下，双客户端串行组与 tx_pipeline 全部达到 10^8。
        campaign.budget_steps(fast_plan, [fast_read, fast_tx], 600, 20, quota_policy="tiered")
        self.assertEqual(
            {s["spec"]: s["minimum"] for s in fast_plan["steps"]},
            {"compio:1": campaign.summarize.FULL_TAIL_SAMPLES,
             "tokio:1": campaign.summarize.FULL_TAIL_SAMPLES,
             "compio-tx-pipeline:1": campaign.summarize.FULL_TAIL_SAMPLES},
        )
        # copy_in 分段对齐校验：配额严格按 COPY_IN_SEGMENT_BATCHES * COPY_IN_ROWS 整段取整，段批数不一致时拒绝。
        copy_steps = [
            base | {"index": 1, "round": 1, "spec": "compio:1", "mode": "compio", "depth": 1, "concurrency": 4,
                    "phase": "copy_in", "workload": "copy_in", "warmup": 0, "seconds": 10},
            base | {"index": 2, "round": 1, "spec": "sqlx:1", "mode": "sqlx", "depth": 1, "concurrency": 4,
                    "phase": "copy_in", "workload": "copy_in", "warmup": 0, "seconds": 10},
        ]
        copy_plan = self.plan | {"steps": copy_steps, "phases": ["copy_in"]}
        copy_file = self.root / "copy-choices.json"
        copy_file.write_text(json.dumps(dict(mode="native", phase="copy_in", choices=[
            dict(spec="compio:1", timing={"active_rate": 2_500_000, "unit_rate": 2_000_000, "setup_seconds": 2,
                                          "warmup": 0, "segment_batches": 10000, "warmup_batches": 10000}),
            dict(spec="sqlx:1", timing={"active_rate": 600_000, "unit_rate": 500_000, "setup_seconds": 2,
                                        "warmup": 0, "segment_batches": 10000, "warmup_batches": 10000}),
        ])), encoding="utf-8")
        campaign.budget_steps(copy_plan, [copy_file], 4, 20, quota_policy="tiered")
        segment_rows = 10_000 * 1_000
        copy_by_spec = {s["spec"]: s["minimum"] for s in copy_steps}
        self.assertEqual(copy_by_spec["compio:1"], campaign.summarize.FULL_TAIL_SAMPLES)
        self.assertEqual(copy_by_spec["sqlx:1"] % segment_rows, 0)
        self.assertGreaterEqual(copy_by_spec["sqlx:1"], segment_rows)
        self.assertLess(copy_by_spec["sqlx:1"], campaign.summarize.FULL_TAIL_SAMPLES)
        bad_copy_file = self.root / "bad-copy-choices.json"
        bad_copy_file.write_text(json.dumps(dict(mode="native", phase="copy_in", choices=[
            dict(spec="compio:1", timing={"active_rate": 2_500_000, "unit_rate": 2_000_000, "setup_seconds": 2,
                                          "warmup": 0, "segment_batches": 5000, "warmup_batches": 10000}),
            dict(spec="sqlx:1", timing={"active_rate": 600_000, "unit_rate": 500_000, "setup_seconds": 2,
                                        "warmup": 0, "segment_batches": 10000, "warmup_batches": 10000}),
        ])), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "预热段和计时段"):
            campaign.budget_steps(copy_plan, [bad_copy_file], 4, 20, quota_policy="tiered")

        # CLI 默认 --quota-policy 为 tiered。
        with patch("campaign.dry_schedule", return_value=fast_steps), \
             patch("campaign.apply_choices"):
            init_preview = self.cli(
                "init", self.root / "default-tiered", "--mode", "native", "--cpus", "0,2",
                "--phases", "read,tx_pipeline", "--budget-minutes", "60",
                "--choices", fast_read, "--choices", fast_tx, "--dry-run",
            )
        self.assertEqual(init_preview["budget"]["quota_policy"], "tiered")

    def test_allocations_compact_windows_fit_35m_vpc_and_25m_uds_budgets(self):
        import tuning

        # 验证 run-all.sh 默认窗口与 README 工时表预算：ecs-vpc (195m/35m) 与 ecs-uds (130m/25m) 全平台真实执行 apply_choices。
        runner_script = (campaign.HERE / "run-all.sh").read_text(encoding="utf-8")
        for marker in ("default_sec_std=2", "default_sec_group=2", "default_sec_copy=2",
                       "default_warm_std=1", "default_warm_group=1"):
            self.assertIn(marker, runner_script)
        has_bash = has_runner_bash()
        for label, mode, budget_minutes, unix_env, expected_units in (
            ("vpc", "allocations", 35, {}, 288),
            ("uds", "allocations", 25, {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": "4-31"}, 212),
            ("vpc", "native", 195, {}, 288),
            ("uds", "native", 130, {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": "4-31"}, 212),
        ):
            with self.subTest(track=label, mode=mode):
                phases = [p for p in tuning.PHASES if not (unix_env and p in ("tls", "tls_connect"))]
                if has_bash:
                    probe_plan = dict(
                        phases=phases, overrides=dict(unix_env), seed="17", mode=mode,
                        cpus="0,2", rounds=2, require_paired=False,
                    )
                    scheduled = campaign.dry_schedule(probe_plan, self.root / "unused-bins")
                    self.assertEqual(len(scheduled), expected_units)
                    if mode == "allocations":
                        self.assertTrue(all(s["seconds"] == 2 for s in scheduled))
                        self.assertTrue(all(s["warmup"] == (0 if s["phase"] == "copy_in" else 1) for s in scheduled))
                else:
                    # 无 Bash 环境按真实配置数量、互不冲突的形态与各构建模式默认窗口构造等价步骤表。
                    counts = {"read": 28, "group_batch": 7, "write": 18, "tx_pipeline": 3,
                              "tls": 28, "tls_connect": 10, "copy_in": 9, "copy_out": 9, "concurrency": 32}
                    scheduled = []
                    for p in phases:
                        wl = {"group_batch": "read", "tx_pipeline": "write"}.get(p, p)
                        if mode == "allocations":
                            sec = 2
                            warm = 0 if p == "copy_in" else 1
                        else:
                            sec = 30 if p == "group_batch" else (10 if p in ("copy_in", "copy_out") else 12)
                            warm = 0 if p == "copy_in" else (4 if p == "group_batch" else 3)
                        items = []
                        for i in range(counts[p]):
                            if p == "concurrency":
                                d = 1
                                k = 64 + i
                                sp = f"compio:1:{k}"
                            else:
                                d = i + 1
                                k = 16 * d
                                sp = f"compio:{d}"
                            items.append((sp, d, k))
                        order_specs = ",".join(sp for sp, _, _ in items)
                        by_spec = {sp: (d, k) for sp, d, k in items}
                        for r in (1, 2):
                            for sp in campaign.summarize.round_order(order_specs, 16, "17", p, r):
                                d, k = by_spec[sp]
                                scheduled.append(dict(
                                    index=len(scheduled) + 1, round=r, spec=sp, phase=p, workload=wl,
                                    mode="compio", connections=16, workers=2, concurrency=k, depth=d,
                                    warmup=warm, seconds=sec, minimum=campaign.summarize.MIN_SAMPLES,
                                ))
                    self.assertEqual(len(scheduled), expected_units)

                choice_files = []
                for p in phases:
                    first_round = [s for s in scheduled if s["phase"] == p and s["round"] == 1]
                    entries = []
                    for s in first_round:
                        if p == "copy_in":
                            timing = dict(active_rate=2_500_000, unit_rate=1_200_000, setup_seconds=1.5,
                                          warmup=0, segment_batches=10000, warmup_batches=10000)
                        elif p == "tls_connect":
                            timing = dict(active_rate=800, unit_rate=800, setup_seconds=0.3, warmup=1)
                        elif p in ("write", "tx_pipeline", "copy_out"):
                            timing = dict(active_rate=60_000 if p != "copy_out" else 4_000_000,
                                          unit_rate=60_000 if p != "copy_out" else 4_000_000,
                                          setup_seconds=1.2, warmup=1)
                        else:
                            timing = dict(active_rate=120_000, unit_rate=120_000, setup_seconds=0.8, warmup=1)
                        entries.append(dict(spec=s["spec"], connections=s["connections"], workers=s["workers"], timing=timing))
                    c_file = self.root / f"{mode}-{label}-{p}.json"
                    row_key = campaign.FIXTURE_ROWS.get(p)
                    w_settings = {row_key: 1000 if p == "copy_in" else 200_000} if row_key else {}
                    c_payload = dict(
                        format=2, phase=p, source_sha256=campaign.build_info.source_id(),
                        method_sha256=campaign.build_info.method_id(), pilot_method_sha256=pilot.method(),
                        pilot_plan_sha256="1" * 64, pilot_evidence_sha256="2" * 64,
                        db_observation_target="3" * 64, db_conditions_sha256="4" * 64,
                        cpus="0,2", transport="unix" if unix_env else "tcp",
                        db_cpus=unix_env.get("CPG_DB_CPUS"), mode=mode, build_sha256="6" * 64,
                        workload_settings=w_settings, choices=entries,
                    )
                    if mode == "allocations":
                        c_payload["native_choice_sha256"] = "5" * 64
                    c_file.write_text(json.dumps(c_payload), encoding="utf-8")
                    choice_files.append(c_file)

                cli_args = ["init", self.root / f"plan-{mode}-{label}", "--mode", mode, "--cpus", "0,2",
                            "--rounds", "2", "--seed", "17", "--budget-minutes", str(budget_minutes),
                            "--reserve-percent", "20", "--quota-policy", "tiered", "--dry-run"]
                for cf in choice_files:
                    cli_args.extend(["--choices", cf])
                with patch.dict(os.environ, unix_env, clear=False):
                    if has_bash:
                        out = self.cli(*cli_args)
                    else:
                        with patch("campaign.dry_schedule", return_value=scheduled):
                            out = self.cli(*cli_args)
                self.assertEqual(out["units"], expected_units)
                self.assertLessEqual(out["budget"]["estimated_seconds"], budget_minutes * 60 * 0.8)

    def test_multi_phase_assemble_writes_all_completed_phases_and_build_info(self):
        try:
            import make_charts as charts
        except ModuleNotFoundError as exc:
            if exc.name != "PIL":
                raise
            charts = None

        tls_case = self.root / "fixture-tls"
        tls_case.mkdir()
        tls_template = self.template | {"phase": "tls"}
        tls_db = fixture(tls_case, tls_template, "calibration", 80_000)
        tls_unit = tls_case / "calibration" / "c2-w1"
        tls_case_r2 = self.root / "fixture-tls-r2"
        tls_case_r2.mkdir()
        tls_db_r2 = fixture(tls_case_r2, tls_template, "calibration", 95_000)
        tls_unit_r2 = tls_case_r2 / "calibration" / "c2-w1"
        # 构造逆序执行的多客户端 read 夹具（首轮 tokio 在前、compio 在后），核验代表轮 timeseries 按 CLIENT_ORDER 确定性排序。
        read_multi_case = self.root / "fixture-read-multi"
        read_multi_case.mkdir()
        read_multi_tpl = sample_plan() | dict(configs=["tokio:1", "compio:1"], connections=[2], workers=[1], rounds=1, seed="order0")
        read_multi_db = fixture(read_multi_case, read_multi_tpl, "calibration", 10_000)
        read_multi_cell = read_multi_case / "calibration" / "c2-w1"
        with (read_multi_cell / "all-read.csv").open(encoding="utf-8", newline="") as f:
            multi_rows = {r["client"]: r for r in csv.DictReader(f)}
        read_units = []
        for spec_client in ("tokio", "compio"):
            u_dir = self.root / f"unit-read-{spec_client}"
            shutil.copytree(read_multi_cell, u_dir)
            r_row = multi_rows[spec_client]
            with (u_dir / "all-read.csv").open("w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=campaign.summarize.CSV_HEADER)
                writer.writeheader()
                writer.writerow(r_row)
            # 单配置单元原始日志按 round-1-<client>-d1-c2 命名。
            raw_r = u_dir / "raw-read"
            for old_f in list(raw_r.iterdir()):
                if f"-{spec_client}-" not in old_f.name:
                    old_f.unlink()
            m_path = u_dir / "run-read.txt"
            m_lines = []
            for line in m_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("CONFIGS="):
                    m_lines.append(f"CONFIGS={spec_client}:1")
                elif line.startswith("ORDER_SEED="):
                    m_lines.append(f"ORDER_SEED={self.seed}")
                else:
                    m_lines.append(line)
            m_path.write_text("\n".join(m_lines) + "\n", encoding="utf-8")
            read_units.append((spec_client, u_dir, int(r_row["started_unix_ms"])))

        # 对齐 tls 两轮夹具的 ORDER_SEED。
        for unit_dir in (tls_unit, tls_unit_r2):
            manifest = unit_dir / "run-tls.txt"
            text = manifest.read_text(encoding="utf-8")
            actual_seed = campaign.summarize.phase_parameters(manifest)["ORDER_SEED"]
            manifest.write_text(text.replace(f"ORDER_SEED={actual_seed}", f"ORDER_SEED={self.seed}"), encoding="utf-8")

        multi_catalog = self.root / "multi-catalog"
        multi_catalog.mkdir()
        for name in ("accepted", "attempts"):
            (multi_catalog / name).mkdir()
        # read 含 2 个单元（tokio 先执行、compio 后执行），tls 含 2 轮单元以验证半完成阶段被无参数 assemble 排除。
        read_sorted = sorted(read_units, key=lambda x: x[2])
        steps = [
            dict(index=1, round=1, spec=f"{read_sorted[0][0]}:1", phase="read", workload="read", mode=read_sorted[0][0],
                 connections=2, workers=1, concurrency=2, depth=1, warmup=1, seconds=1, minimum=100_000_000),
            dict(index=2, round=1, spec=f"{read_sorted[1][0]}:1", phase="read", workload="read", mode=read_sorted[1][0],
                 connections=2, workers=1, concurrency=2, depth=1, warmup=1, seconds=1, minimum=100_000_000),
            dict(index=3, round=1, spec="compio:1", phase="tls", workload="tls", mode="compio",
                 connections=2, workers=1, concurrency=2, depth=1, warmup=1, seconds=1, minimum=100_000_000),
            dict(index=4, round=2, spec="compio:1", phase="tls", workload="tls", mode="compio",
                 connections=2, workers=1, concurrency=2, depth=1, warmup=1, seconds=1, minimum=100_000_000),
        ]
        multi_plan = self.plan | {"campaign": "b" * 32, "rounds": 2, "phases": ["read", "tls"], "steps": steps}
        campaign.atomic_json(multi_catalog / "plan.json", dict(plan=multi_plan, sha256=campaign.digest(multi_plan)))

        # 尚未签收任何阶段时省略 --phase 必须拒绝。
        with self.assertRaisesRegex(ValueError, "尚无已完整签收"):
            self.cli("assemble", multi_catalog, "--store", self.store, "--output", self.root / "empty-out")

        staged_runs = [
            (read_sorted[0][1], read_multi_db, read_sorted[0][2]),
            (read_sorted[1][1], read_multi_db, read_sorted[1][2]),
            (tls_unit, tls_db, 80_000),
            (tls_unit_r2, tls_db_r2, 95_000),
        ]
        for idx, (unit_src, db_path, start_ms) in enumerate(staged_runs, 1):
            with patch("campaign.now", return_value=start_ms - 1):
                ticket = self.cli("prepare", multi_catalog, "--work-root", self.work)
            shutil.copytree(unit_src, Path(ticket["path"]) / "run")
            campaign.atomic_json(Path(ticket["path"]) / "started.json", {"ticket": ticket["id"], "start_ms": start_ms})
            self.seal(ticket, db_path, root=multi_catalog)
            if idx == 3:
                # 此时 read (2/2) 已完整签收，tls (1/2) 处于半完成状态：省略 --phase 仅归并 read 且排除半完成 tls。
                with self.assertRaisesRegex(ValueError, "尚未全部签收"):
                    self.cli("assemble", multi_catalog, "--phase", "tls", "--store", self.store, "--output", self.root / "half-tls")
                partial_out = self.root / "partial-summary"
                partial = self.cli("assemble", multi_catalog, "--store", self.store, "--output", partial_out)
                self.assertEqual(partial["phases"], ["read"])
                self.assertEqual(partial["units"], 2)
                self.assertFalse((partial_out / "summary-tls.csv").exists())
                if charts is not None:
                    self.assertEqual(charts.source_identity(partial_out, "native"), multi_plan["source"])

        full_out = self.root / "full-summary"
        assembled = self.cli("assemble", multi_catalog, "--store", self.store, "--output", full_out)
        self.assertEqual(assembled["phases"], ["read", "tls"])
        self.assertEqual(assembled["units"], 4)
        self.assertTrue((full_out / "build-info.json").is_file())
        meta = campaign.read_json(full_out / "campaign.json")
        self.assertEqual(meta["phases"], ["read", "tls"])
        self.assertEqual(meta["transport"], "tcp")
        for p in ("read", "tls"):
            for prefix_name in ("summary", "timeseries", "execution-order", "prior-attempts"):
                self.assertTrue((full_out / f"{prefix_name}-{p}.csv").is_file())
            self.assertTrue((full_out / f"tables-{p}.md").is_file())
        # 代表轮 timeseries-read.csv 必须按 CLIENT_ORDER（compio 在前，tokio 在后）确定性输出，不随执行顺序抖动。
        with (full_out / "timeseries-read.csv").open(encoding="utf-8", newline="") as f:
            ts_read_rows = list(csv.DictReader(f))
        ts_clients = [r["client"] for r in ts_read_rows]
        seen_order = list(dict.fromkeys(ts_clients))
        self.assertEqual(seen_order, ["compio", "tokio"])
        self.assertTrue(all(float(r["db_rx_mib_s"]) > 0 and float(r["db_tx_mib_s"]) > 0 for r in ts_read_rows))
        with (full_out / "summary-read.csv").open(encoding="utf-8", newline="") as f:
            sum_read_rows = list(csv.DictReader(f))
        self.assertTrue(all(float(r["db_rx_bytes_per_query"]) > 0 and float(r["db_tx_bytes_per_query"]) > 0 for r in sum_read_rows))
        if charts is not None:
            self.assertEqual(charts.source_identity(full_out, "native"), multi_plan["source"])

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
        budget_file.write_text(json.dumps({"mode": "native", "phase": "read", "choices": []}), encoding="utf-8")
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
        # Unix 计划未显式指定 CPG_DB_CPUS、语法非法、与客户端核重叠或核数不足 2 倍时 init 必须立即拦截。
        for bad_db in ("", "9-2", "2-9", "4,5,6"):
            with self.subTest(bad_db=bad_db), \
                 patch.dict(os.environ, {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": bad_db}):
                with self.assertRaises(ValueError):
                    self.cli("init", self.root / "unix-bad-db-cpus", "--mode", "native", "--cpus", "0,2",
                             "--phases", "read", "--dry-run")
        with patch.dict(os.environ, {"CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432", "CPG_DB_CPUS": "4-7"}), \
             patch("campaign.dry_schedule", return_value=self.plan["steps"]):
            unix_ok = self.cli("init", self.root / "unix-good-db-cpus", "--mode", "native", "--cpus", "0,2",
                               "--phases", "read", "--dry-run")
            self.assertEqual(unix_ok["units"], 4)
        with patch.dict(os.environ, {"CPG_UNIX_PATH": "", "CPG_DB_CPUS": "2-15,18-31"}), \
             patch("campaign.dry_schedule", return_value=self.plan["steps"]):
            tcp_res = self.cli("init", self.root / "tcp-clean-plan", "--mode", "native", "--cpus", "0,2",
                               "--phases", "read", "--dry-run")
            self.assertEqual(tcp_res["units"], 4)

    def test_run_unit_skips_capture_ping_after_first_unit_and_preserves_machine_signature(self):
        import tuning

        base_snap = (self.fixtures[0][0] / "machine-read.txt").read_text(encoding="utf-8")
        snap_with_ping = self.root / "machine-ping.txt"
        snap_skip_ping = self.root / "machine-skip.txt"
        snap_with_ping.write_text(
            base_snap + "\n到数据库机的内网 ping 延迟基线（20 包，间隔 0.2 秒）：\n"
            "20 packets transmitted, 20 received, 0% packet loss, time 3804ms\n",
            encoding="utf-8",
        )
        snap_skip_ping.write_text(
            base_snap + "\n已按 CPG_CAPTURE_PING=0 跳过逐单元 ping（往返时延由 clock_probe.py 逐单元采集）\n",
            encoding="utf-8",
        )
        self.assertEqual(
            tuning.machine_signature(snap_with_ping, "0,2"),
            tuning.machine_signature(snap_skip_ping, "0,2"),
        )

        captured_envs = []
        fake_clock = [9_999]

        def fake_run(cmd, env, fds, started_cb, exit_spec, deadline_ms=None):
            captured_envs.append(dict(env))
            source, _ = self.fixtures[len(captured_envs) - 1]
            shutil.copytree(source, Path(env["OUT_DIR"]))
            fake_clock[0] += 5_000
            return 0, "exited"

        self.work.mkdir(exist_ok=True)
        with (
            patch.object(campaign.sys, "platform", "linux"),
            patch.object(campaign, "snapshot", return_value=self.plan["build"]),
            patch.object(campaign.campaign_process, "run", side_effect=fake_run),
            patch("campaign.now", side_effect=lambda: fake_clock[0]),
            patch.dict(os.environ, {"CPG_CAPTURE_PING": "0"}, clear=False),
        ):
            first_done = campaign.run_unit(self.catalog, self.work, self.root, retry=False)
            self.assertEqual(first_done["index"], 1)
            self.assertNotIn("CPG_CAPTURE_PING", captured_envs[0])
            self.seal(first_done, self.fixtures[0][1])

            fake_clock[0] = 19_999
            second_done = campaign.run_unit(self.catalog, self.work, self.root, retry=False)
            self.assertEqual(second_done["index"], 2)
            self.assertEqual(captured_envs[1].get("CPG_CAPTURE_PING"), "0")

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
        behavior = helper.read_text(encoding="utf-8").replace(f"*) echo {allowed[0]} ;;", f"*) echo {cpus} ;;")
        helper.write_text(behavior, encoding="utf-8")
        for mode in build_info.BINARIES:
            if mode != "compio":
                case.command("compare-" + mode, "exit 17")
        info = dict(source_sha256=build_info.source_id(), mode="native", binaries=build_info.binary_ids(case.bin),
                  flags_sha256="0" * 64, rustc="fixture", cargo="fixture", go="fixture", libpq="fixture")
        (case.bin / "build-info.json").write_text(json.dumps(info), encoding="utf-8")
        env = dict(PATH=str(case.bin) + os.pathsep + os.environ["PATH"], CPG_HOST="fixture.invalid", CPG_USER="fixture",
                 CPG_PORT="5432", CPG_DATABASE="fixture", CPG_PASSWORD="fixture", READ_CONFIGS="compio:1",
                 READ_CONNECTIONS="2", READ_WORKERS="1", READ_SECONDS="1", READ_WARMUP="0",
                 MATRIX_EVENTS=str(case.events), MATRIX_FAULT="short-round", PYTHONDONTWRITEBYTECODE="1")
        catalog = self.root / "running"
        with patch.dict(os.environ, env):
            choice_path=self.root/"choices.json"
            choice_path.write_text(json.dumps(dict(format=1,phase="read",source_sha256=build_info.source_id(),
                method_sha256=build_info.method_id(),pilot_plan_sha256="4"*64,
                choices=[dict(spec="compio:1",connections=1,workers=1)])), encoding="utf-8")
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
