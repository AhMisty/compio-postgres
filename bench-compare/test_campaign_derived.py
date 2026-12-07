"""用独立封存的单轮诊断检查阶段归并、覆盖声明和字段保留。"""

import csv
from pathlib import Path
import tempfile
import unittest

import campaign_bundle
import campaign_derived as derived
import paired_report
import summarize


def receipt(index, number, client="compio", mode="allocations", paired=True, detail=True):
    row = dict(workload="read", client=client, connections="2", workers="1", inflight="1", concurrency="2")
    counted = mode == "allocations" or client.startswith("pgx")
    entry = dict(row, target_evidence="postgres_diagnostics" if detail else "operator_selected_base_csv")
    return dict(index=index, phase="read", round=number, spec=f"{client}:1", mode=mode, has_paired=paired,
                row=dict(row, alloc_count="12" if counted else "", alloc_bytes="400" if counted else ""), entry=entry)


def diagnostics(r):
    source = r["row"]
    local = {name: "1" if name == "round" else source[name] for name in paired_report.IDENTITY}
    probes = [dict(local, role=role, probe=p, probe_status="interrupted", window_status="no_coverage",
                   covered_seconds="0", coverage="0.0", perf_reported_events="", libc_entry_calls="",
                   libc_requested_bytes="", note="包含逗号,及\n第二行")
              for role in ("client","database") for p in (*paired_report.PERF, "libc")]
    db = [dict(local, scope="service", metric="fixture", segments="1", status="partial",
               coverage=".61", numerator="5", denominator="2")]
    heap = [{k: local[k] for k in derived.HEAP_ID}
            | dict(segment="", **dict.fromkeys(summarize.HEAP_HEADER, "12"),
                   sample_interval_ns="33", allocations_s="0.123456", allocated_bytes_s="0.000001")]
    return {"paired": probes, "bottlenecks": db, "heap-timeseries": heap}


class CampaignDerivedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.out = self.root / "reports"
        self.out.mkdir()

    def bundle(self, r, records):
        work = self.root / f"raw-{r['index']}"
        work.mkdir()
        files = []
        for name, rows in records.items():
            p = work / (name + ".csv")
            with p.open("x", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else paired_report.FIELDS)
                writer.writeheader()
                writer.writerows(rows)
            files.append(("resources/" + p.name, p))
        if not files:
            p = work / "fixture"
            p.write_text("fixture", encoding="utf-8")
            files.append(("run/fixture", p))
        path = self.root / f"{r['index']}.tar.gz"
        campaign_bundle.pack(path, {"index":r["index"]}, files)
        campaign_bundle.verify(path)
        return path

    def read(self, name):
        with (self.out / f"{name}-read.csv").open(newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))

    def test_round_numbers_map_to_plan_and_optional_reports_remain_explicit(self):
        a = receipt(17, 1)
        b = receipt(18, 1, client="sqlx", paired=False, detail=False)
        c = receipt(19, 2, client="sqlx", paired=False, detail=False)
        d = receipt(20, 2)
        data = [a, b, c, d]
        parts = [diagnostics(a), {"heap-timeseries":diagnostics(b)["heap-timeseries"]},
                 {"heap-timeseries":diagnostics(c)["heap-timeseries"]}, diagnostics(d)]
        paths = {r["index"]:self.bundle(r, items) for r, items in zip(data, parts, strict=True)}
        self.assertEqual(derived.write_diagnostics(data, paths, "read", self.out),
                         {"paired":2, "bottlenecks":2, "heap-timeseries":4})
        merged = self.read("paired")
        self.assertEqual([p["round"] for p in merged], ["1"]*8 + ["2"]*8)
        self.assertTrue(all(r["note"] == "包含逗号,及\n第二行" and r["perf_reported_events"] == "" for r in merged))
        self.assertEqual([(r["client"],r["round"]) for r in self.read("heap-timeseries")],
                         [("compio","1"),("sqlx","1"),("sqlx","2"),("compio","2")])
        self.assertEqual(self.read("bottlenecks")[-1]["coverage"], ".61")
        self.assertEqual([r["paired_file"] for r in self.read("diagnostics-coverage")],
                         ["present","not_requested","not_requested","present"])

    def test_native_go_totals_do_not_imply_heap_timeseries(self):
        r = receipt(10, 1, client="pgx", mode="native", paired=False, detail=False)
        result = derived.write_diagnostics([r], {10:self.bundle(r,{})}, "read", self.out)
        self.assertFalse(any(result.values()))
        self.assertEqual(self.read("diagnostics-coverage")[0]["heap-timeseries_file"], "not_requested")
        self.assertFalse((self.out / "heap-timeseries-read.csv").exists())

    def test_declared_missing_member_fails_without_publishing_any_report(self):
        r = receipt(15, 1)
        records = diagnostics(r)
        del records["paired"]
        path = self.bundle(r, records)
        with self.assertRaisesRegex(ValueError, "缺少.*paired.csv"):
            derived.write_diagnostics([r], {15:path}, "read", self.out)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_extra_diagnostic_and_changed_header_are_not_silently_merged(self):
        a = receipt(1, 1, mode="native", paired=False, detail=False)
        path = self.bundle(a, {"bottlenecks": diagnostics(a)["bottlenecks"]})
        with self.assertRaisesRegex(ValueError, "未声明"):
            derived.write_diagnostics([a], {1:path}, "read", self.out)
        b, c = receipt(2, 1), receipt(3, 2)
        second = diagnostics(c)
        second["heap-timeseries"][0]["extra"] = "different schema"
        paths = {2:self.bundle(b, diagnostics(b)), 3:self.bundle(c, second)}
        with self.assertRaisesRegex(ValueError, "表头不一致"):
            derived.write_diagnostics([b,c], paths, "read", self.out)
        self.assertFalse(any(self.out.iterdir()))

    def test_mismatched_identity_double_round_or_incomplete_roles_are_rejected(self):
        for i, change in enumerate(("wrong_client","wrong_workers","wrong_round","missing_role","empty"), 1):
            r = receipt(i, 2, mode="native", detail=False)
            probes = diagnostics(r)["paired"]
            if change.startswith("wrong_"):
                probes[-1][change[6:]] = "9"
            elif change == "missing_role":
                probes = probes[4:]
            else:
                probes = []
            path = self.bundle(r, {"paired":probes})
            with self.subTest(change=change), self.assertRaises(ValueError):
                derived.write_diagnostics([r], {i:path}, "read", self.out)
            self.assertFalse(any(self.out.iterdir()))

    def test_mismatched_receipt_and_conflicting_destination_are_rejected(self):
        r = receipt(10, 1)
        path = self.bundle(r, diagnostics(r))
        with self.assertRaisesRegex(ValueError, "与原始运行参数不符"):
            derived.write_diagnostics([r | {"entry": r["entry"] | {"inflight":64}}], {10:path}, "read", self.out)
        existing = self.out / "paired-read.csv"
        existing.write_text("已有报告", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            derived.write_diagnostics([r], {10:path}, "read", self.out)
        self.assertEqual(list(self.out.iterdir()), [existing])
        self.assertEqual(existing.read_text(encoding="utf-8"), "已有报告")

    def test_group_batch_and_explicit_task_count_use_their_own_identity(self):
        for index, phase, workload, spec, tasks in [
                (9,"group_batch","read","compio-group:8",16),
                (10,"tx_pipeline","write","compio-tx-pipeline:1",2),
                (11,"concurrency","concurrency","tokio-mux:8:64",64)]:
            r = receipt(index, 2, client=spec.split(":")[0], mode="native", paired=False, detail=False)
            r.update(phase=phase, spec=spec)
            for source in (r["entry"], r["row"]):
                source.update(workload=workload, inflight=spec.split(":")[1], concurrency=str(tasks))
            derived.write_diagnostics([r], {index:self.bundle(r,{})}, phase, self.out)
            with (self.out / f"diagnostics-coverage-{phase}.csv").open(encoding="utf-8", newline="") as f:
                self.assertEqual(next(csv.DictReader(f))["spec"], spec)


if __name__ == "__main__":
    unittest.main()
