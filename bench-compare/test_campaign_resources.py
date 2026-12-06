"""用合成单轮归档验证数据库窗口裁剪、两端对齐和资源报告。"""

import csv
import gzip
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import campaign_resources
import copy_segments
import db_bottlenecks
import paired_report
import summarize
from test_tuning import csv_file, diagnostics, fixture, resources, sample_plan


class CampaignResourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        plan = sample_plan() | dict(configs=["compio:1"], connections=[2], workers=[1], rounds=1)
        self.db = fixture(self.root, plan, "calibration", 10000)
        self.unit = self.root / "calibration" / "c2-w1"
        self.out = self.root / "derived"
        csv_file(self.db, summarize.DB_HEADER, resources(summarize.DB_HEADER, range(9000, 13001, 200)))

    def archive(self, source=None, client_probes=None, db_probes=None):
        return campaign_resources.summarize_unit(self.unit, "read", source or self.db, self.out, client_probes, db_probes)

    def test_base_window_is_bounded_and_preserves_summary(self):
        entry = self.archive()
        self.assertNotIn("resource_windows", entry)
        self.assertEqual(entry["target_evidence"], "operator_selected_base_csv")
        self.assertEqual((entry["workload"], entry["client"], entry["inflight"], entry["concurrency"]),
                         ("read", "compio", 1, 2))
        self.assertEqual(set(p.name for p in self.out.iterdir()), {"db.csv", "timeseries.csv"})
        with (self.out / "db.csv").open(encoding="utf-8", newline="") as handle:
            times = [int(row["unix_ms"]) for row in csv.DictReader(handle)]
        raw = self.unit / "raw-read"
        row = summarize.load_rows(self.unit / "all-read.csv")[0]
        clock, _ = summarize.detect_clock_offset_ms(self.unit / "all-read.csv", "read", None)
        expected, _, _ = summarize.build_entries([row], summarize.load_db(self.db), raw, clock, None)
        full = next(iter(expected.values()))[0]
        for key in full.keys() - {"resource_windows"}:
            self.assertEqual(entry[key], full[key])
        self.assertEqual(times, list(range(10000, 11401, 200)))
        self.assertEqual(json.loads(json.dumps(entry, allow_nan=False)), entry)
        with self.assertRaisesRegex(ValueError, "须为空"):
            self.archive()

    def test_gzipped_base_with_sidecar_heap_and_paired_probes(self):
        diagnostics(self.db)
        compressed = self.db.with_suffix(".csv.gz")
        with self.db.open("rb") as source, gzip.open(compressed, "wb") as dest:
            shutil.copyfileobj(source, dest)
        self.db.unlink()
        path = self.unit / "run-read.txt"
        path.write_text(path.read_text(encoding="utf-8").replace("ALLOC_TIMESERIES=0", "ALLOC_TIMESERIES=1")
                        + f"CLIENT_PROBE_SCOPE_SHA256={'c'*64}\n",
                        encoding="utf-8")
        build = self.unit / "build-info.json"
        info = json.loads(build.read_text(encoding="utf-8"))
        build.write_text(json.dumps(info | {"mode":"allocations"}), encoding="utf-8")
        result = self.unit / "all-read.csv"
        row = summarize.load_rows(result)[0] | dict(alloc_count="8", alloc_bytes="128")
        raw = self.unit / "raw-read"
        for path in (result, raw / "round-1-compio-d1-c2.log"):
            csv_file(path, summarize.CSV_HEADER, [row])
        heap = [dict(zip(summarize.HEAP_HEADER, (t, t*1_000_000, i, 16*i), strict=True))
                for i,t in enumerate(range(10000,11601,200))]
        csv_file(raw / "heap-round-1-compio-d1-c2.csv", summarize.HEAP_HEADER, heap)
        probe_dirs = []
        for role in ("client", "database"):
            directory = self.root / role
            directory.mkdir()
            probes = {n: {"status":"missing_tool"} for n in paired_report.PERF}
            probes["libc"] = {"status":"not_requested"}
            (directory / "status.json").write_text(json.dumps(dict(role=role, interval_ms=200,
                cgroup_inode=2, scope_verified=True, scope_sha256="c"*64, db_observation_target="a"*64,
                started_unix_ms=9000, finished_unix_ms=13000, probes=probes)), encoding="utf-8")
            probe_dirs.append(directory)
        entry = self.archive(compressed, *probe_dirs)
        self.assertEqual(entry["target_evidence"], "postgres_diagnostics")
        self.assertEqual(set(p.name for p in self.out.iterdir()),
                         {"db.csv", "db.bottlenecks.jsonl.gz", "bottlenecks.csv", "heap-timeseries.csv", "timeseries.csv", "paired.csv"})
        db = summarize.load_db(self.out / "db.csv")
        with gzip.open(db_bottlenecks.archive_path(self.out / "db.csv"), "rt", encoding="utf-8", newline="") as f:
            aligned = list(db_bottlenecks.samples(f, db))
        self.assertEqual([s["unix_ms"] for s in aligned], db["unix_ms"])
        for filename in ("bottlenecks.csv","heap-timeseries.csv","paired.csv"):
            with (self.out / filename).open(encoding="utf-8", newline="") as f:
                self.assertTrue(any(csv.DictReader(f)))

    def test_missing_external_anchor_rejected_without_publication(self):
        for times, reason in [(range(10200,13001,200), "窗口前"), (range(9000,11201,200), "窗口后")]:
            with self.subTest(reason=reason):
                csv_file(self.db, summarize.DB_HEADER, resources(summarize.DB_HEADER, times))
                with self.assertRaisesRegex(ValueError, reason):
                    self.archive()
                self.assertEqual(list(self.out.iterdir()), [])

    def test_wrong_database_and_missing_sidecar_fail_closed(self):
        diagnostics(self.db, target="b"*64)
        with self.assertRaisesRegex(ValueError, "不同目标"):
            self.archive()
        self.assertEqual(list(self.out.iterdir()), [])
        db_bottlenecks.archive_path(self.db).unlink()
        with self.assertRaisesRegex(ValueError, "配套诊断"):
            self.archive()

    def test_misaligned_sidecar_or_unidentified_target_is_rejected(self):
        diagnostics(self.db)
        path = db_bottlenecks.archive_path(self.db)
        with gzip.open(path, "rt", encoding="utf-8") as source:
            header, *lines = source
        for problem in ("anchor","target"):
            changed = []
            for line in lines:
                record = json.loads(line)
                if problem == "anchor":
                    record["mono_ns"] += 1
                else:
                    record["postgres"] = {"pg_status":"unavailable"}
                changed.append(json.dumps(record) + "\n")
            with gzip.open(path, "wt", encoding="utf-8") as dest:
                dest.write(header)
                dest.writelines(changed)
            with self.subTest(problem=problem), self.assertRaisesRegex(ValueError, "锚点|数据库目标"):
                self.archive()
            self.assertEqual(list(self.out.iterdir()), [])

    def test_partial_run_and_unpaired_probes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "两端"):
            self.archive(client_probes=self.root)
        manifest = self.unit / "run-read.txt"
        manifest.write_text(manifest.read_text(encoding="utf-8").replace("COMPLETE_SOURCE_SHA256", "INCOMPLETE"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "完成记录"):
            self.archive()
        with self.assertRaisesRegex(ValueError, "阶段名"):
            campaign_resources.summarize_unit(self.unit, "../read", self.db, self.out, None, None)

    def test_copy_in_clips_outer_interval_and_excludes_between_segment_maintenance(self):
        directory = self.root / "copy"
        directory.mkdir()
        quota = summarize.FULL_TAIL_SAMPLES // 2
        plan = sample_plan() | dict(phase="copy_in", configs=["compio:1"], connections=[2],
                                    workers=[1], rounds=1, copy_in_rows=1, segment_batches=quota, warmup=0)
        db = fixture(directory, plan, "calibration", 10000)
        unit = db.parent / "c2-w1"
        result = unit / "all-copy_in.csv"
        template, = summarize.load_rows(result)
        raw = unit / "raw-copy_in"
        segments = raw / "segments-round-1-compio-d1-c2"
        segments.mkdir()
        histogram = copy_segments.Histogram()
        histogram.total, histogram.sum, histogram.maximum = quota, quota*10, 10
        histogram.buckets[10] = quota
        histogram.tail = [10] * copy_segments.EXACT_TAIL
        identity = [template[k] for k in summarize.CSV_HEADER[:6]]
        for name, start in (("warmup", 9000), ("000001", 10200), ("000002", 12200)):
            part = template | dict(started_unix_ms=start, finished_unix_ms=start+1000,
                                   completed=quota, latency_samples=quota, elapsed_ns=10**9, rate=quota,
                                   payload_bytes=quota*73, client_cores=0, client_us_per_query=0,
                                   user_cpu_s=0, sys_cpu_s=0)
            part.update(histogram.statistics(summarize.PERCENTILES))
            csv_file(segments / f"{name}.csv", summarize.CSV_HEADER, [part])
            (segments / f"{name}.hist.json").write_text(json.dumps(histogram.data()), encoding="utf-8")
            csv_file(segments / f"{name}.cpu.csv", summarize.TS_CLIENT_HEADER,
                     resources(summarize.TS_CLIENT_HEADER, range(start, start+1001, 200)))
        with (segments / "visible-rows.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(("segment","expected_rows","visible_rows"))
            writer.writerows((name, quota, quota) for name in ("warmup","000001","000002"))
        summarize.merge_copy([str(segments), "2", str(quota), "1", str(3*10**9), str(2*quota), *identity])
        shutil.copyfile(segments / "merged.csv", result)
        with (unit / "clock-offset-copy_in.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(("anchor", "client_send_ms", "db_ms", "client_receive_ms"))
            writer.writerows((t,t+i,t+i+1,t+i+2) for t in (9800,13800) for i in (0,3,6))
        times = range(9000, 14001, 200)
        data = list(resources(summarize.DB_HEADER, times))
        for row in data:
            if row["unix_ms"] >= 12000:
                row["cpu_usec"] += 100000000
        csv_file(db, summarize.DB_HEADER, data)
        entry = campaign_resources.summarize_unit(unit, "copy_in", db, self.out, None, None)
        self.assertEqual((entry["segments"], entry["window"], entry["db_cores"]), (2, 2, .1))
        with (self.out / "timeseries.csv").open(encoding="utf-8", newline="") as f:
            points = list(csv.DictReader(f))
        self.assertEqual({p["segment"] for p in points}, {"1","2"})


if __name__ == "__main__":
    unittest.main()
