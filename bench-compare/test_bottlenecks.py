"""验证诊断时序的身份、采样间隙和跨段归属。"""

import csv
import gzip
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import db_bottlenecks as detail
import summarize


class BottleneckReports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "db.bottlenecks.jsonl.gz"
        self.output = self.root / "report.csv"
        self.profile = {
            "format": detail.FORMAT,
            "period_ms": 1000,
            "cpu_mask_hex": "1",
            "pss": False,
            "devices": {"data": [], "wal": []},
        }
        self.rows = []
        self.identity = ("copy_in", "compio", "1", "1", "1", "1", 1)

    def add(self, tick, at, duration, writes, io_ms):
        self.rows.append(
            dict(
                tick=tick,
                unix_ms=at,
                end_ms=at + duration,
                mono_ns=at * 10**6,
                end_ns=(at + duration) * 10**6,
                kernel=dict(ios=writes, ms=io_ms),
                postgres={"pg_status": "ok", "pg_target_id": "a" * 64},
            )
        )

    def archive(self):
        with gzip.open(self.log, "wt", encoding="utf-8") as f:
            detail.record(f, self.profile)
            for r in self.rows:
                detail.record(f, r)
        return {
            "unix_ms": [r["unix_ms"] for r in self.rows],
            "monotonic_ns": [r["mono_ns"] for r in self.rows],
            "cpu_mask_hex": [1] * len(self.rows),
            detail.PROFILE_COLUMN: [detail.profile_id(self.profile)] * len(self.rows),
        }

    @staticmethod
    def metrics(first, last, seconds):
        a, b = (v["kernel"] for v in (first, last))
        yield ("device/8:0", "write_await_ms", b["ms"] - a["ms"], b["ios"] - a["ios"])
        yield ("device/8:0", "flush_await_ms", 0, 0)
        yield ("service", "cpu_pressure", None, None)

    def test_segments_exclude_maintenance_and_weight_io_by_completions(self):
        for sample in [
            (0, 1000, 20, 0, 0),
            (1, 2000, 20, 1, 100),
            (2, 2995, 20, 1, 100),
            (3, 4000, 20, 200, 9000),
            (4, 5000, 20, 300, 10000),
            (5, 6000, 20, 309, 10009),
        ]:
            self.add(*sample)
        self.profile["devices"] = {"data": ["8:0"], "wal": ["8:0"]}
        db = self.archive()
        windows = [(self.identity, 4, [(1000, 3000), (5000, 7000)])]
        with patch.object(detail, "interval_metrics", self.metrics):
            detail.write_report(self.log, db, windows, self.output)
        with self.output.open(encoding="utf-8", newline="") as f:
            rows = {r["metric"]: r for r in csv.DictReader(f)}
        self.assertEqual(rows["write_await_ms"]["samples"], "4")
        self.assertEqual(rows["write_await_ms"]["device_roles"], "data,wal")
        self.assertEqual(rows["write_await_ms"]["paired_intervals"], "2")
        self.assertAlmostEqual(float(rows["write_await_ms"]["weighted_mean"]), 10.9)
        self.assertEqual(float(rows["write_await_ms"]["interval_peak"]), 100)
        self.assertEqual(float(rows["write_await_ms"]["coverage"]), 0.5)
        self.assertEqual(rows["flush_await_ms"]["status"], "no_events")
        self.assertEqual(rows["flush_await_ms"]["weighted_mean"], "")
        self.assertEqual(rows["cpu_pressure"]["status"], "unavailable")
        self.assertEqual(rows["cpu_pressure"]["numerator"], "")

    def test_point_peak_keeps_waiter_on_first_sample(self):
        self.add(0, 1000, 10, 0, 0)
        self.add(1, 2000, 10, 0, 0)
        for index, item in enumerate(self.rows):
            item["postgres"].update(pg_lock_waiters=1 - index, pg_server_start_us=900)
        db = self.archive()
        with patch.object(detail.db_kernel, "indicators", return_value=[]):
            detail.write_report(self.log, db, [(self.identity, 2, [(1000, 3000)])], self.output)
        with self.output.open(encoding="utf-8", newline="") as f:
            row = next(r for r in csv.DictReader(f) if r["metric"] == "pg_lock_waiters_sample_mean")
        self.assertEqual((row["valid_points"], row["point_peak"], row["weighted_mean"]), ("2", "1", "0.0"))

    def test_missing_tick_prevents_differencing(self):
        for row in [(0, 1000, 20, 0, 0), (3, 4000, 20, 10, 300), (4, 5000, 20, 11, 301)]:
            self.add(*row)
        with patch.object(detail, "interval_metrics", self.metrics):
            detail.write_report(self.log, self.archive(), [(self.identity, 5, [(1000, 6000)])], self.output)
        with self.output.open(encoding="utf-8", newline="") as f:
            row = next(r for r in csv.DictReader(f) if r["metric"] == "write_await_ms")
        self.assertEqual((row["skipped_ticks"], row["status"], row["weighted_mean"]), ("2", "partial", "1.0"))

    def test_one_or_no_samples_never_implies_an_idle_server(self):
        self.add(0, 1000, 8, 0, 0)
        self.add(1, 2000, 8, 0, 0)
        detail.write_report(
            self.log,
            self.archive(),
            [(self.identity, 0.5, [(1000, 1500)]), ((*self.identity[:-1], 2), 0.5, [(4000, 4500)])],
            self.output,
        )
        with self.output.open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r["samples"] for r in rows], ["1", "0"])
        self.assertTrue(all(r["status"] == "insufficient_samples" and not r["weighted_mean"] for r in rows))

    def test_unrelated_or_incomplete_archive_preserves_existing_report(self):
        self.add(0, 1000, 20, 0, 0)
        self.add(1, 2000, 20, 0, 0)
        db = self.archive()
        self.output.write_text("original", encoding="utf-8")
        for changes in (
            {"unix_ms": [1000, 2001]},
            {"monotonic_ns": [10**9, 2 * 10**9 + 1]},
            {detail.PROFILE_COLUMN: ["f" * 64] * 2},
            {"unix_ms": [1000], "monotonic_ns": [10**9]},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                detail.write_report(self.log, db | changes, [], self.output)
            self.assertEqual(self.output.read_text(encoding="utf-8"), "original")

    def test_uncertain_clock_edges_are_excluded(self):
        alignment = summarize.ClockAlignment([0, 2000], [100, 2100], [9, 9])
        self.assertEqual(summarize.diagnostic_window({"started_unix_ms":1000, "finished_unix_ms":1200}, alignment),
                         (1110, 1290))
        self.assertEqual(summarize.diagnostic_window({"started_unix_ms":1000, "finished_unix_ms":1010}, alignment),
                         (1105, 1105))

    def test_primary_csv_accepts_legacy_and_checks_diagnostic_profile(self):
        path = self.root / "db.csv"

        def write(profiles):
            keys = [*summarize.DB_HEADER, *([detail.PROFILE_COLUMN] if profiles else [])]
            with path.open("w", encoding="utf-8", newline="") as f:
                out = csv.DictWriter(f, fieldnames=keys)
                out.writeheader()
                for i in range(2):
                    row = dict.fromkeys(keys, 1)
                    row.update(unix_ms=i + 1, monotonic_ns=(i + 1) * 10**6)
                    if profiles:
                        row[detail.PROFILE_COLUMN] = profiles[i]
                    out.writerow(row)

        write([])
        self.assertNotIn(detail.PROFILE_COLUMN, summarize.load_db(path))
        write(["a" * 64] * 2)
        self.assertEqual(summarize.load_db(path)[detail.PROFILE_COLUMN], ["a" * 64] * 2)
        write(["a" * 64, "b" * 64])
        with self.assertRaises(SystemExit):
            summarize.load_db(path)

    def test_gzipped_db_csv_and_archive_path_roundtrip(self):
        gz_path = self.root / "db.csv.gz"
        self.assertEqual(detail.archive_path(gz_path), self.root / "db.bottlenecks.jsonl.gz")
        self.assertEqual(detail.archive_path(self.root / "db.csv"), self.root / "db.bottlenecks.jsonl.gz")
        with gzip.open(gz_path, "wt", newline="", encoding="utf-8") as f:
            out = csv.DictWriter(f, fieldnames=summarize.DB_HEADER)
            out.writeheader()
            for i in range(2):
                row = dict.fromkeys(summarize.DB_HEADER, 1)
                row.update(unix_ms=i + 1, monotonic_ns=(i + 1) * 10**6)
                out.writerow(row)
        loaded = summarize.load_db(gz_path)
        self.assertEqual(loaded["unix_ms"], [1, 2])


if __name__ == "__main__":
    unittest.main()
