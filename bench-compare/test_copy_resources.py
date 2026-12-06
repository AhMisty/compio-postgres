"""用独立进程及重置间隙的合成计数，核实 COPY IN 的资源归因。"""

import csv
import json
import math
from pathlib import Path
import tempfile
import unittest

import summarize


def write_table(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        out = csv.DictWriter(f, fieldnames=header)
        out.writeheader()
        out.writerows(rows)


class CopyResources(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.directory = self.root / "segments-round-1-compio-d1-c1"
        self.directory.mkdir()
        plan = {"count": 2, "quota": 4, "wall_ns": 6_000_000_000}
        (self.directory / "round.json").write_text(json.dumps(plan), encoding="utf-8")
        self.row = dict.fromkeys(summarize.CSV_HEADER, "1")
        self.row.update(workload="copy_in", client="compio", completed="8", latency_samples="8",
                        started_unix_ms="1000", finished_unix_ms="7000", elapsed_ns="2000000000",
                        rate="4", payload_bytes="800")
        for n, start in enumerate([1000, 6000], start=1):
            part = self.row | dict(started_unix_ms=str(start), finished_unix_ms=str(start + 1000),
                                   elapsed_ns="1000000000", completed="4", latency_samples="4",
                                   rate="4.00", payload_bytes="400")
            stem = self.directory / f"{n:06d}"
            write_table(stem.with_suffix(".csv"), summarize.CSV_HEADER, [part])
            cpu = []
            for dt in (0, 200, 400, 600, 800, 1000):
                item = dict.fromkeys(summarize.TS_CLIENT_HEADER, 0)
                item.update(unix_ms=start + dt, monotonic_ns=dt * 1_000_000,
                            cpu_usec=dt * 200 + (10**9 if n == 1 else 0), rss_kib=1024 * (2*n-1),
                            rx_bytes=dt * 10, tx_bytes=dt * 20)
                cpu.append(item)
            write_table(stem.with_suffix(".cpu.csv"), summarize.TS_CLIENT_HEADER, cpu)
            heap = []
            for dt, objs in [(-50, 10), (50, 1000), (550, 1005), (1100, 2000)]:
                value = objs + (10**7 if n == 1 else 0)
                heap.append(dict(unix_ms=start + dt, monotonic_ns=(dt + 50) * 1_000_000,
                                 alloc_count=value, alloc_bytes=value * 64))
            write_table(stem.with_suffix(".heap.csv"), summarize.HEAP_HEADER, heap)
        times = list(range(920, 7400, 200))
        self.db = {k: [0.0] * len(times) for k in summarize.DB_HEADER}
        self.db.update(cpu_budget_cores=[1] * len(times), cpu_mask_hex=[1] * len(times), unix_ms=times, monotonic_ns=[v*1_000_000 for v in times],
                       cpu_usec=[v*100 + (10**10 if v >= 6120 else 0) for v in times],
                       user_usec=[v*70 + (7*10**9 if v >= 6120 else 0) for v in times],
                       sys_usec=[v*30 + (3*10**9 if v >= 6120 else 0) for v in times],
                       rx_bytes=[i * 2_097_152 + (10**11 if v >= 6120 else 0) for i, v in enumerate(times)],
                       tx_bytes=[i * 1_048_576 + (5 * 10**10 if v >= 6120 else 0) for i, v in enumerate(times)],
                       memory_kib=[1024 if v < 2020 or v > 6020 else 10**8 for v in times],
                       rss_sum_kib=[1024] * len(times), pss_sum_kib=[math.nan] * len(times))

    def test_metrics_only_cover_business_intervals(self):
        groups, alerts, ts = summarize.build_entries([self.row], self.db, self.root, 20, 1)
        ts = list(ts)
        entry = next(iter(groups.values()))[0]
        self.assertFalse(alerts)
        self.assertEqual(entry["segments"], 2)
        self.assertAlmostEqual(entry["db_cores"], .1)
        self.assertAlmostEqual(entry["db_user_cores"], .07)
        self.assertAlmostEqual(entry["db_sys_cores"], .03)
        self.assertAlmostEqual(entry["db_us"], 25000)
        self.assertAlmostEqual(entry["db_rx_bytes_per_query"], 2_621_440.0)
        self.assertAlmostEqual(entry["db_tx_bytes_per_query"], 1_310_720.0)
        self.assertAlmostEqual(entry["db_sample_coverage"], .8)
        self.assertEqual(entry["steady_rss_mib"], 2)
        self.assertEqual(entry["db_memory_mib"], 1)
        self.assertIsNone(entry["db_pss_sum_mib"])
        self.assertAlmostEqual(entry["inclusive_rate"], 8 / 6)
        self.assertAlmostEqual(entry["inclusive_payload_bytes_s"], 800 / 6)
        self.assertEqual({p["segment"] for p in ts}, {1, 2})
        for point in ts:
            self.assertAlmostEqual(point["client_cores"], .2)
            self.assertAlmostEqual(point["db_cores"], .1)
            self.assertAlmostEqual(point["db_rx_mib_s"], 10.0)
            self.assertAlmostEqual(point["db_tx_mib_s"], 5.0)
            self.assertEqual(point["db_memory_mib"], 1)

        dest = self.root / "heap-series.csv"
        summarize.write_heap_series([self.row], self.root, dest)
        with dest.open(newline="", encoding="utf-8") as f:
            samples = list(csv.DictReader(f))
        self.assertEqual([v["segment"] for v in samples], ["1", "2"])
        self.assertTrue(all(float(v["allocations_s"]) == 10 for v in samples))

    def test_one_saturated_segment_is_visible_in_a_partly_idle_round(self):
        self.db["cpu_usec"] = [v + max(0, t - 6120) * 900 for v, t in
                               zip(self.db["cpu_usec"], self.db["unix_ms"])]
        groups, warnings, _ = summarize.build_entries([self.row], self.db, self.root, 20, 1)
        entry = next(iter(groups.values()))[0]
        self.assertTrue(warnings)
        self.assertAlmostEqual(entry["db_cores"], .55)
        self.assertAlmostEqual(entry["db_peak_window_cores"], 1)
        self.assertAlmostEqual(entry["db_saturated_sample_fraction"], .5)
        self.assertEqual(entry["db_saturated"], 1)

    def test_each_segment_requires_its_own_cpu_file(self):
        (self.directory / "000002.cpu.csv").unlink()
        with self.assertRaises(SystemExit):
            summarize.build_entries([self.row], self.db, self.root, 20, 1)

    def test_two_database_samples_required_inside_each_segment(self):
        keep = [i for i,t in enumerate(self.db["unix_ms"]) if not 6120 < t < 7020]
        db = {k: [values[i] for i in keep] for k,values in self.db.items()}
        with self.assertRaises(SystemExit):
            summarize.build_entries([self.row], db, self.root, 20, 1)


if __name__ == "__main__":
    unittest.main()
