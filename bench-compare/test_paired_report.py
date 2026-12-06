"""用已知起点、收包延迟、缺项和清表空档验证配对计数的时间归属。"""

import csv
import json
from pathlib import Path
import tempfile
import unittest

import paired_report as report
import summarize


def write(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as dest:
        writer = csv.writer(dest)
        writer.writerow(header)
        writer.writerows(rows)


def metadata(role, statuses):
    return dict(role=role, interval_ms=1000, requested_seconds=30, started_unix_ms=10000,
                finished_unix_ms=45000, cgroup_inode=2, probes=statuses, scope_verified=True,
                scope_sha256="c"*64, db_observation_target="a"*64 if role == "database" else None)


def perf_samples(seconds, delay_ms=5, wall_shift=None):
    return [[10000 + s*1000 + delay_ms + (wall_shift or {}).get(s, 0),
             (s*1000+delay_ms)*report.MS, s, 100*s, 50 if s % 2 == 0 else 100] for s in seconds]


class PairedReportTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def perf(self, samples, status="ok", broken_tail=False):
        path = self.root / "syscalls.csv"
        write(path, report.PERF_FIELDS, samples)
        if broken_tail:
            with path.open("a", encoding="utf-8", newline="") as file:
                file.write("123,")
        meta = metadata("client", {"syscalls": {"status": status}})
        probe = report.Probe(self.root, meta, "syscalls")
        self.addCleanup(probe.close)
        return probe

    def test_delayed_perf_is_bounded_and_running_percentage_is_not_counted_twice(self):
        raw = perf_samples(range(1, 6))
        raw[1][0] += 500
        raw[1][1] += 500 * report.MS
        probe = self.perf(raw)
        values = report.Totals()
        probe.add_window(10500, 13500, values)
        row = values.result(probe, 3)
        self.assertEqual((row["perf_reported_events"], row["included_intervals"]), (500, 2))
        self.assertEqual((row["covered_seconds"], row["perf_weighted_running_pct"]), (2, "75.0000"))
        self.assertLess(row["perf_origin_width_ms"], 10)
        self.assertEqual(row["perf_min_running_pct"], 50)

    def test_uniform_delivery_delay_and_clock_jump_leave_ambiguous_boundaries_empty(self):
        for raw in (perf_samples(range(1, 6), 2500), perf_samples(range(1, 6), wall_shift={3: 2500})):
            with self.subTest(raw=raw):
                probe = self.perf(raw)
                values = report.Totals()
                probe.add_window(12100, 13900, values)
                row = values.result(probe, 1.8)
                self.assertIsNone(row["perf_reported_events"])
                self.assertEqual((row["covered_seconds"], row["window_status"]), (0, "no_coverage"))
                probe.close()

    def test_interrupted_prefix_recovers_valid_intervals_and_keeps_gap_missing(self):
        raw = perf_samples([1, 2, 5, 6])
        raw[-1][3] = 0
        probe = self.perf(raw, "interrupted", broken_tail=True)
        before = report.Totals()
        probe.add_window(9900, 14980, before)
        after = report.Totals()
        probe.add_window(14990, 16100, after)
        self.assertEqual((before.count, before.duration / report.SECOND), (300, 2))
        self.assertEqual((after.used, after.count), (1, 0))
        self.assertEqual(after.result(probe, 1.11)["probe_status"], "interrupted")
        self.assertEqual(before.boundary, 1)
        probe.close()
        rerun = self.perf(raw)
        values = report.Totals()
        rerun.add_window(9900, 16600, values)
        self.assertEqual((values.gaps, values.used), (1, 3))

    def test_libc_uses_consecutive_receipts_skips_missing_snapshots_and_resets(self):
        path = self.root / "libc.csv"
        pairs = [(1, 5, 10), (2, 5, 10), (4, 500, 1100), (5, 4, 9), (6, 7, 17)]
        write(path, report.LIBC_FIELDS, [[10000+s*1000, s*report.SECOND, n, b] for s, n, b in pairs])
        meta = metadata("database", {"libc": {"status": "interrupted"}})
        probe = report.Probe(self.root, meta, "libc")
        self.addCleanup(probe.close)
        totals = report.Totals()
        probe.add_window(10000, 16900, totals)
        row = totals.result(probe, 6.9)
        self.assertEqual((row["time_basis"], row["libc_entry_calls"], row["libc_requested_bytes"]),
                         ("receipt_time", 3, 8))
        self.assertEqual((row["included_intervals"], row["excluded_gap_intervals"], row["counter_resets"]), (2, 1, 1))

    def test_missing_perf_report_followed_by_final_short_read_has_no_false_duration(self):
        raw = perf_samples([1, 2])
        raw.append([13205, 3205*report.MS, "3.2", "19", 100])
        write(self.root / "syscalls.csv", report.PERF_FIELDS, raw)
        for status, k, expected in [("interrupted", None, 0), ("unavailable_or_partial", 1, 2)]:
            spec = {"status": status}
            if k is not None:
                spec["invalid_samples"] = k
            probe = report.Probe(self.root, metadata("client", {"syscalls": spec}), "syscalls")
            self.addCleanup(probe.close)
            values = report.Totals()
            probe.add_window(9900, 13500, values)
            row = values.result(probe, 3.6)
            self.assertEqual(row["perf_reported_events"], 319)
            self.assertIsNone(row["covered_seconds"])
            self.assertEqual(row["covered_lower_seconds"], expected)
            self.assertEqual(row["covered_upper_seconds"], 3.2)
            self.assertIsNone(row["perf_weighted_running_pct"])

    def test_controlled_stop_uses_recorded_zero_rejections_and_launch_bound(self):
        raw = perf_samples([1, 2, 3], delay_ms=3)
        write(self.root / "syscalls.csv", report.PERF_FIELDS, raw)
        stats = dict(status="interrupted", reason="SIGTERM", samples=3, invalid_samples=0,
                     launch_monotonic_ns=0, first_received_monotonic_ns=raw[0][1],
                     last_received_unix_ms=raw[-1][0], last_received_monotonic_ns=raw[-1][1])
        meta = metadata("client", {"syscalls": stats})
        meta["started_unix_ms"] -= 5000
        probe = report.Probe(self.root, meta, "syscalls")
        self.addCleanup(probe.close)
        totals = report.Totals()
        probe.add_window(10500, 13500, totals)
        row = totals.result(probe, 3)
        self.assertEqual((row["probe_status"], row["collector_invalid_samples"]), ("interrupted", 0))
        self.assertEqual((row["perf_reported_events"], row["covered_seconds"]), (500, 2))
        self.assertLess(row["perf_origin_width_ms"], 10)
        stats["last_received_monotonic_ns"] += 1
        with self.assertRaisesRegex(ValueError, "接收端点"):
            report.Probe(self.root, meta, "syscalls")

    def test_complete_copy_stage_uses_db_clock_and_excludes_maintenance(self):
        run, client, db = (self.root / name for name in ("run", "client", "db"))
        for path in (run, client, db):
            path.mkdir()
        phase = "copy_in"
        all_rows = run / "all-copy_in.csv"
        base = dict.fromkeys(summarize.CSV_HEADER, "0")
        n = summarize.FULL_TAIL_SAMPLES
        base.update(workload=phase, client="compio", connections="1", workers="1", inflight="1", concurrency="1",
                    completed=str(n), latency_samples=str(n), payload_bytes=str(n*73),
                    elapsed_ns=str(10 * report.SECOND), rate=str(n//10), max_ns="5", started_unix_ms="12200",
                    finished_unix_ms="27200", alloc_count="", alloc_bytes="")
        write(all_rows, summarize.CSV_HEADER, [list(base.values())])
        (run / "run-copy_in.txt").write_text(
            "PHASE=copy_in\nworkload=copy_in\nCONFIGS=compio:1\nCONNECTIONS=1\nWORKERS=1\nROUNDS=1\n"
            "MIN_SAMPLES=100000000\nSECONDS=1\nMAX_SECONDS=150\nCOPY_IN_ROWS=1\nCOPY_OUT_ROWS=1\n"
            f"CLIENT_PROBE_SCOPE_SHA256={'c'*64}\nDB_OBSERVATION_TARGET={'a'*64}\n",
            encoding="utf-8",
        )
        d = run / "raw-copy_in" / "segments-round-1-compio-d1-c1"
        d.mkdir(parents=True)
        plan = {"count": 2, "quota": n//2, "wall_ns": 15*report.SECOND}
        (d / "round.json").write_text(json.dumps(plan), encoding="utf-8")
        for i, start in enumerate((12200,22200), 1):
            part = base | dict(started_unix_ms=str(start), finished_unix_ms=str(start+5000),
                               completed=str(n//2), latency_samples=str(n//2), elapsed_ns=str(5*report.SECOND))
            write(d / f"{i:06d}.csv", summarize.CSV_HEADER, [list(part.values())])
        anchors = [[t,t+i,t+i+4000,t+i+2] for t in (10000,35000) for i in (0,3,6)]
        write(run / "clock-offset-copy_in.csv", ["anchor","client_send_ms","db_ms","client_receive_ms"], anchors)
        client_meta = {name: {"status":"missing_tool"} for name in report.PERF}
        (client / "status.json").write_text(
            json.dumps(metadata("client", client_meta | {"libc": {"status":"not_requested"}})),
            encoding="utf-8",
        )
        db_meta = client_meta | {"libc": {"status":"interrupted"}}
        (db / "status.json").write_text(json.dumps(metadata("database", db_meta)), encoding="utf-8")
        write(db / "libc.csv", report.LIBC_FIELDS,
              [[14000+s*1000, s*report.SECOND, 1000*min(s,10)+s, 12*s] for s in range(1,21)])
        out = self.root / "out.csv"
        report.report(all_rows, client, db, out)
        with out.open(encoding="utf-8", newline="") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 7)
        self.assertTrue(all(r["perf_reported_events"] == "" for r in rows))
        # 每个 5 秒段内有 5 个接收时刻和 4 个完整差分。清表区间的增量不能进入业务总数。
        self.assertEqual((rows[-1]["libc_entry_calls"], rows[-1]["libc_requested_bytes"]), ("4008", "96"))
        self.assertEqual(float(rows[-1]["covered_seconds"]), 8)

        # 同一运行可另采客户端动态 libc。两端统计各自保留，独立于 Rust/Go 的堆计数。
        client_meta["libc"] = {"status":"ok", "samples":20, "invalid_samples":0}
        (client / "status.json").write_text(json.dumps(metadata("client", client_meta)), encoding="utf-8")
        write(client / "libc.csv", report.LIBC_FIELDS,
              [[10000+s*1000, s*report.SECOND, 2*s, 20*s] for s in range(1,21)])
        extra = self.root / "with-client-libc.csv"
        report.report(all_rows, client, db, extra)
        with extra.open(encoding="utf-8", newline="") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 8)
        by_role = {r["role"]: (r["libc_entry_calls"], r["libc_requested_bytes"])
                   for r in rows if r["probe"] == "libc"}
        self.assertEqual(by_role, {"client": ("16","160"), "database": ("4008","96")})

        # 时间、角色与计数全都匹配时，独立目标身份仍须一致。
        for directory, key in ((client, "scope_sha256"), (db, "db_observation_target")):
            status_file = directory / "status.json"
            original = json.loads(status_file.read_text(encoding="utf-8"))
            try:
                for change in ({key: "d" * 64}, {key: None}, {"scope_verified": False}):
                    status_file.write_text(json.dumps(original | change), encoding="utf-8")
                    with self.subTest(role=directory.name, change=change), self.assertRaisesRegex(ValueError, "目标身份"):
                        report.report(all_rows, client, db, self.root / "wrong.csv")
                    self.assertFalse((self.root / "wrong.csv").exists())
            finally:
                status_file.write_text(json.dumps(original), encoding="utf-8")

    def test_interrupted_all_zero_libc_archive_has_no_matching_evidence(self):
        write(self.root / "libc.csv", report.LIBC_FIELDS,
              [[10000+s*1000, s*report.SECOND, 0, 0] for s in range(1,5)])
        meta = metadata("database", {"libc": {"status":"interrupted"}})
        probe = report.Probe(self.root, meta, "libc")
        self.addCleanup(probe.close)
        values = report.Totals()
        probe.add_window(10500, 14500, values)
        row = values.result(probe, 4)
        self.assertIsNone(row["libc_entry_calls"])
        self.assertEqual((row["probe_reason"], row["coverage"]), ("no_matching_calls", "0.000000000"))


if __name__ == "__main__":
    unittest.main()
