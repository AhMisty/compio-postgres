"""使用合成计数测试报告验收条件，夹具仅写入临时目录。"""

from bisect import bisect_right
import csv
import json
import runpy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import copy_segments
import summarize


def sample():
    row = dict.fromkeys(summarize.CSV_HEADER, "1")
    row.update(workload="read", client="compio", completed="100000000",
               latency_samples="100000000", rate="50000000.00", elapsed_ns="2000000000",
               started_unix_ms="1000", finished_unix_ms="3100", payload_bytes="400000000",
               max_ns="100", client_us_per_query="0.020", alloc_count="", alloc_bytes="")
    for rank, (name, _, _) in enumerate(summarize.PERCENTILES, 10):
        row[f"{name}_ns"] = str(rank)
    return row


class SummaryTests(unittest.TestCase):
    def test_sample_gate_uses_monotonic_duration(self):
        row = sample()
        summarize.validate_samples(row)
        summarize.validate_samples(row | {"p50_ns": "0"})
        with self.assertRaises(SystemExit):
            summarize.validate_samples(row | {"workload": "tls_connect"})
        for changes in ({"latency_samples": "99999999"}, {"completed": "100000001"},
                        {"rate": "47619047.62"}, {"p99_ns": "200"}, {"mean_ns": "101"},
                        {"rss_kib": "-1"}, {"sys_cpu_s": "NaN"}, {"client_us_per_query": "2"},
                        {"rx_bytes_per_query": "inf"}, {"alloc_count": "12"}, {"payload_bytes": "4"}):
            with self.subTest(changes=changes), self.assertRaises(SystemExit):
                summarize.validate_samples(row | changes)
        with self.assertRaises(SystemExit):
            summarize.validate_samples(row | {"finished_unix_ms": "999"})

    def test_uniform_floor_counts_observations_for_every_formal_round(self):
        d1_ok = sample() | {"inflight": "1", "concurrency": "1"}
        d64_ok = sample() | {"inflight": "64", "concurrency": "64"}
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "parameters"
            manifest.write_text(
                "PHASE=read\nworkload=read\nCONFIGS=compio:1,compio:64\nROUNDS=2\nORDER_SEED=0\n"
                "CONNECTIONS=1\nWORKERS=1\nMIN_SAMPLES=auto\nSECONDS=2\nMAX_SECONDS=10\nCOPY_OUT_ROWS=200000\n",
                encoding="utf-8",
            )
            order = [
                summarize.round_order("compio:1,compio:64", 1, "0", "read", r)
                for r in (1, 2)
            ]
            by_spec = {"compio:1": d1_ok, "compio:64": d64_ok}
            rows = [by_spec[s] for seq in order for s in seq]
            self.assertEqual(summarize.check_phase(rows, manifest), (200000, False))
            # 各深度和构建模式的正式轮均逐条验证直方图观测数。
            short = d1_ok | dict(completed="1000", latency_samples="1000", payload_bytes="4000",
                                 rate="500.00", client_us_per_query="2000.000")
            for depth in ("1", "64"):
                bad = short | {"inflight": depth, "concurrency": depth}
                with self.subTest(depth=depth), self.assertRaises(SystemExit):
                    summarize.check_phase([bad if s == "compio:"+depth else by_spec[s] for seq in order for s in seq], manifest)
            for workload in ("copy_in", "copy_out", "write", "tls_connect", "tls", "concurrency"):
                unit_bytes = {"write": 12, "tls_connect": 0}.get(workload, 4)
                with self.subTest(workload=workload), self.assertRaises(SystemExit):
                    summarize.validate_samples(short | dict(workload=workload, payload_bytes=str(1000 * unit_bytes)), 1)

    def test_point_backends_can_fill_four_connections_on_a_thirty_cpu_server(self):
        db = dict(monotonic_ns=[i*10**9 for i in range(6)],
                  cpu_usec=[i*3_990_000 for i in range(6)])
        fraction = lambda w, c=4, hi=5, seconds=5: summarize.point_backend_fraction(db, 0, hi, w, c, 30, seconds)
        for w in ("read", "tls", "concurrency"):
            self.assertEqual(fraction(w), 1.0)
            self.assertEqual(fraction(w, 16), 0.0)
        for w in ("tls_connect", "write", "copy_in", "copy_out"):
            self.assertIsNone(fraction(w))
        self.assertIsNone(fraction("read", 30))
        self.assertIsNone(fraction("read", hi=2))
        self.assertIsNone(fraction("tls", seconds=10))
        self.assertTrue(summarize.any_backend_hint([None, .8]))
        self.assertIsNone(summarize.any_backend_hint([.2, None]))
        self.assertFalse(summarize.any_backend_hint([.1, .4]))

    def test_copy_counts_match_encoded_identifiers_and_full_exports(self):
        row = dict(workload="copy_in", completed=str(2 * 100_009), latency_samples="2")
        encoded = sum(72 + len(str(i % 100_000 + 1)) for i in range(100_009))
        summarize.check_payload(row | {"payload_bytes": str(2 * encoded)}, 100_009, 0)
        row = dict(workload="copy_out", completed="202")
        row["payload_bytes"] = str(2 * sum(72 + len(str(i)) for i in range(1, 102)))
        summarize.check_payload(row, 0, 101)
        for changes in ({"completed": "201"}, {"payload_bytes": "0"}):
            with self.assertRaises(SystemExit):
                summarize.check_payload(row | changes, 0, 101)

    def test_segment_buckets_sum_and_exact_tail_describe_the_same_observations(self):
        limits = copy_segments.LOWER_BOUNDS
        self.assertEqual([bisect_right(limits, x) - 1 for x in (1023, 1024, 1031, 1032, 2**64-1)],
                         [1023, 1024, 1024, 1025, len(limits)-1])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hist.json"
            for n in (8, copy_segments.EXACT_TAIL + 2):
                hist = copy_segments.Histogram()
                hist.total, hist.maximum, hist.sum = n, 1032, 1032 * n
                hist.tail = [1032] * min(n, copy_segments.EXACT_TAIL)
                hist.buckets[1025] = n
                row = hist.statistics(summarize.PERCENTILES)
                data = hist.data()
                path.write_text(json.dumps(data), encoding="utf-8")
                copy_segments.Histogram().add(path, row, n, summarize.PERCENTILES)
                for bad in (1024, 1026):
                    buckets = data["buckets"].copy()
                    buckets[1025] -= 1
                    buckets[bad] += 1
                    path.write_text(json.dumps(data | {"buckets": buckets}), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        copy_segments.Histogram().add(path, row, n, summarize.PERCENTILES)
                for invalid in ("-1", hist.sum + 0.5, True):
                    path.write_text(json.dumps(data | {"sum": invalid}), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        copy_segments.Histogram().add(path, row, n, summarize.PERCENTILES)

    def test_matrix_requires_every_round(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "parameters"
            manifest.write_text("workload=read\nCONFIGS=compio:1\nROUNDS=2\nCONNECTIONS=1\n"
                                "WORKERS=1\nMIN_SAMPLES=100000000\nSECONDS=2\nMAX_SECONDS=10\nCOPY_OUT_ROWS=200000\n",
                                encoding="utf-8")
            with self.assertRaises(SystemExit):
                summarize.check_phase([sample()], manifest)
            self.assertEqual(summarize.check_phase([sample(), sample()], manifest), (200000, False))

    def test_seeded_comparisons_are_counterbalanced_and_replayed(self):
        configs = "tokio:1,compio:1,compio:8,pgx:8,pgx:1"
        reverse_list = ",".join(reversed(configs.split(",")))
        plan = [summarize.round_order(configs, 2, "9", "read", n) for n in range(1, 5)]
        for index in (0, 2):
            self.assertEqual(plan[index], list(reversed(plan[index+1])))
            self.assertEqual(plan[index], summarize.round_order(reverse_list, 2, "9", "read", index+1))
            self.assertCountEqual(plan[index], configs.split(","))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "run-read.txt"
            meta = (f"PHASE=read\nworkload=read\nCONFIGS={configs}\nROUNDS=4\nORDER_SEED=9\n"
                    "CONNECTIONS=2\nWORKERS=1\nMIN_SAMPLES=100000000\nSECONDS=2\nMAX_SECONDS=10\nCOPY_OUT_ROWS=200000\n")
            path.write_text(meta, encoding="utf-8")
            rows = []
            for run in plan:
                for item in run:
                    client, depth = item.split(":")
                    rows.append(sample() | dict(client=client, inflight=depth, connections="2",
                                                concurrency=str(2*int(depth)),
                                                alloc_count="0" if client == "pgx" else "",
                                                alloc_bytes="0" if client == "pgx" else ""))
            summarize.check_phase(rows, path)
            rows[0], rows[1] = rows[1], rows[0]
            with self.assertRaises(SystemExit):
                summarize.check_phase(rows, path)
            path.write_text(meta.replace("ROUNDS=4", "ROUNDS=3"), encoding="utf-8")
            with self.assertRaises(SystemExit):
                summarize.check_phase(rows, path)

    def test_budget_intersects_affinity_cpuset_and_ancestor_quotas(self):
        capacity = runpy.run_path(str(Path(__file__).with_name("db_monitor.py")))["cpu_capacity"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parent = root / "parent"
            service = parent / "postgres.service"
            service.mkdir(parents=True)
            (service / "cpuset.cpus.effective").write_text("2-4", encoding="utf-8")
            (service / "cpu.max").write_text("max 100000", encoding="utf-8")
            (parent / "cpu.max").write_text("150000 100000", encoding="utf-8")
            allowed = {11: {1, 2, 3}, 12: {3, 4, 5}}
            self.assertEqual(capacity(service, set(allowed), root, allowed.__getitem__),
                             ({2, 3, 4}, 1.5))
            (parent / "cpu.max").write_text("max 100000", encoding="utf-8")
            self.assertEqual(capacity(service, set(allowed), root, allowed.__getitem__),
                             ({2, 3, 4}, 3.0))

    def test_bad_client_sample_cannot_be_silently_dropped(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cpu.csv"
            header = summarize.TS_CLIENT_HEADER
            with path.open("w", encoding="utf-8", newline="") as out:
                writer = csv.DictWriter(out, fieldnames=header)
                writer.writeheader()
                writer.writerow(dict.fromkeys(header, 1))
                writer.writerow(dict.fromkeys(header, 2) | {"sys_usec": "invalid"})
                writer.writerow(dict.fromkeys(header, 3))
            with self.assertRaises(SystemExit):
                list(summarize.client_samples(path))

    def test_lost_network_counter_cannot_be_reported_as_zero_traffic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "ts.csv"
            h = summarize.TS_CLIENT_HEADER
            rows = [dict.fromkeys(h, i) for i in (1, 2, 3)]
            rows[-1]["rx_bytes"] = 0
            with path.open("w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=h)
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaisesRegex(SystemExit, "倒退"):
                list(summarize.client_samples(path))
            for net_field in ("rx_bytes", "tx_bytes"):
                db_path = root / f"db-{net_field}.csv"
                db_rows = []
                for idx in (1, 2, 3):
                    item = dict.fromkeys(summarize.DB_HEADER, idx * 10)
                    item.update(
                        unix_ms=1000 + idx * 200,
                        monotonic_ns=(1000 + idx * 200) * 1_000_000,
                        cpu_budget_cores=8,
                        cpu_mask_hex="ff",
                    )
                    db_rows.append(item)
                db_rows[-1][net_field] = 0
                with db_path.open("w", encoding="utf-8", newline="") as f:
                    writer = csv.DictWriter(f, fieldnames=summarize.DB_HEADER)
                    writer.writeheader()
                    writer.writerows(db_rows)
                with self.subTest(net_field=net_field), self.assertRaisesRegex(SystemExit, "倒退"):
                    summarize.load_db(db_path)
        client = runpy.run_path(str(Path(__file__).with_name("client_monitor.py")))
        with self.assertRaisesRegex(SystemExit, "接口计数不可用"):
            client["net_bytes"]("not-a-benchmark-interface")
        db_mon = runpy.run_path(str(Path(__file__).with_name("db_monitor.py")))
        with self.assertRaisesRegex(SystemExit, "接口计数不可用"):
            db_mon["net_bytes"]("not-a-benchmark-interface")

    def test_measured_clock_drift_is_interpolated_and_never_overridden(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = directory / "clock-offset-read.csv"
            with path.open("w", encoding="utf-8", newline="") as out:
                writer = csv.writer(out)
                writer.writerow(("anchor", "client_send_ms", "db_ms", "client_receive_ms"))
                for base, offset in ((1000, 10), (3000, 30)):
                    for i in range(3):
                        start = base + i * 4
                        writer.writerow((base, start, start + offset + 1, start + 2))
            input_path = directory / "all-read.csv"
            alignment, _ = summarize.detect_clock_offset_ms(input_path, "read", None)
            self.assertEqual(summarize.db_time(2005, alignment), 2025)
            self.assertEqual(summarize.client_time(2025, alignment), 2005)
            with self.assertRaises(SystemExit):
                summarize.db_time(5000, alignment)
            with self.assertRaises(SystemExit):
                summarize.detect_clock_offset_ms(input_path, "read", 0)

    def test_database_budget_cannot_be_inflated_by_reporter(self):
        database = dict(cpu_budget_cores=[2.5, 2.5])
        self.assertEqual(summarize.measured_cpu_budget(database), 2.5)
        with self.assertRaises(SystemExit):
            summarize.measured_cpu_budget(database, 12)
        with self.assertRaises(SystemExit):
            summarize.measured_cpu_budget(dict(cpu_budget_cores=[2.5, 4]))

    def test_heap_series_requires_coverage_and_monotonic_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trace = root / "heap-round-1-compio-d1-c1.csv"
            row = sample() | {"alloc_count": "20", "alloc_bytes": "2000"}
            records = [[900, 0, 0, 0], [1100, 200000000, 12, 1200],
                       [1300, 400000000, 14, 1400], [3200, 2300000000, 32, 3200]]
            with trace.open("w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(summarize.HEAP_HEADER)
                writer.writerows(records)
            output = root / "combined.csv"
            summarize.write_heap_series([row], root, output)
            baseline = output.read_bytes()
            with output.open(encoding="utf-8", newline="") as f:
                series = list(csv.DictReader(f))
            self.assertEqual([r["allocations_s"] for r in series], ["10.0"])
            for invalid in (records[:-1], records[:2] + [[1200, 210000000, 1, 1000]] + records[2:]):
                with trace.open("w", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerow(summarize.HEAP_HEADER)
                    writer.writerows(invalid)
                with self.assertRaises(SystemExit):
                    summarize.write_heap_series([row], root, output)
                self.assertEqual(output.read_bytes(), baseline)

    def test_summary_keeps_unavailable_allocation_metrics_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            times = list(range(800, 3400, 200))
            tables = []
            for header in (summarize.DB_HEADER, summarize.TS_CLIENT_HEADER):
                table = {key: [100] * len(times) for key in header}
                table.update(unix_ms=times, monotonic_ns=[t * 1000000 for t in times],
                             cpu_usec=[t * 100 for t in times], user_usec=[t * 60 for t in times],
                             sys_usec=[t * 40 for t in times])
                tables.append(table)
            database, client = tables
            database["cpu_budget_cores"] = [8] * len(times)
            database["cpu_mask_hex"] = [255] * len(times)
            database["rx_bytes"] = [1000 + i * 2097152 for i in range(len(times))]
            database["tx_bytes"] = [2000 + i * 1048576 for i in range(len(times))]
            database["host_iowait_jiffies"] = [100 + i * 5 for i in range(len(times))]
            database["host_softirq_jiffies"] = [100 + i * 10 for i in range(len(times))]
            client["host_iowait_jiffies"] = [100 + i * 2 for i in range(len(times))]
            client["host_softirq_jiffies"] = [100 + i * 4 for i in range(len(times))]
            # 单 tick PID 变动导致的偶发 NaN 仍保留有限样本中位数（>=80% 有效）；
            # 大比例缺失（<80% 有效）时汇总字段必须置空。
            database["rss_sum_kib"][2] = float("nan")
            for idx in (2, 4, 6):
                database["pss_sum_kib"][idx] = float("nan")
            with (root / "ts-round-1-compio-d1-c1.csv").open("w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(client)
                writer.writerows(zip(*client.values()))
            with patch.object(summarize, "HOST_JIFFIES_HZ", 100.0):
                groups, warnings, series = summarize.build_entries([sample()], database, root, 0, 8)
                first_point = next(series, None)
                self.assertIsNotNone(first_point)
                self.assertAlmostEqual(first_point["client_host_iowait_cores"], 0.1)
                self.assertAlmostEqual(first_point["client_host_softirq_cores"], 0.2)
                self.assertAlmostEqual(first_point["db_host_iowait_cores"], 0.25)
                self.assertAlmostEqual(first_point["db_host_softirq_cores"], 0.5)
                self.assertAlmostEqual(first_point["db_rx_mib_s"], 10.0)
                self.assertAlmostEqual(first_point["db_tx_mib_s"], 5.0)
                series.close()
                _, _, ts_for_disk = summarize.build_entries([sample()], database, root, 0, 8)
                ts_path = root / "timeseries.csv"
                self.assertGreater(summarize.write_timeseries(ts_for_disk, ts_path), 0)
                with ts_path.open(encoding="utf-8", newline="") as f:
                    disk_points = list(csv.DictReader(f))
                self.assertTrue(disk_points)
                for pt in disk_points:
                    self.assertAlmostEqual(float(pt["db_rx_mib_s"]), 10.0)
                    self.assertAlmostEqual(float(pt["db_tx_mib_s"]), 5.0)
                # 验证显式 client_hz 覆盖（例如跨主机报告生成时读取 CLIENT_CLK_TCK=250）。
                groups_250, _, series_250 = summarize.build_entries(
                    [sample()], database, root, 0, 8, client_hz=250.0
                )
                point_250 = next(series_250, None)
                self.assertIsNotNone(point_250)
                self.assertAlmostEqual(point_250["client_host_iowait_cores"], 0.04)
                self.assertAlmostEqual(point_250["client_host_softirq_cores"], 0.08)
                self.assertAlmostEqual(point_250["db_host_iowait_cores"], 0.25)
                series_250.close()
                self.assertAlmostEqual(
                    summarize.summarize_groups(groups_250)[0]["client_host_iowait_cores"], 0.04
                )
            self.assertFalse(warnings)
            path = root / "summary.csv"
            summarized = summarize.summarize_groups(groups)
            summarize.write_summary(summarized, path, "read", 200000)
            tables_md = root / "tables.md"
            summarize.write_tables(summarized, warnings, "0.0 ms", tables_md, "read")
            tables_text = tables_md.read_text(encoding="utf-8")
            self.assertIn("DB RX/TX B/op", tables_text)
            self.assertIn("| 0.2/0.1 |", tables_text)
            with path.open(encoding="utf-8", newline="") as f:
                row = next(csv.DictReader(f))
            self.assertEqual(row["sample_unit"], "query")
            self.assertEqual(row["payload_bytes_s"], "200000000.000")
            self.assertEqual(row["allocs_per_op"], "")
            self.assertEqual(row["db_pss_sum_mib"], "")
            self.assertTrue(row["db_rss_sum_mib"])
            self.assertEqual(row["client_host_iowait_cores"], "0.100")
            self.assertEqual(row["client_host_softirq_cores"], "0.200")
            self.assertEqual(row["db_host_iowait_cores"], "0.250")
            self.assertEqual(row["db_host_softirq_cores"], "0.500")
            self.assertAlmostEqual(float(row["db_rx_bytes_per_query"]), 0.2, places=1)
            self.assertAlmostEqual(float(row["db_tx_bytes_per_query"]), 0.1, places=1)
            for workload, depth, per_stmt in (("copy_out", 1, False), ("copy_in", 1, False), ("write", 1, False),
                                               ("tls_connect", 1, False), ("read", 1, False), ("read", 8, True),
                                               ("tls", 64, True)):
                item = summarize.summarize_groups(groups)[0] | dict(client="pgx", workload=workload, inflight=depth)
                lines = []
                summarize.append_throughput_rows(lines, [item])
                expected_name = "pgx (Go, per-stmt Sync)" if per_stmt else "pgx (Go)"
                self.assertIn(f"| {expected_name} |", lines[-1])
            for client_name, expected_display in (
                ("compio-group", "compio-postgres (SyncMode::GroupStream, 1 Sync)"),
                ("pgx-group", "pgx (Go, pgconn 1 Sync)"),
            ):
                item = summarize.summarize_groups(groups)[0] | dict(client=client_name, workload="read", inflight=64)
                lines = []
                summarize.append_throughput_rows(lines, [item])
                self.assertIn(f"| {expected_display} |", lines[-1])
                self.assertEqual(summarize.protocol_policy(client_name, "read"), ("3.2", ""))
            for client_name, unit in (("pgx", "authenticated_connection"), ("seaorm", "orm_ready")):
                summaries = summarize.summarize_groups(groups)
                summaries[0].update(workload="tls_connect", client=client_name)
                summarize.write_summary(summaries, path, "tls_connect", 200000)
                with path.open(encoding="utf-8", newline="") as file:
                    connection = next(csv.DictReader(file))
                self.assertEqual(connection["sample_unit"], unit)
                self.assertEqual(connection["wire_request"], "3.2" if client_name == "pgx" else "3.0")
                self.assertEqual(connection["tls_auth_policy"], "SCRAM-SHA-256-PLUS" if client_name == "pgx" else "SCRAM-SHA-256")
                self.assertEqual(connection["sql_statements_s"], "")
                self.assertEqual(connection["requests_s"], row["requests_s"])
            copy_entries = [groups[next(iter(groups))][0] | dict(
                workload="copy_in", completed=100_000_000, latency_samples=100_000,
                rate=50_000_000.0, inclusive_rate=40_000_000.0, inclusive_batches_s=40_000.0,
                inclusive_payload_bytes_s=3_000_000_000.0, segments=10,
            )]
            copy_summaries = summarize.summarize_groups({("copy_in", "compio", 1, 1): copy_entries})
            summarize.write_summary(copy_summaries, path, "copy_in", 200000, copy_in_rows=1000)
            with path.open(encoding="utf-8", newline="") as file:
                copy_row = next(csv.DictReader(file))
            self.assertEqual(copy_row["sample_unit"], "committed_row")
            self.assertEqual(copy_row["requests_s"], "50000.000")
            self.assertEqual(copy_row["inclusive_batches_s"], "40000.000")
            self.assertEqual(copy_row["resolvable_p99999"], "1")
            self.assertEqual(copy_row["resolvable_p999999"], "0")
            self.assertEqual(copy_row["p999999_us"], "")
            self.assertEqual(summarize.protocol_policy("pgx-tx-pipeline", "write"), ("3.2", ""))
            self.assertEqual(summarize.DISPLAY["pgx-tx-pipeline"], "pgx (Go, pgconn pipeline tx, 1 RTT)")

    def test_verify_db_cpu_affinity_enforces_declared_mask_and_client_disjointness(self):
        database = {"cpu_mask_hex": [0x0c]}  # 对应逻辑 CPU 2,3
        summarize.verify_db_cpu_affinity({"CPG_DB_CPUS": "2-5", "CLIENT_CPUS": "0,1"}, database)
        with self.assertRaisesRegex(SystemExit, "越出声明"):
            summarize.verify_db_cpu_affinity({"CPG_DB_CPUS": "2", "CLIENT_CPUS": "0,1"}, database)
        with self.assertRaisesRegex(SystemExit, "重叠"):
            summarize.verify_db_cpu_affinity({"CPG_DB_CPUS": "2-5", "CLIENT_CPUS": "1,2"}, database)
        with self.assertRaisesRegex(SystemExit, "CPG_DB_CPUS"):
            summarize.verify_db_cpu_affinity({"TRANSPORT": "unix", "CLIENT_CPUS": "0,1"}, database)


if __name__ == "__main__":
    unittest.main()
