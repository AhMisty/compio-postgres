"""用合成汇总与时序渲染 PNG，核对配置覆盖、间断、计量单位与分位标签。"""

import contextlib
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

try:
    from PIL import Image
except ModuleNotFoundError as exc:
    if exc.name == "PIL":
        raise unittest.SkipTest("图表渲染测试需要 Pillow") from exc
    raise

import make_charts as charts


def write_csv(path, rows):
    rows = iter(rows)
    first = next(rows)
    with path.open("w", encoding="utf-8", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=first)
        writer.writeheader()
        writer.writerow(first)
        writer.writerows(rows)


def summary(client, depth, concurrency, phase):
    row = dict(phase=phase, workload={"group_batch": "read", "tx_pipeline": "write"}.get(phase, phase), client=client, connections=8, workers=2,
               inflight=depth, concurrency=concurrency, samples=100_000_000, rate=100_000,
               payload_mib_s=4, mean_us=12, max_us=20_000, client_cores=1, client_us_per_query=10,
               db_cores=2, db_us_per_query=20, rss_mib=128, steady_rss_mib=100, db_memory_mib=512,
               rx_bytes_per_query=80, tx_bytes_per_query=40, db_saturated=0)
    for (col, _), value in zip(charts.PERCENTILES, (0, 0.002, 0.1, 1, 10, 30, 50, 100, 1000)):
        row[col] = value
    return row


class ChartTests(unittest.TestCase):
    def test_each_curve_ends_at_its_own_resolvable_percentile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "summary.csv"
            short = summary("tokio", 1, 8, "read")
            full = summary("compio", 1, 8, "read") | {
                "db_rx_bytes_per_query": 42.5,
                "db_tx_bytes_per_query": 84.25,
                "db_cpu_budget_cores": 30.0,
                "db_cpu_mask_hex": "3fffffff",
            }
            short.update(db_rx_bytes_per_query="", db_tx_bytes_per_query="",
                         db_cpu_budget_cores="", db_cpu_mask_hex="")
            for col, _ in charts.PERCENTILES[-2:]:
                short["resolvable_" + col[:-3]] = 0
                full["resolvable_" + col[:-3]] = 1
                short[col] = ""
            write_csv(source, [short, full])
            rows = charts.load_summary_csv(source)
            self.assertIsNone(rows[0]["p99999999_us"])
            self.assertIsNone(rows[0]["db_rx"])
            self.assertIsNone(rows[0]["db_tx"])
            self.assertIsNone(rows[0]["db_cpu_budget_cores"])
            self.assertIsNone(rows[0]["db_cpu_mask_hex"])
            self.assertEqual(rows[1]["db_rx"], 42.5)
            self.assertEqual(rows[1]["db_tx"], 84.25)
            self.assertEqual(rows[1]["db_cpu_budget_cores"], 30.0)
            self.assertEqual(rows[1]["db_cpu_mask_hex"], "3fffffff")
            with patch.object(charts, "draw_text", wraps=charts.draw_text) as text:
                charts.chart_latency_curve(rows, 1, "test", root / "mixed.png")
            self.assertIn("p99.999999", [call.args[2] for call in text.call_args_list])
            with Image.open(root / "mixed.png") as img:
                img.verify()

    def test_caption_does_not_apply_first_clients_resource_shape_to_other_clients(self):
        first = summary("compio", 1, 4, "read") | {"connections": 4, "workers": 1}
        other = summary("tokio", 1, 8, "read") | {"connections": 8, "workers": 2}
        self.assertEqual(charts.connection_shape([first, first]), "4 conns, 1 worker")
        self.assertIn("vary by configuration", charts.connection_shape([first, other]))

    def test_copy_panels_follow_available_phases_and_label_row_delivery(self):
        clients = ("compio", "compio-multishot", "compio-sync", "tokio",
                   "tokio-tpc", "sqlx", "diesel-sync-copy", "seaorm-sqlx-copy", "pgx")
        for phases in (("copy_in",), ("copy_out",), ("copy_in", "copy_out")):
            with self.subTest(phases=phases), tempfile.TemporaryDirectory() as tmp:
                root, output = Path(tmp), Path(tmp) / "png"
                for phase in phases:
                    extra_cols = (
                        {"requests_s": 100.0, "inclusive_batches_s": 85.0}
                        if phase == "copy_in"
                        else {}
                    )
                    write_csv(
                        root / f"summary-{phase}.csv",
                        (summary(c, 1, 8, phase) | {"payload_mib_s": i + 1} | extra_cols for i, c in enumerate(clients)),
                    )
                with patch.object(sys, "argv", ["make_charts.py", "--results-dir", str(root), "--out-dir", str(output)]), \
                     contextlib.redirect_stdout(io.StringIO()), \
                     patch.object(charts, "draw_text", wraps=charts.draw_text) as draw:
                    charts.main()
                texts = {call.args[2] for call in draw.call_args_list}
                title = " and ".join(p.replace("_", " ").upper() for p in phases) + " payload throughput"
                self.assertIn(title, texts)
                self.assertTrue({charts.COPY_NAMES[c] for c in clients} <= texts)
                self.assertFalse(any("per-stmt Sync" in text for text in texts))
                if len(phases) == 1:
                    missing = "COPY IN" if phases == ("copy_out",) else "COPY OUT"
                    self.assertFalse(any(missing in text for text in texts))
                with Image.open(output / "workloads-copy.png") as img:
                    width, height = img.size
                    for left, right in ((.25, .49), (.75, .98)):
                        colors = img.crop((int(width * left), 120, int(width * right), height - 50)).getcolors(100_000)
                        self.assertIn(charts.COLORS["pgx"], {color for _, color in colors})
                self.assertEqual((output / "copy-in-maintenance.png").is_file(), "copy_in" in phases)
                if "copy_in" in phases:
                    self.assertIn("COPY IN batch throughput", texts)
                    self.assertIn("Driver-reported batches (batches/s)", texts)
                    self.assertIn("Including row verification and reset (batches/s)", texts)
                    with Image.open(output / "copy-in-maintenance.png") as img:
                        img.verify()
                self.assertEqual((output / "latency-copy-out.png").is_file(), "copy_out" in phases)
                if "copy_out" in phases:
                    self.assertIn("COPY OUT row delivery intervals", texts)
                    self.assertTrue({label for _, label in charts.PERCENTILES} <= texts)

    def test_time_series_pages_include_every_configuration_and_preserve_gaps(self):
        clients = ["compio-pool", "compio-sync", "tokio", "deadpool", "diesel", "seaorm",
                   "pgxpool", "sqlx-pool", "compio", "sqlx"]
        groups = [(client, 1, 8) for client in clients]
        groups += [("compio", 8, 64), ("pgx-mux", 8, 64), ("pgx-mux-drain", 8, 64)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / "timeseries-concurrency.csv"
            # 按采样点交错写出配置，同一配置在文件中有多个区段。
            write_csv(data, (
                dict(client=client, inflight=d, concurrency=k, segment=segment, round=i + 1, rel_sec=second,
                     client_cores=(i + 1) / 12, db_cores=(i + 1) / 4,
                     client_rss_mib=20 + i * 5, db_memory_mib=100 + i * 10)
                for second, segment in [(0, 1), (1, 1), (3, 2), (4, 2)]
                for i, (client, d, k) in enumerate(groups)
            ))
            with patch.object(charts, "draw_legend", wraps=charts.draw_legend) as legend:
                charts.chart_timeseries(data, "Synthetic resource samples", root / "timeseries.png")

            pages = sorted(root.glob("*.png"), key=lambda path: (path.name != "timeseries.png", path.name))
            self.assertEqual(len(pages), 3)
            self.assertEqual(len(legend.call_args_list), len(pages))
            painted = []
            for page, call in zip(pages, legend.call_args_list):
                items = call.args[3]
                painted.extend(name for name, _ in items)
                with Image.open(page) as img:
                    img.load()
                    self.assertEqual(img.size, (1680, 1240))
                    colors = {rgb for _, rgb in img.crop((112, 135, 1588, 320)).getcolors(100_000)}
                    self.assertTrue(all(color in colors for _, color in items))
                    # 两个测量段之间没有资源数据，图中央不能连接两端的采样点。
                    gap = {rgb for _, rgb in img.crop((845, 130, 855, 1080)).getcolors(100_000)}
                    self.assertTrue(all(color not in gap for _, color in items))
            self.assertCountEqual(painted, [f"{charts.DISPLAY[c]} (round {i + 1})"
                                            for i, (c, _, _) in enumerate(groups)])
            self.assertNotEqual(charts.COLORS["pgx-mux"], charts.COLORS["pgx-mux-drain"])

    def test_cli_uses_measured_depth_and_renders_exact_tail_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "png"
            write_csv(root / "summary-concurrency.csv", [
                summary("pgx-mux", 8, 64, "concurrency"),
                summary("pgx-mux-drain", 8, 64, "concurrency"),
            ])
            write_csv(root / "summary-tls.csv", [summary(c, 64, 512, "tls") for c in ("tokio", "pgx")])
            with patch.object(sys, "argv", ["make_charts.py", "--results-dir", str(root), "--out-dir", str(output)]), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 patch.object(charts, "draw_text", wraps=charts.draw_text) as draw:
                charts.main()
            texts = {call.args[2] for call in draw.call_args_list}
            self.assertIn("D=8", texts)
            self.assertFalse(any("D=64 per Connection" in label for label in texts))
            self.assertIn(charts.DISPLAY["pgx-mux-drain"], texts)
            self.assertIn("pgx (Go, per-stmt Sync)", texts)
            self.assertTrue({"p50", "p90", "p99", "p99.9", "p99.99", "p99.999",
                             "p99.9999", "p99.99999", "p99.999999"}.issubset(texts))
            self.assertIn("latency (us, linear scale)", texts)
            self.assertNotEqual(charts.format_compact(0.001), charts.format_compact(0))
            for filename in ("concurrency-multiplexed.png", "latency-concurrency-multiplexed-d8-k64.png",
                             "latency-tls-d64.png", "workloads-write-tls.png"):
                with Image.open(output / filename) as img:
                    img.verify()

    def test_extended_latency_resource_breakdown_and_timeseries_splits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "png"
            rich = dict(
                client_user_cores=0.6, client_sys_cores=0.4,
                client_host_iowait_cores=0.05, client_host_softirq_cores=0.12,
                db_user_cores=1.3, db_sys_cores=0.7,
                db_host_iowait_cores=0.08, db_host_softirq_cores=0.15,
                read_write_calls_per_op=1.5, allocs_per_op=0.0,
                voluntary_switches=120, involuntary_switches=10,
            )
            write_csv(root / "summary-read.csv", [
                summary("compio", 1, 8, "read") | rich,
                summary("compio", 16, 128, "read") | rich,
                summary("tokio", 1, 8, "read") | rich | {"allocs_per_op": 2.0},
                summary("tokio", 16, 128, "read") | rich | {"allocs_per_op": 2.0},
            ])
            write_csv(root / "summary-group_batch.csv", [
                summary("compio-group", 16, 128, "group_batch") | rich,
            ])
            write_csv(root / "summary-write.csv", [
                summary("compio", 1, 8, "write") | rich | {"samples": 1_000_000},
            ])
            write_csv(root / "summary-concurrency.csv", [
                summary("compio-pool", 1, 64, "concurrency") | rich,
            ])
            write_csv(root / "timeseries-read.csv", [
                dict(client="compio", inflight=1, concurrency=8, segment="", round=1, rel_sec=t,
                     client_cores=1.0, client_user_cores=0.6, client_sys_cores=0.4,
                     client_host_iowait_cores=0.02, client_host_softirq_cores=0.08,
                     client_rss_mib=32.0, client_rx_mib_s=12.5, client_tx_mib_s=8.4,
                     db_cores=2.0, db_user_cores=1.2, db_sys_cores=0.8,
                     db_host_iowait_cores=0.05, db_host_softirq_cores=0.10,
                     db_rx_mib_s=8.4, db_tx_mib_s=12.5, db_memory_mib=256.0)
                for t in (0.2, 0.4, 0.6)
            ])
            with patch.object(sys, "argv", ["make_charts.py", "--results-dir", str(root), "--out-dir", str(output)]), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 patch.object(charts, "draw_text", wraps=charts.draw_text) as draw:
                charts.main()
            texts = {call.args[2] for call in draw.call_args_list}
            self.assertTrue({
                "Client NIC RX (MiB/s)", "Client NIC TX (MiB/s)",
                "Database NIC RX (MiB/s)", "Database NIC TX (MiB/s)",
            }.issubset(texts))
            with Image.open(output / "timeseries-net-read.png") as net_img:
                self.assertEqual(net_img.size, (1680, 1240))
            for filename in (
                "latency-d1.png",
                "latency-read-d16.png",
                "latency-group-batch-d16.png",
                "latency-write.png",
                "latency-concurrency-exclusive-k64.png",
                "resource-breakdown-read.png",
                "resource-breakdown-write.png",
                "timeseries-read.png",
                "timeseries-cpu-split-read.png",
                "timeseries-kernel-read.png",
                "timeseries-net-read.png",
            ):
                with Image.open(output / filename) as img:
                    img.verify()

    def test_resource_breakdown_falls_back_to_ctx_switches_when_allocs_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out = root / "breakdown.png"
            rich = dict(
                client_user_cores=0.6, client_sys_cores=0.4,
                client_host_iowait_cores=0.05, client_host_softirq_cores=0.12,
                db_user_cores=1.3, db_sys_cores=0.7,
                db_host_iowait_cores=0.08, db_host_softirq_cores=0.15,
                read_write_calls_per_op=1.5, voluntary_switches=120, involuntary_switches=10,
            )
            rows = [
                summary("compio", 64, 512, "read") | rich | {"allocs_per_op": None},
                summary("pgx", 64, 512, "read") | rich | {"allocs_per_op": 1.5},
            ]
            with patch.object(charts, "draw_text", wraps=charts.draw_text) as draw:
                charts.chart_resource_breakdown(rows, "Native mixed allocs", out)
            texts = {call.args[2] for call in draw.call_args_list}
            self.assertIn("read/write calls/op & ctx switches (x10k)", texts)
            self.assertNotIn("read/write calls & allocs / op", texts)

    def test_overlay_checks_source_phase_and_worker_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            native = root / "native"
            alloc = root / "alloc"
            for path, mode, sha in ((native, "native", "1"*64), (alloc, "allocations", "2"*64)):
                path.mkdir()
                (path / "campaign.json").write_text(json.dumps(dict(mode=mode, source=sha, phase="read")), encoding="utf-8")
                write_csv(path / "summary-read.csv", [summary("tokio", 1, 8, "read")])
            command = ["make_charts.py", "--results-dir", str(native), "--alloc-dir", str(alloc),
                       "--out-dir", str(root / "out")]
            with patch.object(sys, "argv", command), contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaisesRegex(ValueError, "不同源码"):
                charts.main()
            self.assertFalse((root / "out").exists())
            # 同一目录下 campaign.json 与 build-info.json 的源码摘要或模式冲突时必须拒绝。
            info_conflict = dict(
                binaries={"compare-" + n: "0" * 64 for n in charts.build_info.BINARIES},
                flags_sha256="1" * 64, source_sha256="9" * 64,
                rustc="fixture", cargo="fixture", go="fixture", libpq="fixture", mode="native",
            )
            (native / "build-info.json").write_text(json.dumps(info_conflict), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "唯一源码身份"):
                charts.source_identity(native, "native")
            (native / "build-info.json").write_text(
                json.dumps(info_conflict | {"source_sha256": "1" * 64, "mode": "allocations"}), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "构建模式不符"):
                charts.source_identity(native, "native")
            (native / "build-info.json").unlink()
            # 双轨均含 campaign.json 时，阶段集合或传输环境不一致必须拒绝。
            (alloc / "campaign.json").write_text(
                json.dumps(dict(mode="allocations", source="1" * 64, phases=["read", "write"])), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "阶段集合不一致"):
                charts.validate_dual_campaigns(native, alloc)
            (alloc / "campaign.json").write_text(
                json.dumps(dict(mode="allocations", source="1" * 64, phase="read", transport="unix")), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "传输环境不一致"):
                charts.validate_dual_campaigns(native, alloc)
            (native / "campaign.json").write_text(
                json.dumps(dict(mode="native", source="1" * 64, phase="read", conditions={"target": "a" * 64})),
                encoding="utf-8",
            )
            (alloc / "campaign.json").write_text(
                json.dumps(dict(mode="allocations", source="1" * 64, phase="read", conditions={"target": "b" * 64})),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "运行环境不一致"):
                charts.validate_dual_campaigns(native, alloc)
            # 双轨仅单侧存在 campaign.json 时必须拦截不对称归档。
            (alloc / "campaign.json").unlink()
            with self.assertRaisesRegex(ValueError, "归档记录不对称"):
                charts.validate_dual_campaigns(native, alloc)
            (alloc / "campaign.json").write_text(
                json.dumps(dict(mode="allocations", source="1" * 64, phase="read")), encoding="utf-8"
            )
            (native / "campaign.json").unlink()
            with self.assertRaisesRegex(ValueError, "归档记录不对称"):
                charts.validate_dual_campaigns(native, alloc)
            (native / "campaign.json").write_text(
                json.dumps(dict(mode="native", source="1" * 64, phase="read")), encoding="utf-8"
            )
            write_csv(alloc / "summary-read.csv", [summary("tokio", 1, 8, "tls")])
            with self.assertRaisesRegex(ValueError, "阶段或负载"):
                charts.load_summary_csv(alloc / "summary-read.csv")
            row = charts.load_summary_csv(native / "summary-read.csv")[0]
            with self.assertRaisesRegex(ValueError, "worker"):
                charts.overlay_allocations([row], [row | {"workers": row["workers"] + 1}])
            # 直跑模式下无 campaign.json 时，仍通过 db_cpu_mask_hex 与 db_cpu_budget_cores 拦截 VPC 与 UDS 汇总混叠。
            alloc_base = row | {"allocs_per_op": 1.0, "alloc_bytes_per_op": 32.0}
            with self.assertRaisesRegex(ValueError, "亲和掩码不一致"):
                charts.overlay_allocations(
                    [row | {"db_cpu_mask_hex": "3fffffff", "db_cpu_budget_cores": 30.0}],
                    [alloc_base | {"db_cpu_mask_hex": "3ffffffc", "db_cpu_budget_cores": 30.0}],
                )
            with self.assertRaisesRegex(ValueError, "预算核数不一致"):
                charts.overlay_allocations(
                    [row | {"db_cpu_mask_hex": "3fffffff", "db_cpu_budget_cores": 30.0}],
                    [alloc_base | {"db_cpu_mask_hex": "3fffffff", "db_cpu_budget_cores": 28.0}],
                )

    def test_alloc_dir_overlays_allocs_while_preserving_native_cpu(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            native_dir, alloc_dir, output = root / "native", root / "alloc", root / "png"
            native_dir.mkdir()
            alloc_dir.mkdir()
            info = dict(binaries={"compare-"+n: "0"*64 for n in charts.build_info.BINARIES},
                        flags_sha256="1"*64, source_sha256="2"*64, rustc="fixture", cargo="fixture",
                        go="fixture", libpq="fixture")
            for path, mode in ((native_dir, "native"), (alloc_dir, "allocations")):
                (path / "build-info.json").write_text(json.dumps(info | {"mode": mode}), encoding="utf-8")
            rich = dict(
                client_user_cores=0.6, client_sys_cores=0.4,
                client_host_iowait_cores=0.05, client_host_softirq_cores=0.12,
                db_user_cores=1.3, db_sys_cores=0.7,
                db_host_iowait_cores=0.08, db_host_softirq_cores=0.15,
                read_write_calls_per_op=1.5, voluntary_switches=120, involuntary_switches=10,
            )
            write_csv(native_dir / "summary-read.csv", [
                summary("compio", 64, 512, "read") | rich | {"allocs_per_op": ""},
                summary("pgx", 64, 512, "read") | rich | {"allocs_per_op": 1.5},
            ])
            write_csv(alloc_dir / "summary-read.csv", [
                summary("compio", 64, 512, "read") | rich | {"client_user_cores": 1.2, "allocs_per_op": 0.0, "alloc_bytes_per_op": 0.0},
                summary("pgx", 64, 512, "read") | rich | {"client_user_cores": 1.2, "allocs_per_op": 1.5, "alloc_bytes_per_op": 12.0},
            ])
            with patch.object(
                sys,
                "argv",
                ["make_charts.py", "--results-dir", str(native_dir), "--alloc-dir", str(alloc_dir), "--out-dir", str(output)],
            ), contextlib.redirect_stdout(io.StringIO()), patch.object(charts, "draw_text", wraps=charts.draw_text) as draw:
                charts.main()
            texts = {call.args[2] for call in draw.call_args_list}
            self.assertIn("read/write calls & allocs / op", texts)
            self.assertTrue(any("CPU & calls from native; allocs/op from allocations track" in t for t in texts))
            native_rows = charts.load_summary_csv(native_dir / "summary-read.csv")
            alloc_rows = charts.load_summary_csv(alloc_dir / "summary-read.csv")
            overlaid, was_overlaid = charts.overlay_allocations(native_rows, alloc_rows)
            self.assertTrue(was_overlaid)
            self.assertEqual(overlaid[0]["client_user_cores"], 0.6)
            self.assertEqual(overlaid[0]["allocs_per_op"], 0.0)
            self.assertEqual(overlaid[1]["client_user_cores"], 0.6)
            self.assertEqual(overlaid[1]["allocs_per_op"], 1.5)
            with Image.open(output / "resource-breakdown-read.png") as img:
                img.verify()

    def test_blank_base_percentile_and_per_client_concurrency_grouping(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "summary-read.csv"
            row_a = summary("compio", 64, 1024, "read") | {"connections": 16, "p999_us": ""}
            row_b = summary("tokio", 64, 2048, "read") | {"connections": 32}
            write_csv(source, [row_a, row_b])
            rows = charts.load_summary_csv(source)
            self.assertIsNone(rows[0]["p999_us"])
            self.assertEqual(rows[0]["resolvable_p999"], 0)
            with patch.object(charts, "draw_bar_group", wraps=charts.draw_bar_group) as draw_group:
                charts.chart_bars_by_group(
                    rows, "inflight", lambda d: f"D={d}", "Mixed C", "sub", "q/s", "rate", root / "bars.png"
                )
            self.assertEqual(draw_group.call_count, 1)
            self.assertIn("K=per-client", draw_group.call_args.args[7])
            # 低层 overlay_allocations 在任一侧输入为空列表时直接短路返回原行与未叠加标记。
            empty_out, empty_overlaid = charts.overlay_allocations([], rows)
            self.assertEqual((empty_out, empty_overlaid), ([], False))
            # 单侧工作负载（如 UDS 仅有 write 无 tls）使用单栏标题与全宽绘图，且带完整分配数据时输出专用分配明细图。
            out = root / "uds_png"
            write_csv(root / "summary-write.csv", [
                summary("compio", 1, 16, "write") | {"allocs_per_op": 0.0, "alloc_bytes_per_op": 0.0,
                    "client_user_cores": 0.5, "client_sys_cores": 0.2, "db_user_cores": 1.0, "db_sys_cores": 0.5,
                    "read_write_calls_per_op": 1.0},
            ])
            with patch.object(sys, "argv", ["make_charts.py", "--results-dir", str(root), "--out-dir", str(out)]), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 patch.object(charts, "draw_text", wraps=charts.draw_text) as draw:
                charts.main()
            texts = {call.args[2] for call in draw.call_args_list}
            self.assertIn("Transactional Write (BEGIN; UPDATE ... RETURNING; COMMIT) Throughput", texts)
            self.assertFalse(any("TLS 1.3" in t for t in texts))
            for fn in ("workloads-write-tls.png", "allocations-write.png"):
                with Image.open(out / fn) as img:
                    img.verify()

    def test_multi_phase_campaign_json_and_all_nine_phases_alloc_overlay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            native_dir, alloc_dir, output = root / "native", root / "alloc", root / "png"
            native_dir.mkdir()
            alloc_dir.mkdir()
            all_phases = [
                "read", "group_batch", "write", "tx_pipeline", "tls",
                "tls_connect", "copy_in", "copy_out", "concurrency",
            ]
            for path, mode in ((native_dir, "native"), (alloc_dir, "allocations")):
                (path / "campaign.json").write_text(
                    json.dumps(dict(mode=mode, source="5" * 64, phases=all_phases)),
                    encoding="utf-8",
                )
            rich = dict(
                client_user_cores=0.6, client_sys_cores=0.4,
                client_host_iowait_cores=0.05, client_host_softirq_cores=0.12,
                db_user_cores=1.3, db_sys_cores=0.7,
                db_host_iowait_cores=0.08, db_host_softirq_cores=0.15,
                read_write_calls_per_op=1.5, voluntary_switches=120, involuntary_switches=10,
            )
            phase_samples = {
                "read": [("compio", 1, 8)],
                "group_batch": [("compio-group", 64, 512)],
                "write": [("compio", 1, 8)],
                "tx_pipeline": [("compio-tx-pipeline", 1, 8)],
                "tls": [("compio", 1, 8)],
                "tls_connect": [("compio", 1, 8), ("diesel", 1, 8), ("seaorm", 1, 8)],
                "copy_in": [("compio", 1, 8)],
                "copy_out": [("compio", 1, 8)],
                "concurrency": [("compio-pool", 1, 64), ("compio-pool", 1, 256)],
            }
            for phase_name, items in phase_samples.items():
                write_csv(
                    native_dir / f"summary-{phase_name}.csv",
                    [summary(c, d, k, phase_name) | rich | {"allocs_per_op": "", "alloc_bytes_per_op": ""}
                     for c, d, k in items],
                )
                write_csv(
                    alloc_dir / f"summary-{phase_name}.csv",
                    [summary(c, d, k, phase_name) | rich | {"allocs_per_op": 1.0, "alloc_bytes_per_op": 32.0}
                     for c, d, k in items],
                )

            with patch.object(
                sys, "argv",
                ["make_charts.py", "--results-dir", str(native_dir), "--alloc-dir", str(alloc_dir), "--out-dir", str(output)],
            ), contextlib.redirect_stdout(io.StringIO()), patch.object(charts, "draw_text", wraps=charts.draw_text) as draw:
                charts.main()

            texts = {call.args[2] for call in draw.call_args_list}
            self.assertIn("k64", texts)
            self.assertIn("k256", texts)
            for slug in ("read", "group-batch", "write", "tx-pipeline", "tls",
                         "tls-connect", "copy-in", "copy-out", "concurrency"):
                for prefix_name in ("resource-breakdown", "allocations"):
                    png = output / f"{prefix_name}-{slug}.png"
                    self.assertTrue(png.is_file(), f"缺少图表 {png.name}")
                    with Image.open(png) as img:
                        img.verify()

            for tls_chart in ("throughput-tls-connect.png", "latency-tls-connect-driver.png", "latency-tls-connect-orm.png"):
                self.assertTrue((output / tls_chart).is_file())
                with Image.open(output / tls_chart) as img:
                    img.verify()

            # 分配目录缺失主目录已存在的阶段汇总，或主目录缺失分配目录多出的阶段汇总时，均必须拒绝。
            (alloc_dir / "summary-copy_out.csv").unlink()
            with patch.object(
                sys, "argv",
                ["make_charts.py", "--results-dir", str(native_dir), "--alloc-dir", str(alloc_dir), "--out-dir", str(root / "bad-out")],
            ), contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "summary-copy_out.csv"):
                charts.main()
            write_csv(
                alloc_dir / "summary-copy_out.csv",
                [summary("compio", 1, 8, "copy_out") | rich | {"allocs_per_op": 1.0, "alloc_bytes_per_op": 32.0}],
            )
            with self.assertRaisesRegex(ValueError, "summary-tls.csv"):
                charts._overlay_phase("tls", [], alloc_dir)

            # campaign.json 的 phases 列表不包含实际出现的阶段时必须拒绝。
            (native_dir / "campaign.json").write_text(
                json.dumps(dict(mode="native", source="5" * 64, phases=["read"])),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "阶段不一致"):
                charts.source_identity(native_dir, "native")

    def test_unix_seven_phases_alloc_dir_end_to_end(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            native_dir, alloc_dir, output = root / "uds-native", root / "uds-alloc", root / "uds-png"
            native_dir.mkdir()
            alloc_dir.mkdir()
            unix_phases = [
                "read", "group_batch", "write", "tx_pipeline", "copy_in", "copy_out", "concurrency",
            ]
            for path, mode in ((native_dir, "native"), (alloc_dir, "allocations")):
                (path / "campaign.json").write_text(
                    json.dumps(dict(mode=mode, source="7" * 64, transport="unix", phases=unix_phases)),
                    encoding="utf-8",
                )
            rich = dict(
                client_user_cores=0.6, client_sys_cores=0.4,
                client_host_iowait_cores=0.02, client_host_softirq_cores=0.01,
                db_user_cores=1.5, db_sys_cores=0.5,
                db_host_iowait_cores=0.03, db_host_softirq_cores=0.01,
                db_rx_bytes_per_query=0.0, db_tx_bytes_per_query=0.0,
                rx_bytes_per_query=0.0, tx_bytes_per_query=0.0,
                read_write_calls_per_op=2.0, voluntary_switches=80, involuntary_switches=5,
            )
            samples = {
                "read": [("compio", 1, 16), ("compio", 64, 1024)],
                "group_batch": [("compio-group", 64, 1024)],
                "write": [("compio", 1, 64)],
                "tx_pipeline": [("compio-tx-pipeline", 1, 64)],
                "copy_in": [("compio", 1, 4)],
                "copy_out": [("compio", 1, 4)],
                "concurrency": [("compio-pool", 1, 64), ("compio-service", 64, 64)],
            }
            for phase_name, items in samples.items():
                extra = {"requests_s": 500.0, "inclusive_batches_s": 420.0} if phase_name == "copy_in" else {}
                write_csv(
                    native_dir / f"summary-{phase_name}.csv",
                    [summary(c, d, k, phase_name) | rich | extra | {"allocs_per_op": "", "alloc_bytes_per_op": ""}
                     for c, d, k in items],
                )
                write_csv(
                    alloc_dir / f"summary-{phase_name}.csv",
                    [summary(c, d, k, phase_name) | rich | extra | {"allocs_per_op": 0.0, "alloc_bytes_per_op": 0.0}
                     for c, d, k in items],
                )
            write_csv(native_dir / "timeseries-read.csv", [
                dict(client="compio", inflight=1, concurrency=16, segment="", round=1, rel_sec=t,
                     client_cores=1.0, client_user_cores=0.6, client_sys_cores=0.4,
                     client_host_iowait_cores=0.01, client_host_softirq_cores=0.01,
                     client_rss_mib=24.0, client_rx_mib_s=0.0, client_tx_mib_s=0.0,
                     db_cores=2.0, db_user_cores=1.5, db_sys_cores=0.5,
                     db_host_iowait_cores=0.02, db_host_softirq_cores=0.01,
                     db_rx_mib_s=0.0, db_tx_mib_s=0.0, db_memory_mib=256.0)
                for t in (0.2, 0.4, 0.6)
            ])
            with patch.object(
                sys, "argv",
                ["make_charts.py", "--results-dir", str(native_dir), "--alloc-dir", str(alloc_dir), "--out-dir", str(output)],
            ), contextlib.redirect_stdout(io.StringIO()):
                charts.main()
            for slug in ("read", "group-batch", "write", "tx-pipeline", "copy-in", "copy-out", "concurrency"):
                for prefix_name in ("resource-breakdown", "allocations"):
                    png = output / f"{prefix_name}-{slug}.png"
                    self.assertTrue(png.is_file(), f"缺少 Unix 图表 {png.name}")
                    with Image.open(png) as img:
                        img.verify()
            self.assertTrue((output / "copy-in-maintenance.png").is_file())
            self.assertTrue((output / "workloads-write-tls.png").is_file())
            self.assertTrue((output / "timeseries-net-read.png").is_file())
            with Image.open(output / "timeseries-net-read.png") as img:
                img.verify()
            for absent in ("throughput-tls.png", "throughput-tls-connect.png", "allocations-tls.png", "allocations-tls-connect.png"):
                self.assertFalse((output / absent).exists())


if __name__ == "__main__":
    unittest.main()
