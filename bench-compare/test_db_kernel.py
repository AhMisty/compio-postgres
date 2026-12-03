"""用可替换的 procfs、sysfs 夹具验证原始计数与相邻样本口径。"""

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import db_kernel as kernel


class LinuxCounters(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.proc, self.cg, self.sys = (self.root / k for k in ("proc", "cg", "sys"))
        self.group = self.cg / "parent" / "db"
        self.group.mkdir(parents=True)
        self.write(self.proc / "stat", "cpu2 100 1 20 200 30 4 6 7 50 0\ncpu3 10 0 0 0 0 0 0 0\nbtime 80")
        self.write(self.proc / "schedstat", "version 17\ntimestamp 9\ncpu2 0 0 0 0 0 0 1400000 4000000 17")
        self.write(self.group / "cpu.max", "200000 100000")
        self.write(self.group.parent / "cpu.max", "50000 100000")
        self.write(self.group / "cpu.stat", "nr_periods 3\nnr_throttled 2\nthrottled_usec 70000")
        self.write(self.group.parent / "cpu.stat", "nr_periods 5\nnr_throttled 1\nthrottled_usec 20000")
        self.write(self.group / "cpu.stat.local", "throttled_usec 90000")
        self.write(self.group / "cpu.pressure", "some avg10=0.00 total=9831\nfull avg10=0.00 total=0")
        self.write(self.group / "io.stat", "8:0 rbytes=512 wbytes=1024 rios=1 wios=1\n9:0 rios=7")
        self.write(self.proc / "diskstats", "8 0 sample 1 0 1 10 3 1 8 27 2 40 110 0 0 0 0 0 0\n")
        if os.name == "nt":
            # Windows 文件名不能含冒号，Linux 直接检验 sysfs 的十进制设备入口。
            self.enterContext(patch.object(kernel, "device_identity",
                                           side_effect=lambda sys, key: (7, 52) if key == "8:0" else (None, None)))
        else:
            self.write(self.sys / "dev/block/8:0/diskseq", "52")
        self.write(self.proc / "11/net/snmp", "Tcp: MaxConn InSegs OutSegs RetransSegs\nTcp: -1 9 7 2")
        self.write(self.proc / "11/ns/net", "")
        other = self.proc / "12/ns"
        other.mkdir(parents=True)
        os.link(self.proc / "11/ns/net", other / "net")

    @staticmethod
    def write(path, contents):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents + "\n", encoding="ascii")

    def sample(self, **kw):
        return kernel.sample(self.group, {2, 3}, {11, 12}, kw.get("devices"),
                             proc_root=self.proc, cgroup_root=self.cg, sys_root=self.sys)

    @staticmethod
    def rates(a, b, seconds=1):
        return {(scope, metric): (n, d) for scope, metric, n, d in kernel.indicators(a, b, seconds)}

    def test_raw_uses_members_namespace_and_collapses_device_roles(self):
        sample = self.sample(devices={"data": ["8:0", "8:0"], "wal": ["8:0", "8:1"]})
        self.assertEqual(sample["block"]["8:0"]["roles"], ["data", "wal"])
        self.assertEqual(sample["block"]["8:1"]["roles"], ["wal"])
        self.assertEqual(sample["block"]["9:0"]["roles"], [])
        self.assertEqual(sample["io_stat_status"], "ok")
        self.assertEqual(sample["block"]["8:0"]["disk"]["write_ms"], 27)
        self.assertEqual(sample["tcp"]["RetransSegs"], 2)
        self.assertEqual(set(sample["cpus"]), {"2", "3"})
        self.assertEqual(sample["cpus"]["2"]["wait_ns"], 4000000)
        self.assertNotIn(str(self.root), json.dumps(sample))
        self.assertNotIn("sample", json.dumps(sample))

    def test_cpu_ticks_exclude_guest_and_scheduler_wait_can_exceed_one(self):
        a = self.sample()
        self.write(self.proc / "stat", "cpu2 103 2 24 205 32 5 8 9 51 1\nbtime 80")
        self.write(self.proc / "schedstat", "version 17\ncpu2 0 0 0 0 0 0 501400000 2004000000 19")
        got = self.rates(a, self.sample())
        self.assertEqual(got["cpu/2", "busy_pct"], (1100, 20))
        self.assertEqual(got["cpu/2", "user_pct"], (400, 20))
        self.assertEqual(got["cpu/2", "steal_pct"], (200, 20))
        self.assertEqual(got["cpu/2", "runqueue_wait_tasks"], (2e9, 1e9))
        self.assertEqual(got["cpu/2", "runqueue_wait_ms_per_slice"], (2000, 2))
        self.assertEqual(got["cpu/2", "sched_run_cores"], (5e8, 1e9))
        self.assertEqual(got["cpu/3", "user_pct"], (None, None))

    def test_real_cgroup_hierarchy_capacity_and_levels(self):
        a = self.sample()
        self.write(self.group / "cpu.stat", "nr_periods 5\nnr_throttled 3\nthrottled_usec 100000")
        self.write(self.group / "cpu.stat.local", "throttled_usec 150000")
        self.write(self.group.parent / "cpu.stat", "nr_periods 9\nnr_throttled 4\nthrottled_usec 410000")
        got = self.rates(a, self.sample(), 2)
        self.assertEqual(got["service", "quota_cores"], (4, 2))
        self.assertEqual(got["ancestor/1", "quota_cores"], (1, 2))
        self.assertEqual(got["service", "visible_capacity_cores"], (1, 2))
        self.assertEqual(got["service", "throttled_period_pct"], (100, 2))
        self.assertEqual(got["ancestor/1", "throttled_period_pct"], (300, 4))
        self.assertEqual(got["service", "local_throttled_ms_s"], (60000, 2000))
        self.assertEqual(got["service", "throttled_ms_s"], (30000, 2000))
        self.assertEqual(got["ancestor/1", "local_throttled_ms_s"], (None, None))
        self.write(self.group.parent / "cpu.max", "max 100000")
        new = self.sample()
        self.assertEqual(kernel.capacity(new), 2)
        self.assertEqual(self.rates(a, new)["service", "visible_capacity_cores"], (None, None))
        self.write(self.group.parent / "cpu.max", "10 0")
        self.assertIsNone(kernel.capacity(self.sample()))

    def test_unrelated_host_rows_are_not_tokenized(self):
        split_calls = []
        class Line(str):
            def split(self, *args):
                split_calls.append(str(self))
                return super().split(*args)

        class File:
            def __init__(self, *rows):
                self.rows = list(map(Line, rows))

            def splitlines(self):
                return self.rows

        cpu = "  cpu2 1 2 3 4 5 6 7 8"
        boot = "btime 321"
        version = "version 17"
        sched_cpu = "cpu2 0 0 0 0 0 0 1000 2000 3"
        inputs = {
            "stat": File("intr " + "0 " * 4096, cpu, "ctxt 123", boot),
            "schedstat": File("domain0 " + "1 " * 1024, version, "timestamp 20", sched_cpu),
        }
        with patch.object(kernel, "read", side_effect=lambda path: inputs[path.name]):
            cpus, boot_time, sched_version = kernel.cpu_readings(self.proc, {2})
        self.assertEqual((boot_time, sched_version), (321, 17))
        self.assertEqual(cpus["2"]["steal"], 8)
        self.assertEqual(cpus["2"]["wait_ns"], 2000)
        self.assertCountEqual(split_calls, [cpu, boot, version, sched_cpu])

    def test_diskstats_is_read_only_with_an_identified_device(self):
        source = self.group / "io.stat"
        diskstats = self.proc / "diskstats"
        for contents, state in [("", "empty"), ("invalid", "invalid"), (None, "missing")]:
            if contents is None:
                source.unlink()
            else:
                self.write(source, contents)
            for devices in [{}, {"data": ["8:0"]}]:
                with (self.subTest(state=state, devices=devices),
                      patch.object(kernel, "read", wraps=kernel.read) as read):
                    blocks, status = kernel.block_readings(self.group, self.proc, self.sys, devices)
                self.assertEqual(status, state)
                self.assertEqual(sum(args.args[0] == diskstats for args in read.call_args_list), int(bool(devices)))
                self.assertEqual(set(blocks), {"8:0"} if devices else set())
                if devices:
                    self.assertEqual(blocks["8:0"]["disk"]["read_ios"], 1)
                    self.assertIsNone(blocks["8:0"]["cgroup"])

    def test_missing_psi_unknown_schedstat_and_io_are_independent(self):
        a = self.sample()
        self.write(self.group / "cgroup.pressure", "0")
        self.write(self.proc / "schedstat", "version 18\ncpu2 0 0 0 0 0 0 2500000 8000000 23")
        self.write(self.group / "io.stat", "")
        b = self.sample(devices={"data": ["8:0"]})
        self.assertEqual(b["io_stat_status"], "empty")
        self.assertIsNone(b["block"]["8:0"]["cgroup"])
        got = self.rates(a, b)
        self.assertEqual(got["service", "cpu_some_pct"], (None, None))
        self.assertEqual(got["service", "io_some_pct"], (None, None))
        self.assertEqual(got["cpu/2", "timeslices_s"], (None, None))
        self.assertEqual(got["cgroup-io/8:0", "write_bytes_s"], (None, None))
        self.assertEqual(got["device/8:0", "write_bytes_s"], (0, 1))
        self.assertEqual(got["device/8:0", "write_await_ms"], (0, 0))
        self.assertEqual(self.rates(b, b)["service", "io_stat_devices"], (0, 1))
        (self.group / "io.stat").unlink()
        missing = self.sample()
        self.assertEqual(missing["io_stat_status"], "missing")
        self.assertEqual(self.rates(b, missing)["service", "io_stat_devices"], (None, None))
        self.write(self.group / "io.stat", "8:0 wbytes=no")
        self.assertEqual(self.sample()["io_stat_status"], "invalid")

    def test_device_times_weight_by_ops_and_cgroup_bytes_by_seconds(self):
        a = self.sample()
        self.write(self.proc / "diskstats", "8 0 sample 2 0 3 20 3 0 8 27 0 48 114 0 0 0 0 0 0")
        self.write(self.group / "io.stat", "8:0 rbytes=1536 wbytes=1024 rios=2 wios=1")
        b = self.sample()
        self.write(self.proc / "diskstats", "8 0 sample 101 0 201 119 3 0 8 27 0 48 114 0 0 0 0 0 0")
        first, second = self.rates(a, b, 2), self.rates(b, self.sample(), 3)
        self.assertEqual(first["device/8:0", "read_await_ms"], (10, 1))
        self.assertEqual(second["device/8:0", "read_await_ms"], (99, 99))
        self.assertEqual(first["device/8:0", "read_bytes_s"], (1024, 2))
        self.assertEqual(first["cgroup-io/8:0", "read_bytes_s"], (1024, 2))
        self.assertEqual(first["device/8:0", "avg_queue_depth"], (4, 2000))
        self.assertEqual(first["device/8:0", "busy_pct"], (800, 2000))
        self.assertEqual(first["netns", "retrans_segs_s"], (0, 2))

    def test_resets_invalidate_only_affected_sources(self):
        a = self.sample()
        new = copy.deepcopy(a)
        new["levels"]["0"]["inode"] += 1
        new["cpus"]["2"]["iowait"] -= 1
        new["block"]["8:0"]["diskseq"] += 1
        new["tcp"]["RetransSegs"] -= 1
        got = self.rates(a, new)
        for key in (("service", "throttled_ms_s"), ("service", "visible_capacity_cores"),
                    ("cpu/2", "busy_pct"), ("device/8:0", "write_bytes_s"),
                    ("netns", "retrans_segs_s"), ("cgroup-io/8:0", "write_bytes_s")):
            self.assertEqual(got[key], (None, None))
        self.assertEqual(got["cpu/2", "timeslices_s"], (0, 1))
        self.assertEqual(got["netns", "in_segs_s"], (0, 1))
        new["boot_time_s"] += 1
        self.assertTrue(all(pair == (None, None) for pair in self.rates(a, new).values()))

    def test_multiple_network_namespaces_do_not_select_an_arbitrary_one(self):
        a = self.sample()
        (self.proc / "12/ns/net").unlink()
        self.write(self.proc / "12/ns/net", "")
        b = self.sample()
        self.assertEqual(b["tcp"]["status"], "mixed")
        self.assertEqual(self.rates(a, b)["netns", "out_segs_s"], (None, None))

    def test_explicit_device_paths_and_invalid_durations_are_rejected(self):
        with self.assertRaises(ValueError):
            self.sample(devices={"wal": ["sensitive/path"]})
        for seconds in (0, -1, float("nan")):
            with self.assertRaises(ValueError):
                self.rates({}, {}, seconds)
        a = self.sample()
        b = copy.deepcopy(a)
        b["block"]["8:0/bad"] = b["block"].pop("8:0")
        with self.assertRaises(ValueError):
            self.rates(a, b)


if __name__ == "__main__":
    unittest.main()
