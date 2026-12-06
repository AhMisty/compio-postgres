"""核对数据库基础采样的读取边界及仍需逐进程核验的情形。"""

import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("db_monitor", Path(__file__).with_name("db_monitor.py"))
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)


class CountLines(io.StringIO):
    def __init__(self, text):
        super().__init__(text)
        self.lines = 0

    def __next__(self):
        line = super().__next__()
        self.lines += 1
        return line


class MonitorReadTests(unittest.TestCase):
    def test_affinity_union_stops_only_when_effective_cpuset_is_covered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service = root / "pg"
            service.mkdir()
            (service / "cpu.max").write_text("150000 100000\n", encoding="utf-8")
            cpuset = service / "cpuset.cpus.effective"
            cpuset.write_text("1-2\n", encoding="utf-8")
            cases = [
                ([{1, 2, 3}] * 128, {1, 2}, 1),
                ([None, {0, 1}, {4}, {2}, {1, 2}], {1, 2}, 4),
                ([{0, 1}, {1}, None, {3}], {1}, 4),
            ]
            for masks, expected, cost in cases:
                with self.subTest(expected=expected, cost=cost):
                    calls = []
                    def affinity(pid):
                        calls.append(pid)
                        if masks[pid] is None:
                            raise ProcessLookupError
                        return masks[pid]
                    result = monitor.cpu_capacity(service, range(len(masks)), root, affinity)
                    self.assertEqual(result, (expected, min(len(expected), 1.5)))
                    self.assertEqual(calls, list(range(cost)))
            cpuset.unlink()
            calls = []
            def affinity(pid):
                calls.append(pid)
                return {pid % 4}
            self.assertEqual(monitor.cpu_capacity(service, range(128), root, affinity), (set(range(4)), 1.5))
            self.assertEqual(len(calls), 128)

    def test_rss_and_pss_stop_at_required_fields_then_recheck_members(self):
        directory = Path("fixture-group")
        for proportional, contents, cost, valid in [
            (False, "Name: postmaster\nVmRSS: 200 kB\nThreads: 1\n", 2, (200, None)),
            (True, "mapping\nRss: 200 kB\nPss: 120 kB\nShared_Clean: 0 kB\n", 3, (200, 120)),
        ]:
            for final_pids in [{5}, {5, 6}]:
                stream = CountLines(contents)
                with (self.subTest(pss=proportional, members=final_pids),
                      patch.object(Path, "open", return_value=stream) as opened,
                      patch.object(monitor, "members", return_value=final_pids) as members):
                    result = monitor.resident_memory(directory, {5}, proportional)
                    self.assertEqual(result, valid if final_pids == {5} else (None, None))
                    self.assertEqual(stream.lines, cost)
                    opened.assert_called_once()
                    members.assert_called_once_with(directory)

    def test_missing_pss_field_is_unavailable(self):
        with patch.object(Path, "open", return_value=CountLines("Rss: 200 kB\n")):
            self.assertEqual(monitor.resident_memory(Path("fixture-group"), {5}, True), (None, None))

    def test_host_wait_and_softirq_read_only_the_first_stat_line(self):
        class FirstLine(io.StringIO):
            def read(self, *args):
                raise AssertionError("整机采样读取了全部 CPU/IRQ 行")
            def readline(self, *args):
                if self.tell() != 0:
                    raise AssertionError("整机采样读取了额外的行")
                return super().readline(*args)
        for text, expected in [
            ("cpu  7 0 4 19 11 2 5 0\ncpu0 5 0 2 8 2 1 3 0\n", (11, 5)),
            ("cpu0 5 0 2 8 2 1 3 0\n", None),
            ("", None),
        ]:
            with self.subTest(text=text), patch("builtins.open", return_value=FirstLine(text)):
                if expected is None:
                    with self.assertRaises(SystemExit):
                        monitor.host_wait_softirq_jiffies()
                else:
                    self.assertEqual(monitor.host_wait_softirq_jiffies(), expected)

    def test_pin_sampler_prepinned_single_cpu_with_unix_path_and_auto_client(self):
        # 模拟 8 核（4 物理核 SMT 兄弟对：(0,4), (1,5), (2,6), (3,7)）：DB 占 (0,4),(1,5)，
        # 预绑单核 3 时从宿主机核池解析客户端自动兄弟对 (2,6) 且不崩溃；若预绑至冲突核 2 则仍拒绝。
        siblings = {0: "0,4", 4: "0,4", 1: "1,5", 5: "1,5", 2: "2,6", 6: "2,6", 3: "3,7", 7: "3,7"}
        orig_read_text = Path.read_text

        def fake_read_text(path_obj, *args, **kwargs):
            s = str(path_obj).replace("\\", "/")
            for cpu, text in siblings.items():
                if s.endswith(f"/cpu{cpu}/topology/thread_siblings_list"):
                    return text + "\n"
            return orig_read_text(path_obj, *args, **kwargs)

        pinned = []
        with patch.dict(monitor.os.environ, {"CPG_UNIX_PATH": "/tmp/.s.PGSQL.55432", "CLIENT_CPUS": "auto"}, clear=False), \
             patch.object(Path, "read_text", fake_read_text), \
             patch.object(monitor, "_effective_host_cpus", return_value=set(range(8))), \
             patch.object(monitor.os, "sched_getaffinity", create=True, return_value={3}), \
             patch.object(monitor.os, "sched_setaffinity", create=True, side_effect=lambda pid, mask: pinned.append((pid, mask))):
            monitor.pin_sampler({0, 1, 4, 5})
        self.assertEqual(pinned, [(0, {3})])

        with patch.dict(monitor.os.environ, {"CPG_UNIX_PATH": "/tmp/.s.PGSQL.55432", "CLIENT_CPUS": "auto"}, clear=False), \
             patch.object(Path, "read_text", fake_read_text), \
             patch.object(monitor, "_effective_host_cpus", return_value=set(range(8))), \
             patch.object(monitor.os, "sched_getaffinity", create=True, return_value={2}), \
             patch.object(monitor.os, "sched_setaffinity", create=True):
            with self.assertRaises(SystemExit):
                monitor.pin_sampler({0, 1, 4, 5})

        # 仅设置 CPG_INTERFACE=unix（未设 CPG_UNIX_PATH 与 CLIENT_CPUS）时，同样触发客户端物理核自动避让。
        pinned.clear()
        with patch.dict(monitor.os.environ, {"CPG_INTERFACE": "unix"}, clear=True), \
             patch.object(Path, "read_text", fake_read_text), \
             patch.object(monitor, "_effective_host_cpus", return_value=set(range(8))), \
             patch.object(monitor.os, "sched_getaffinity", create=True, return_value={2, 3, 6, 7}), \
             patch.object(monitor.os, "sched_setaffinity", create=True, side_effect=lambda pid, mask: pinned.append((pid, mask))):
            monitor.pin_sampler({0, 1, 4, 5})
        self.assertEqual(pinned, [(0, {3})])

        with patch.dict(monitor.os.environ, {"CPG_INTERFACE": "unix"}, clear=True), \
             patch.object(Path, "read_text", fake_read_text), \
             patch.object(monitor, "_effective_host_cpus", return_value=set(range(8))), \
             patch.object(monitor.os, "sched_getaffinity", create=True, return_value={2}), \
             patch.object(monitor.os, "sched_setaffinity", create=True):
            with self.assertRaises(SystemExit):
                monitor.pin_sampler({0, 1, 4, 5})

        # 显式指定 CLIENT_CPUS="2,6" 时，即使未设置 Unix 环境变量也严格排除该物理核并落到独立核 3。
        pinned.clear()
        with patch.dict(monitor.os.environ, {"CLIENT_CPUS": "2,6"}, clear=True), \
             patch.object(Path, "read_text", fake_read_text), \
             patch.object(monitor.os, "sched_getaffinity", create=True, return_value={2, 3, 6, 7}), \
             patch.object(monitor.os, "sched_setaffinity", create=True, side_effect=lambda pid, mask: pinned.append((pid, mask))):
            monitor.pin_sampler({0, 1, 4, 5})
        self.assertEqual(pinned, [(0, {3})])

    def test_effective_host_cpus_falls_back_from_isolated_monitor_slice_to_online_cpus(self):
        # 模拟 32 核相邻兄弟核宿主机：DB 占 2-29，采样器通过 systemd-run -p AllowedCPUs=30,31 启动（未传 CLIENT_CPUS）。
        # 此时采样器自身 cgroup 的 cpuset.cpus.effective 仅为 "30-31"（不含 database_cpus），
        # 必须回退读取 /sys/devices/system/cpu/online ("0-31")，将 "0,1" 划给客户端并把采样器固定在 30。
        siblings_32 = {c: f"{(c // 2) * 2},{(c // 2) * 2 + 1}" for c in range(32)}
        orig_read_text = Path.read_text

        def make_reader(self_cpuset, online_cpus="0-31"):
            def fake_read(path_obj, *args, **kwargs):
                s = str(path_obj).replace("\\", "/")
                if s == "/proc/self/cgroup":
                    return "0::/system.slice/monitor.scope\n"
                if s.endswith("/system.slice/monitor.scope/cpuset.cpus.effective"):
                    return self_cpuset + "\n"
                if s == "/sys/devices/system/cpu/online":
                    return online_cpus + "\n"
                for cpu, text in siblings_32.items():
                    if s.endswith(f"/cpu{cpu}/topology/thread_siblings_list"):
                        return text + "\n"
                return orig_read_text(path_obj, *args, **kwargs)
            return fake_read

        pinned = []
        with patch.dict(monitor.os.environ, {"CPG_INTERFACE": "unix"}, clear=True), \
             patch.object(Path, "read_text", make_reader("30-31", "0-31")), \
             patch.object(monitor.os, "sched_getaffinity", create=True, return_value={30, 31}), \
             patch.object(monitor.os, "sched_setaffinity", create=True, side_effect=lambda pid, mask: pinned.append((pid, mask))):
            monitor.pin_sampler(set(range(2, 30)))
        self.assertEqual(pinned, [(0, {30})])

        # 容器级全局 cpuset（"0-15" 完整包含 database_cpus {2..11} 且剩余核 {0,1,12..15} >= 3）直接采用，不越界读宿主机 0-31。
        with patch.object(Path, "read_text", make_reader("0-15", "0-31")):
            pool = monitor._effective_host_cpus({14}, set(range(2, 12)), set(range(2, 12)))
        self.assertEqual(pool, set(range(16)))


if __name__ == "__main__":
    unittest.main()
