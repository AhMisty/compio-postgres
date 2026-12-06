"""验证同机 Unix 域套接字路径解析、三方物理核隔离与无网卡监控契约。"""

import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import unittest
from unittest.mock import Mock, patch

import clock_probe
import topology


def smt_32_siblings(cpu):
    """模拟 16 物理核 32 逻辑线程（i 与 i+16 互为 SMT 兄弟核）。"""
    core = cpu % 16
    return {core, core + 16}


class TopologyAndUnixTests(unittest.TestCase):
    def test_parse_unix_socket_path(self):
        self.assertEqual(
            topology.parse_unix_socket_path("/var/run/postgresql/.s.PGSQL.55432"),
            ("/var/run/postgresql", 55432),
        )
        self.assertEqual(
            topology.parse_unix_socket_path("/.s.PGSQL.5432"),
            ("/", 5432),
        )
        self.assertEqual(
            topology.parse_unix_socket_path("/tmp/pg dir/.s.PGSQL.5433"),
            ("/tmp/pg dir", 5433),
        )
        for bad in (
            "",
            "/tmp/pg.sock",
            "relative/.s.PGSQL.5432",
            "/var/run/postgresql/",
            "/var/run/postgresql/.s.PGSQL.0",
            "/var/run/postgresql/.s.PGSQL.70000",
            "/var/run/postgresql/.s.PGSQL.bad",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                topology.parse_unix_socket_path(bad)

    def test_same_host_plan_enforces_three_way_physical_core_isolation(self):
        all_32 = set(range(32))
        # 16c32t 拓扑：DB 占 14 物理核（2-15,18-31），自动为客户端分配 0,16，监控核分配 1。
        client_cpus, monitor_cpu = topology.same_host_plan(
            "auto", "2-15,18-31", allowed=all_32, siblings_fn=smt_32_siblings
        )
        self.assertEqual(client_cpus, "0,16")
        self.assertEqual(monitor_cpu, 1)

        # 显式指定 1,17 给客户端时，监控核落在剩余独立核 0。
        client_cpus, monitor_cpu = topology.same_host_plan(
            "1,17", "2-15,18-31", allowed=all_32, siblings_fn=smt_32_siblings
        )
        self.assertEqual(client_cpus, "1,17")
        self.assertEqual(monitor_cpu, 0)

        # 客户端与数据库共享 SMT 兄弟核（DB 仅列 0，客户端请求 0,16）必须拒绝。
        with self.assertRaises(ValueError):
            topology.same_host_plan("0,16", "0,2-15", allowed=all_32, siblings_fn=smt_32_siblings)

        # 缺少独立监控核心（DB 占 15 核、仅剩 1 物理核给客户端）必须拒绝。
        with self.assertRaises(ValueError):
            topology.same_host_plan("auto", "1-15,17-31", allowed=all_32, siblings_fn=smt_32_siblings)

        # 数据库核心不足客户端 2 倍（2 核或 3 核 vs 客户端 2 核）必须拒绝；达到 4 核则通过。
        with self.assertRaises(ValueError):
            topology.same_host_plan("0,16", "2,18", allowed=all_32, siblings_fn=smt_32_siblings)
        with self.assertRaises(ValueError):
            topology.same_host_plan("0,16", "2,3,18", allowed=all_32, siblings_fn=smt_32_siblings)
        self.assertEqual(
            topology.same_host_plan("0,16", "2,3,18,19", allowed=all_32, siblings_fn=smt_32_siblings),
            ("0,16", 1),
        )

    def test_validate_unix_socket_and_parse_unix_cli(self):
        sock_path = "/tmp/pg dir/.s.PGSQL.55432"
        with patch("topology.os.stat", return_value=Mock(st_mode=stat.S_IFSOCK | 0o600)):
            self.assertEqual(topology.validate_unix_socket(sock_path), ("/tmp/pg dir", 55432))
        with patch("topology.os.stat", return_value=Mock(st_mode=stat.S_IFREG | 0o600)):
            with self.assertRaisesRegex(ValueError, "不是 Unix 域套接字"):
                topology.validate_unix_socket(sock_path)
        with patch("topology.os.stat", side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):
                topology.validate_unix_socket(sock_path)

        # CLI --parse-unix 先打印端口再打印目录（支持含空格目录与环境变量回退）。
        for argv, env in (
            (["topology.py", "--parse-unix", sock_path], {}),
            (["topology.py", "--parse-unix"], {"CPG_UNIX_PATH": sock_path}),
        ):
            buf = io.StringIO()
            with patch.object(sys, "argv", argv), \
                 patch.dict(os.environ, env, clear=True), \
                 contextlib.redirect_stdout(buf):
                runpy.run_path(str(Path(__file__).with_name("topology.py")), run_name="__main__")
            self.assertEqual(buf.getvalue().strip(), "55432 /tmp/pg dir")

    def test_private_interface_validates_rfc1918_and_non_local_route(self):
        good_route = Mock(returncode=0, stdout=json.dumps([{"dev": "eth1", "prefsrc": "10.0.0.2"}]).encode("utf-8"))
        with patch.dict(os.environ, {"CPG_HOST": "10.0.0.10"}, clear=True), \
             patch("topology.subprocess.run", return_value=good_route):
            self.assertEqual(topology.private_interface(), "eth1")

        for host, proc_ret in (
            ("", good_route),
            ("8.8.8.8", good_route),
            ("10.0.0.10", Mock(returncode=1, stdout=b"")),
            ("10.0.0.10", Mock(returncode=0, stdout=json.dumps([{"dev": "lo", "prefsrc": "10.0.0.10"}]).encode("utf-8"))),
            ("10.0.0.10", Mock(returncode=0, stdout=json.dumps([{"type": "local", "dev": "eth1", "prefsrc": "10.0.0.10"}]).encode("utf-8"))),
            ("10.0.0.10", Mock(returncode=0, stdout=json.dumps([{"dev": "eth1", "prefsrc": "1.2.3.4"}]).encode("utf-8"))),
        ):
            with self.subTest(host=host), \
                 patch.dict(os.environ, {"CPG_HOST": host} if host else {}, clear=True), \
                 patch("topology.subprocess.run", return_value=proc_ret):
                with self.assertRaises(ValueError):
                    topology.private_interface()

    def test_unix_interface_returns_zero_nic_bytes(self):
        client_mod = runpy.run_path(str(Path(__file__).with_name("client_monitor.py")))
        db_mod = runpy.run_path(str(Path(__file__).with_name("db_monitor.py")))
        self.assertEqual(client_mod["net_bytes"]("unix"), (0, 0))
        self.assertEqual(db_mod["net_bytes"]("unix"), (0, 0))

    def test_clock_probe_uses_unix_socket_without_pghostaddr(self):
        completed = Mock(returncode=0, stdout=b"1700000000123\n")
        env = {
            "CPG_UNIX_PATH": "/var/run/postgresql/.s.PGSQL.55432",
            "CPG_USER": "cpg",
            "CPG_PASSWORD": "secret",
            "CPG_DATABASE": "postgres",
            "PGHOSTADDR": "10.0.0.1",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("clock_probe.subprocess.run", return_value=completed) as run_mock:
            value = clock_probe.database_ms()
        self.assertEqual(value, 1700000000123)
        passed_env = run_mock.call_args.kwargs["env"]
        self.assertEqual(passed_env["PGHOST"], "/var/run/postgresql")
        self.assertEqual(passed_env["PGPORT"], "55432")
        self.assertNotIn("PGHOSTADDR", passed_env)

    def test_select_monitor_cpu_excludes_smt_siblings_and_fails_when_exhausted(self):
        # 仅排除逻辑核 0 时，其超线程兄弟核 16 也必须一并排除，避免监控进程与发压核争抢同一物理核。
        self.assertEqual(
            topology.select_monitor_cpu("0", allowed={0, 1, 16, 17}, siblings_fn=smt_32_siblings),
            1,
        )
        self.assertEqual(
            topology.select_monitor_cpu("0", "2-15", allowed=set(range(32)), siblings_fn=smt_32_siblings),
            1,
        )
        # 所有物理核均被发压核或数据库核（含各自 SMT 兄弟核）占用时必须拒绝。
        with self.assertRaisesRegex(ValueError, "缺少独立物理核心供监控进程使用"):
            topology.select_monitor_cpu("0", "1", allowed={0, 1, 16, 17}, siblings_fn=smt_32_siblings)
        # 容器等缺少 sysfs thread_siblings_list 的环境退回按显式列表排除。
        with patch.object(topology.Path, "is_file", return_value=False):
            self.assertEqual(topology.select_monitor_cpu("0", allowed={0, 2}), 2)
            with self.assertRaisesRegex(ValueError, "缺少独立物理核心供监控进程使用"):
                topology.select_monitor_cpu("0,2", allowed={0, 2})


if __name__ == "__main__":
    unittest.main()
