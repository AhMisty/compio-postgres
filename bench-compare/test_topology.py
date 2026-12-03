"""验证同机 Unix 域套接字路径解析、三方物理核隔离与无网卡监控契约。"""

import os
from pathlib import Path
import runpy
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

        # 数据库核心不足客户端 2 倍（DB 仅 2 逻辑线程 vs 客户端 2 逻辑线程）必须拒绝。
        with self.assertRaises(ValueError):
            topology.same_host_plan("0,16", "2,18", allowed=all_32, siblings_fn=smt_32_siblings)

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


if __name__ == "__main__":
    unittest.main()
