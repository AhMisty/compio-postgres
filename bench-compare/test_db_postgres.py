"""PG19 采样契约单测，真库用例可使用仅监听私有 Unix 套接字的原生实例或隔离容器。"""

import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import db_postgres as pg


def observations(previous, current):
    return {metric: (num, den) for _, metric, num, den in pg.indicators(previous, current, 2)}


class IndicatorTests(unittest.TestCase):
    def test_resets_timing_and_gauges_are_independent(self):
        a = dict.fromkeys(pg.FIELDS, 0)
        a.update(pg_server_start_us=101, pg_target_id="a" * 64, pg_io_waiters=3, pg_wal_reset_us=90,
                 pg_relation_io_reset_id="a", pg_wal_io_reset_id="b", pg_lock_reset_id="c")
        b = a | dict(pg_relation_reads=2, pg_relation_read_ms=5.0, pg_io_waiters=4,
                     pg_wal_bytes=32, pg_wal_fsync_ms=None)
        metrics = observations(a, b)
        self.assertEqual(metrics["pg_relation_read_ms_per_op"], (5.0, 2))
        self.assertEqual(metrics["pg_relation_write_ms_per_op"], (0, 0))
        self.assertEqual(metrics["pg_wal_fsync_ms_per_op"], (None, None))
        self.assertEqual(metrics["pg_wal_bytes_per_s"], (32, 2))
        self.assertEqual(metrics["pg_io_waiters_sample_mean"], (8, 2))
        changed = observations(a, b | {"pg_relation_io_reset_id": "new"})
        self.assertEqual(changed["pg_relation_read_bytes_per_s"], (None, None))
        self.assertEqual(changed["pg_wal_bytes_per_s"], (32, 2))
        self.assertTrue(all(x == (None, None) for x in observations(a, b | {"pg_server_start_us": 102}).values()))
        self.assertTrue(all(x == (None, None) for x in observations(None, b).values()))

    def test_unavailable_is_not_zero_and_time_without_reads_has_no_average(self):
        empty = pg.empty_sample("timeout")
        self.assertEqual(set(empty), set(pg.FIELDS))
        self.assertNotIn("pid", empty)
        self.assertTrue(all(empty[f] is None for f in pg.GAUGES))
        a = dict(pg_server_start_us=1, pg_target_id="a" * 64, pg_relation_io_reset_id="same", pg_relation_reads=3, pg_relation_read_ms=2)
        b = a | {"pg_relation_read_ms": 4}
        self.assertEqual(observations(a, b)["pg_relation_read_ms_per_op"], (None, None))
        self.assertEqual(observations(a, b)["pg_relation_read_ms_per_s"], (2, 2))

    def test_silent_client_times_out_and_is_reaped(self):
        command = (sys.executable, "-u", "-c", "import time; time.sleep(15)")
        with pg.PostgresSampler(command=command, timeout=.15) as sampler:
            self.assertEqual(sampler.sample()["pg_status"], "timeout")
            self.assertIsNone(sampler.process)
            self.assertIsNone(sampler.backend_pid)

    def test_missing_client_fails_without_retry_or_secret_output(self):
        with pg.PostgresSampler(command=("cpg-nonexistent-psql-command",)) as sampler:
            self.assertEqual(sampler.sample(), pg.empty_sample("unavailable"))
            self.assertEqual(sampler.sample(), pg.empty_sample("unavailable"))
            self.assertIsNone(sampler.backend_pid)

    def test_reset_copy_out_table_validates_rows_and_emits_freeze_checkpoint(self):
        ddl = pg.reset_copy_out_table(200_000)
        self.assertIn("DROP TABLE IF EXISTS cpg_bench_copy_out;", ddl)
        self.assertIn("CREATE TABLE cpg_bench_copy_out (id int4 NOT NULL, tag text NOT NULL, payload text NOT NULL);", ddl)
        self.assertIn("generate_series(1, 200000)", ddl)
        self.assertIn("VACUUM (FREEZE, ANALYZE) cpg_bench_copy_out;", ddl)
        self.assertTrue(ddl.endswith("CHECKPOINT;"))
        for invalid in (0, -1, True, False, "200000", "1); DROP TABLE x; --", 1.5):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                pg.reset_copy_out_table(invalid)


@unittest.skipUnless(os.environ.get("CPG_TEST_DB_POSTGRES") in ("1", "native"), "需要显式启用 PG19 真库夹具")
class PostgresLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ["CPG_TEST_DB_POSTGRES"] == "native":
            cls.start_native()
        else:
            cls.start_container()
        cls.sql("CREATE TABLE cpg_probe(id int PRIMARY KEY, v int); INSERT INTO cpg_probe VALUES (1,0);"
                "CREATE ROLE cpg_probe_limited LOGIN;")

    @classmethod
    def start_native(cls):
        env = dict(os.environ)
        if not shutil.which("postgres") and Path("/usr/lib/postgresql/19/bin/postgres").is_file():
            env["PATH"] = f"/usr/lib/postgresql/19/bin:{env.get('PATH', '')}"
        version = subprocess.check_output(["postgres", "--version"], env=env, text=True, encoding="utf-8")
        if not version.startswith("postgres (PostgreSQL) 19."):
            raise RuntimeError("原生夹具需要 PostgreSQL 19 工具")
        as_root = hasattr(os, "geteuid") and os.geteuid() == 0
        if as_root and not shutil.which("runuser"):
            raise RuntimeError("以 root 启动原生夹具需要 runuser 命令与 postgres 系统用户")
        prefix = ["runuser", "-u", "postgres", "--", "env", f"PATH={env.get('PATH', '')}"] if as_root else []
        directory = Path(tempfile.mkdtemp(prefix="cpg-sampler-"))
        if as_root:
            shutil.chown(directory, "postgres", "postgres")
            directory.chmod(0o700)
        data = directory / "data"

        def cleanup():
            if (data / "postmaster.pid").is_file():
                subprocess.run([*prefix, "pg_ctl", "-D", data, "-m", "immediate", "-w", "stop"],
                               env=env, check=True, stdout=subprocess.DEVNULL)
            shutil.rmtree(directory)

        cls.addClassCleanup(cleanup)
        subprocess.run([*prefix, "initdb", "-D", data, "-U", "postgres", "--auth-local=trust", "--auth-host=reject",
                        "--no-locale", "--encoding=UTF8", "--no-instructions"],
                       env=env, check=True, stdout=subprocess.DEVNULL)
        options = shlex.join(["-k", str(directory), "-p", "5432", "-c", "listen_addresses=",
                              "-c", "track_io_timing=on", "-c", "track_wal_io_timing=on", "-c", "deadlock_timeout=100ms"])
        subprocess.run([*prefix, "pg_ctl", "-D", data, "-l", directory / "server.log", "-o", options, "-w", "start"],
                       env=env, check=True, stdout=subprocess.DEVNULL)
        psql_bin = shutil.which("psql", path=env.get("PATH")) or "psql"
        cls.base = [psql_bin, "-h", str(directory), "-p", "5432", "-U", "postgres", "-d", "postgres"]

    @classmethod
    def start_container(cls):
        from postgres_fixture import image

        if not shutil.which("docker"):
            raise RuntimeError("缺少 Docker")
        env = dict(os.environ, POSTGRES_PASSWORD=secrets.token_hex(28))
        ident = subprocess.check_output(
            ["docker", "run", "--pull=never", "--rm", "-d", "--network", "none", "-e", "POSTGRES_PASSWORD",
             image(), "-c", "track_io_timing=on", "-c", "track_wal_io_timing=on", "-c", "deadlock_timeout=100ms"],
            env=env, text=True, encoding="utf-8", stderr=subprocess.DEVNULL).strip()
        if not re.fullmatch(r"[0-9a-f]{64}", ident):
            raise RuntimeError("无法识别本次测试的容器")
        cls.addClassCleanup(subprocess.run, ["docker", "stop", "-t", "4", ident],
                            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.base = ["docker", "exec", "-i", ident, "psql", "-h", "/var/run/postgresql", "-U", "postgres", "-d", "postgres"]
        end = time.monotonic() + 60
        while time.monotonic() < end:
            running = subprocess.run(["docker", "exec", ident, "sh", "-c", 'test "$(cat /proc/1/comm)" = postgres'],
                                     capture_output=True).returncode == 0
            if running and cls.sql("SELECT 1", check=False).strip() == "1":
                break
            time.sleep(.2)
        else:
            raise RuntimeError("临时 PG19 启动超时")

    @classmethod
    def sql(cls, statements, check=True):
        return subprocess.run([*cls.base, "-XqAtw", "-v", "ON_ERROR_STOP=1"], input=statements,
                              text=True, encoding="utf-8", capture_output=True, check=check, timeout=15).stdout

    def session(self):
        proc = subprocess.Popen([*self.base, "-XqAtw", "-v", "ON_ERROR_STOP=1"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, encoding="utf-8")
        def close():
            proc.stdin.close()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()
        self.addCleanup(close)
        return proc

    @staticmethod
    def until(sampler, predicate):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            sample = sampler.sample()
            if predicate(sample):
                return sample
            time.sleep(.1)
        raise AssertionError("未观察到预期的 PG 指标状态")

    def test_lock_blocker_and_release_wal_storage_and_resets(self):
        with pg.PostgresSampler(self.base, timeout=8) as sampler:
            before = sampler.sample()
            self.assertEqual(before["pg_status"], "ok")
            self.assertTrue(sampler.is_local)
            pid = sampler.backend_pid
            self.assertGreater(pid, 0)
            self.assertEqual(before["pg_active_backends"], 0)
            self.assertEqual(before["pg_track_io_timing"], 1)
            self.assertEqual(before["pg_track_wal_io_timing"], 1)
            holder, waiter = self.session(), self.session()
            holder.stdin.write("BEGIN; UPDATE cpg_probe SET v=v+1 WHERE id=1; SELECT 1;\n")
            holder.stdin.flush()
            self.assertEqual(holder.stdout.readline().strip(), "1")
            waiter.stdin.write("UPDATE cpg_probe SET v=v+1 WHERE id=1; SELECT 2;\n")
            waiter.stdin.flush()
            try:
                waiting = self.until(sampler, lambda row: row["pg_lock_waiters"] == 1)
                self.assertEqual(waiting["pg_blocker_backends"], 1)
                time.sleep(.15)
            finally:
                holder.stdin.write("COMMIT; SELECT 3;\n")
                holder.stdin.flush()
            self.assertEqual(holder.stdout.readline().strip(), "3")
            self.assertEqual(waiter.stdout.readline().strip(), "2")
            self.sql("INSERT INTO cpg_probe SELECT i,i FROM generate_series(2,10000)i; CHECKPOINT;")
            after = self.until(sampler, lambda row: row["pg_lock_waits"] > before["pg_lock_waits"]
                               and row["pg_wal_bytes"] > before["pg_wal_bytes"]
                               and row["pg_relation_write_bytes"] > before["pg_relation_write_bytes"])
            self.assertEqual(after["pg_lock_waiters"], 0)
            self.assertEqual(after["pg_blocker_backends"], 0)
            self.assertGreater(after["pg_lock_wait_ms"], before["pg_lock_wait_ms"])
            self.assertGreater(after["pg_wal_writes"], before["pg_wal_writes"])
            self.assertEqual(pid, sampler.backend_pid)
            self.assertEqual(set(after), set(pg.FIELDS))
            self.sql("SELECT pg_stat_reset_shared('wal');")
            reset = self.until(sampler, lambda row: row["pg_wal_reset_us"] != after["pg_wal_reset_us"])
            self.assertEqual(observations(after, reset)["pg_wal_bytes_per_s"], (None, None))
            self.sql("SELECT pg_stat_reset_shared('io');")
            io_reset = self.until(sampler, lambda row: row["pg_relation_io_reset_id"] != reset["pg_relation_io_reset_id"])
            self.assertEqual(observations(reset, io_reset)["pg_relation_writes_per_s"], (None, None))

    def test_role_visibility_and_separate_timing_switches(self):
        limited = [*self.base, "-U", "cpg_probe_limited"]
        self.sql("REVOKE SELECT ON pg_catalog.pg_stat_lock FROM PUBLIC;")
        try:
            with pg.PostgresSampler(limited, timeout=8) as sampler:
                row = sampler.sample()
                self.assertEqual(row["pg_activity_status"], "permission_denied")
                self.assertEqual(row["pg_lock_status"], "permission_denied")
                self.assertIsNone(row["pg_lock_waiters"])
                self.assertIsNone(row["pg_lock_waits"])
                self.assertIsNotNone(row["pg_wal_bytes"])
        finally:
            self.sql("GRANT SELECT ON pg_catalog.pg_stat_lock TO PUBLIC;")
        for data_timing, wal_timing in [("off", "on"), ("on", "off")]:
            options = f"-c track_io_timing={data_timing} -c track_wal_io_timing={wal_timing}"
            command = [*self.base, "-d", f"dbname=postgres options='{options}'"]
            with pg.PostgresSampler(command, timeout=8) as sampler:
                row = sampler.sample()
                self.assertEqual(row["pg_relation_read_ms"] is not None, data_timing == "on")
                self.assertEqual(row["pg_wal_write_ms"] is not None, wal_timing == "on")
                self.assertIsNotNone(row["pg_relation_reads"])
                self.assertIsNotNone(row["pg_wal_writes"])

    def test_target_expression_matches_client_and_distinguishes_databases(self):
        provision = Path(__file__).with_name("provision-role.sql").read_text(encoding="utf-8")
        self.sql("CREATE ROLE cpg LOGIN;\n" + provision)
        expr = subprocess.check_output([sys.executable, "-B", pg.__file__, "--target-expression"],
                                       text=True, encoding="utf-8").strip()
        self.assertEqual(expr, pg.TARGET_EXPR)
        self.assertEqual(len(expr.splitlines()), 1)
        query = subprocess.check_output([sys.executable, "-B", pg.__file__, "--baseline-query"],
                                        text=True, encoding="utf-8").strip()
        self.assertEqual(query, pg.BASELINE_SQL.strip())
        self.assertEqual(self.sql(query).strip(), "")  # 本夹具仅启用本地 Unix 套接字明文连接。
        restricted = "SET ROLE cpg; SET jit=on;"
        initial = self.sql(f"{restricted} SELECT {pg.CONDITIONS_EXPR}").strip()
        self.assertRegex(initial, r"^[0-9a-f]{64}$")
        self.assertNotEqual(self.sql(f"{restricted} SET jit=off; SELECT {pg.CONDITIONS_EXPR}").strip(), initial)
        self.assertEqual(self.sql("SET ROLE cpg; SELECT pg_has_role(current_user, 'pg_read_all_settings', 'USAGE')"), "f\n")
        self.sql("CREATE DATABASE cpg_stats_target_other;")
        try:
            with (pg.PostgresSampler(self.base, timeout=8) as first,
                  pg.PostgresSampler([*self.base, "-d", "cpg_stats_target_other"], timeout=8) as second):
                a, b = first.sample(), second.sample()
                self.assertEqual(a["pg_server_start_us"], b["pg_server_start_us"])
                self.assertRegex(a["pg_target_id"], r"^[0-9a-f]{64}$")
                self.assertRegex(b["pg_target_id"], r"^[0-9a-f]{64}$")
                self.assertNotEqual(a["pg_target_id"], b["pg_target_id"])
                self.assertEqual(self.sql(f"SET TIME ZONE 'Pacific/Chatham'; SELECT {expr};").strip(),
                                 a["pg_target_id"])
                self.assertTrue(all(v == (None, None) for v in observations(a, b).values()))
        finally:
            self.sql("DROP DATABASE cpg_stats_target_other;")

    def test_established_connection_loss_clears_instance_identity(self):
        with pg.PostgresSampler(self.base, timeout=5) as sampler:
            connected = sampler.sample()
            self.assertEqual(connected["pg_status"], "ok")
            self.assertTrue(sampler.is_local)
            self.assertGreater(sampler.backend_pid, 0)
            self.assertEqual(self.sql(f"SELECT pg_terminate_backend({sampler.backend_pid}, 3000);").strip(), "t")
            lost = sampler.sample()
            self.assertEqual(lost, pg.empty_sample("unavailable"))
            self.assertIsNone(sampler.backend_pid)
            self.assertIsNone(sampler.is_local)
            self.assertIsNone(sampler.process)
            self.assertEqual(sampler.sample(), lost)
            self.assertTrue(all(value == (None, None) for value in observations(connected, lost).values()))

    def test_reset_fingerprint_changes_even_if_latest_row_does_not(self):
        fingerprint = pg.reset_id("key")
        def read(first):
            sql = f"SELECT max(stats_reset), {fingerprint} FROM (VALUES ('a',timestamptz '{first}'), " \
                  "('b',timestamptz '2020-03-01')) t(key,stats_reset);"
            return self.sql(sql).strip().split("|")
        latest, old = read("2020-01-01")
        new_latest, changed = read("2020-02-01")
        self.assertEqual(latest, new_latest)
        self.assertNotEqual(old, changed)


if __name__ == "__main__":
    unittest.main()
