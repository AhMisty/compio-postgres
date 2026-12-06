#!/usr/bin/env python3
"""在 PostgreSQL 19 真库夹具内验证对照程序。所有观测仅用于功能断言。"""

import argparse
from contextlib import contextmanager
import csv
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

from summarize import CSV_HEADER, check_payload, heap_samples, validate_observations


@contextmanager
def warmup_listener(enabled):
    """每个写入单元独占一个权限为 0700 的短路径目录，退出时回收其中的套接字。"""
    if not enabled:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="cpg-w-", dir="/tmp") as directory:
        path = str(Path(directory) / "ready")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(path)
            listener.listen(1)
            yield listener


def check_warmup_barrier(listener, client, check_baseline, deadline):
    """所有 lane 在门内等待，外部会话核对成功后打开同一进程的计时窗口。"""
    def wait_for(stream):
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "等待写入预热屏障超时")
            require(client.poll() is None, "客户端在写入预热屏障前退出")
            if select.select([stream], [], [], min(0.1, remaining))[0]:
                return

    wait_for(listener)
    connection, _ = listener.accept()
    with connection:
        peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        require(struct.unpack("3i", peer)[0] == client.pid, "写入预热报告与发压进程不匹配")
        message = b""
        while not message.endswith(b"\n"):
            wait_for(connection)
            fragment = connection.recv(22)
            require(fragment and len(message) + len(fragment) <= 21, "写入预热提交数帧无效")
            message += fragment
        require(re.fullmatch(rb"[1-9][0-9]{0,19}\n", message), "需要正整数预热提交数")
        completed = int(message)
        require(completed < 2**64, "写入预热提交数超出范围")
        check_baseline(completed)
        require(time.monotonic() < deadline, "写入预热基线核验超时")
        connection.sendall(b"GO\n")
        return completed


class Failure(Exception):
    """可以直接向维护者展示的失败原因。"""


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def execute(args, env, *, stdin=None, timeout=90):
    try:
        return subprocess.run(args, env=env, input=stdin, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Failure("子进程超时") from None
    except OSError:
        raise Failure("无法启动所需程序") from None


PG_STRIP_VARS = (
    "PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD",
    "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE", "PGSSLMODE", "PGSSLROOTCERT",
    "PGSSLCERT", "PGSSLKEY", "PGCHANNELBINDING", "PGAPPNAME", "PGCONNECT_TIMEOUT",
    "PGOPTIONS",
)


class Database:
    def __init__(self, env):
        self.env = {k: v for k, v in env.items() if k not in PG_STRIP_VARS}
        self.admin = env["CPG_DATABASE"]
        self.name = "cpg_smoke_" + secrets.token_hex(8)

    def sql(self, statement, *, admin=False):
        dbname = self.admin if admin else self.name
        env = self.env | {"PGPASSWORD": self.env["CPG_PASSWORD"], "PGCONNECT_TIMEOUT": "8"}
        container = env.get("CPG_SMOKE_CONTAINER")
        if container:
            cmd = ["docker", "exec", "-i", "--env", "PGPASSWORD", container, "psql"]
        else:
            cmd = ["psql", "-h", self.env["CPG_HOST"], "-p", self.env["CPG_PORT"]]
        result = execute([*cmd, "-X", "-w", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1",
                          "-U", self.env["CPG_USER"], "-d", dbname], env, stdin=statement)
        require(result.returncode == 0, "夹具 SQL 执行失败")
        return result.stdout.strip()

    def sessions(self):
        return int(self.sql("SELECT coalesce((SELECT sessions FROM pg_stat_database "
                            f"WHERE datname='{self.name}'), 0)", admin=True))

    def check_closed(self, expected):
        for _ in range(20):
            current = self.sessions()
            active = self.sql("SELECT count(*) FROM pg_stat_activity "
                              f"WHERE datname='{self.name}' AND backend_type='client backend'", admin=True)
            if current == expected and active == "0":
                return
            time.sleep(0.1)
        raise Failure("数据库实际会话数或关闭状态与客户端观测不符")


def modes():
    login = [
        "compio", "compio-sync", "compio-bridge", "zero-compio",
        "tokio", "tokio-tpc", "sqlx", "pgx", "diesel", "seaorm",
    ]
    streams = ["compio", "compio-sync", "tokio", "tokio-tpc", "sqlx", "pgx",
               "diesel-sync-copy", "seaorm-sqlx-copy"]
    if sys.platform == "linux":
        streams.append("compio-multishot")
    return login, streams


def executable(directory, mode, workload):
    if mode.startswith("zero-compio"):
        client = "zero-compio-tls" if workload in ("tls", "tls_connect") else "zero-compio"
    else:
        client = {
            "compio-sync": "compio-sync",
            "compio-bridge": "compio-bridge",
            "pgxpool": "pgx",
            "deadpool": "tokio",
        }.get(mode, mode.split("-", 1)[0])
    suffix = ".exe" if os.name == "nt" else ""
    path = directory / f"compare-{client}{suffix}"
    require(path.is_file(), f"缺少 {mode} 的比较程序")
    return path


class Checks:
    def __init__(self, directory, db, work):
        self.directory = directory
        self.db = db
        self.work = work
        self.count = 0
        self.label = "准备"
        self.traced = directory.name == "allocations"
        self.unix_path = db.env.get("CPG_UNIX_PATH", "").strip()
        self.env = db.env | {
            "CPG_DATABASE": db.name, "CPG_MIN_SAMPLES": "0", "CPG_MAX_SECONDS": "15",
            "CPG_WORKERS": "2", "CPG_CONCURRENCY": "2", "CPG_COPY_IN_ROWS": "3",
            "CPG_COPY_OUT_ROWS": "101", "CPG_WRITE_ROWS": "128", "CPG_RECEIVE_MULTI": "0",
            "CPG_COPY_IN_SEGMENT": "0", "CPG_HISTOGRAM_PATH": "", "CPG_HEAP_TRACE_PATH": "",
            "CPG_UNIX_PATH": "",
        }

    def invoke(self, mode, workload, *, extra=None, seconds=1, depth=1, tasks=2, reject=False, check_baseline=None):
        env = self.env | {"CPG_CLIENT_MODE": mode, "CPG_WORKLOAD": workload} | (extra or {})
        env.pop("CPG_WRITE_WARMUP_SOCKET", None)
        env["CPG_CONCURRENCY"] = str(tasks)
        self.label = f"{mode}/{workload}/D{depth}/K{tasks}"
        trace = None
        if self.traced and not reject and workload != "copy_in":
            trace = self.work / f"heap-{self.count}.csv"
            env["CPG_HEAP_TRACE_PATH"] = str(trace)
        command = [executable(self.directory, mode, workload), "2", str(depth), str(seconds), "1" if check_baseline else "0"]
        if check_baseline:
            with warmup_listener(True) as listener:
                env["CPG_WRITE_WARMUP_SOCKET"] = listener.getsockname()
                with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True, encoding="utf-8", errors="replace") as proc:
                    try:
                        check_warmup_barrier(listener, proc, check_baseline, time.monotonic() + 90)
                        out, err = proc.communicate(timeout=90)
                        result = subprocess.CompletedProcess(command, proc.returncode, out, err)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.communicate()
        else:
            result = execute(command, env)
        if reject:
            require(result.returncode != 0, "错误主机名或无效输出未被拒绝")
            output = result.stdout + result.stderr
            require(all(value not in output for value in (env["CPG_PASSWORD"], env["CPG_TLS_SERVER_NAME"])),
                    "客户端错误输出中包含测试凭据或受保护的端点信息")
            return None
        require(result.returncode == 0, "客户端退出失败")
        reader = csv.DictReader(io.StringIO(result.stdout))
        require(reader.fieldnames == CSV_HEADER, "结果表头不符")
        rows = list(reader)
        require(len(rows) == 1, "客户端应只输出一条观测摘要")
        row = rows[0]
        require([row[k] for k in ("workload", "client", "connections", "inflight", "concurrency", "workers")]
                == [workload, mode, "2", str(depth), str(tasks), "2"], "客户端报告的运行参数不符")
        try:
            validate_observations(row, 1)
            check_payload(row, int(env["CPG_COPY_IN_ROWS"]), int(env["CPG_COPY_OUT_ROWS"]))
        except SystemExit as exc:
            raise Failure(str(exc)) from None
        if trace is not None:
            try:
                for _ in heap_samples(trace, row):
                    pass
            except SystemExit:
                raise Failure("原生分配时序未覆盖测量窗口") from None
        return row

    def verify(self):
        logins, streams = modes()
        for mode in logins:
            before = self.db.sessions()
            row = self.invoke(mode, "tls_connect")
            require(int(row["payload_bytes"]) == 0, "登录产生了未预期的业务载荷")
            self.db.check_closed(before + int(row["completed"]))
            self.count += 1
            self.invoke(mode, "tls_connect", extra={"CPG_TLS_SERVER_NAME": "wrong.invalid"}, reject=True)
            self.count += 1

        self.label = "建立点查和事务夹具"
        self.db.sql("""
            CREATE TABLE cpg_bench_read (id integer PRIMARY KEY, val integer NOT NULL);
            INSERT INTO cpg_bench_read VALUES (42, 42);
        """)
        self.db.sql("""
            CREATE TABLE cpg_bench_tx (id int4 PRIMARY KEY, bal int8 NOT NULL, ver int4 NOT NULL, note text NOT NULL);
            INSERT INTO cpg_bench_tx SELECT id, 0, 0, repeat('w',32) FROM generate_series(1,128) id;
        """)
        pools = [
            "compio-pool", "zero-compio-pool", "compio-bridge", "compio-sync",
            "deadpool", "sqlx-pool", "diesel", "seaorm", "pgxpool",
        ]
        if sys.platform == "linux":
            pools.insert(1, "compio-pool-crate")
        for mode in pools:
            self.invoke(mode, "concurrency", tasks=16)
            self.count += 1
        for mode in ("compio-service", "compio-bridge", "tokio-mux", "tokio-tpc-mux", "pgx-mux", "pgx-mux-drain"):
            self.invoke(mode, "concurrency", depth=4, tasks=16)
            self.count += 1
        plain = [m for m in streams if m == "compio-multishot"]
        def mode_extra(mode):
            return {"CPG_RECEIVE_MULTI": "1"} if mode == "compio-multishot" else {}
        for mode in ("compio", "compio-ring", "compio-group", "compio-service", *plain,
                     "zero-compio", "zero-compio-group", "compio-bridge",
                     "tokio", "tokio-tpc", "diesel", "pgx", "pgx-group", "pgx-batch"):
            self.invoke(mode, "read", extra=mode_extra(mode), depth=4, tasks=8)
            self.count += 1
        if self.unix_path and os.name == "posix":
            unix_extra = {"CPG_UNIX_PATH": self.unix_path}
            unix_modes = ["compio", "zero-compio", "zero-compio-pool",
                          "compio-bridge", "compio-sync", "tokio", "sqlx", "diesel", "seaorm", "pgx"]
            if sys.platform == "linux":
                unix_modes.insert(1, "compio-pool-crate")
            for mode in unix_modes:
                self.invoke(mode, "read", extra=unix_extra)
                self.count += 1
            self.invoke("compio", "tls_connect", extra=unix_extra, reject=True)
            self.count += 1
        writes = [*pools, "compio", "compio-service", "zero-compio", "tokio", "tokio-tpc", "sqlx", "pgx"]
        tx_pipelines = ("compio-tx-pipeline", "zero-compio-tx-pipeline", "pgx-tx-pipeline")
        def committed():
            values = self.db.sql("SELECT count(*),sum(bal),sum(ver),count(*) FILTER (WHERE bal<>ver OR ver<0) "
                                 "FROM cpg_bench_tx").split("|")
            require(len(values) == 4 and values[0] == "128" and values[1] == values[2] and values[3] == "0",
                    "写入夹具的行数、余额或版本不符")
            return int(values[1])
        for mode in [*writes, *plain, *tx_pipelines]:
            before = committed()
            baseline = before
            def check(count):
                nonlocal baseline
                baseline = committed()
                require(baseline-before == count, "预热报告的事务数与独立会话可见的提交数不符")
            written = self.invoke(mode, "write", extra=mode_extra(mode),
                                  check_baseline=check if sys.platform == "linux" else None)
            require(committed()-baseline == int(written["completed"]), "计时事务数与预热屏障之后的提交增量不符")
            self.count += 1
            if mode in writes:
                self.invoke(mode, "tls")
                self.count += 1
        for mode in ("compio", "compio-ring", "compio-service", "zero-compio", "compio-bridge",
                     "tokio", "tokio-tpc", "diesel", "pgx"):
            self.invoke(mode, "tls", depth=4, tasks=8)
            self.count += 1
        if "compio-multishot" in streams:
            self.invoke("compio-multishot", "tls", extra={"CPG_RECEIVE_MULTI": "1"})
            self.count += 1
            self.invoke("compio-multishot", "tls", depth=4, tasks=8, extra={"CPG_RECEIVE_MULTI": "1"})
            self.count += 1
        self.label = "建立 COPY 夹具"
        self.db.sql("""
            DROP TABLE cpg_bench_read;
            CREATE TABLE cpg_bench_copy (id integer NOT NULL, tag text NOT NULL, payload text NOT NULL);
            CREATE TABLE cpg_bench_copy_out AS
                SELECT g AS id, 'bench'::text AS tag, repeat('x',64) AS payload FROM generate_series(1,101) g;
        """)
        require(self.db.sql("SELECT to_regclass('cpg_bench_read') IS NULL") == "t",
                "COPY 夹具必须独立于点查表")
        self.count += 1
        for mode in streams:
            self.db.sql("TRUNCATE cpg_bench_copy")
            count = 0
            for batches in (4, 6):
                quota = batches * 3
                path = self.work / f"hist-{mode}-{batches}.json"
                extra = mode_extra(mode) | {"CPG_COPY_IN_SEGMENT": "1", "CPG_HISTOGRAM_PATH": str(path),
                         "CPG_MIN_SAMPLES": str(quota)}
                row = self.invoke(mode, "copy_in", extra=extra, seconds=30)
                require(int(row["completed"]) == quota and int(row["latency_samples"]) == batches
                        and int(row["payload_bytes"]) == batches * 219,
                        "分段实际提交行数、批数或输入载荷不符")
                hist = json.loads(path.read_bytes())
                tail = hist["tail"]
                require(hist["total"] == len(tail) == sum(hist["buckets"]) == batches
                        and len(hist["buckets"]) == 10240 and tail == sorted(tail)
                        and int(hist["sum"]) == sum(tail) and hist["max"] == int(row["max_ns"]) == max(tail),
                        "分段原始直方图与实际完成计数不符")
                count += batches
            stored = self.db.sql("SELECT count(*), count(*) FILTER (WHERE id BETWEEN 1 AND 3 "
                                 "AND tag='bench' AND payload=repeat('x',64)), sum(id) FROM cpg_bench_copy")
            require(stored == f"{count * 3}|{count * 3}|{count * 6}", "分段导入的持久数据不符")
            self.count += 1
            row = self.invoke(mode, "copy_out", extra=mode_extra(mode))
            frames = int(row["completed"])
            expected = 72 * 101 + sum(len(str(i)) for i in range(1, 102))
            require(frames % 101 == 0 and int(row["payload_bytes"]) == (frames // 101) * expected,
                    "物理表导出的行数或载荷字节不符")
            self.count += 1
        if self.unix_path and os.name == "posix":
            unix_extra = {"CPG_UNIX_PATH": self.unix_path}
            expected = 72 * 101 + sum(len(str(i)) for i in range(1, 102))
            for mode in ("diesel-sync-copy", "seaorm-sqlx-copy"):
                row = self.invoke(mode, "copy_out", extra=unix_extra)
                frames = int(row["completed"])
                require(frames % 101 == 0 and int(row["payload_bytes"]) == (frames // 101) * expected,
                        "Unix 域套接字物理表导出的行数或载荷字节不符")
                self.count += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path, help="build.sh 的 native 或 allocations 目录")
    directory = parser.parse_args().bin_dir.resolve()
    env = dict(os.environ)
    required = ("CPG_HOST", "CPG_PORT", "CPG_USER", "CPG_PASSWORD", "CPG_DATABASE",
                "CPG_TLS_SERVER_NAME", "CPG_TLS_CA_PEM")
    require(all(env.get(key) for key in required), "缺少 PostgreSQL 测试夹具环境")
    db = Database(env)
    with tempfile.TemporaryDirectory() as temp:
        checks = Checks(directory, db, Path(temp))
        require(int(db.sql("SHOW server_version_num", admin=True)) // 10000 == 19,
                "夹具需要 PostgreSQL 19")
        db.sql(f'CREATE DATABASE "{db.name}" TEMPLATE template0', admin=True)
        try:
            checks.verify()
        except (Failure, KeyError, ValueError, OSError) as exc:
            reason = str(exc) if isinstance(exc, Failure) else type(exc).__name__
            raise Failure(f"{checks.label} 功能检查失败（{reason}）") from None
        finally:
            db.sql(f'DROP DATABASE "{db.name}" WITH (FORCE)', admin=True)
        print(f"PostgreSQL 客户端功能验证通过 {checks.count} 项")


if __name__ == "__main__":
    if os.name == "posix":
        for signum in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, signal.default_int_handler)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except Failure as error:
        sys.exit(str(error))
