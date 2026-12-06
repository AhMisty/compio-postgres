#!/usr/bin/env python3
"""PostgreSQL 19 统计采样。一个持久 psql 会话只返回计数、时间和状态。

集群累计量来自 pg_stat_wal、pg_stat_io、pg_stat_lock；I/O 的 relation 只包含普通关系。
活动量采样当前数据库的 client backend 和 parallel worker，并排除观察会话。WAL 等待按
wait_event 名的 WAL 前缀判定，可与 IO 等待重叠。锁等待统计只包括等待超过所在会话
deadlock_timeout 后成功取得的重量锁。I/O 时间是 PostgreSQL 记账时间，不是设备耗时。
"""

import argparse
import json
import math
import os
import queue
import subprocess
import threading
import time


IO_OPS = {"reads": "read", "writes": "write", "fsyncs": "fsync"}
IO_COLUMNS = ("reads", "read_bytes", "read_ms", "writes", "write_bytes", "write_ms", "fsyncs", "fsync_ms")
COUNTER_GROUPS = {
    "pg_wal_reset_us": ("pg_wal_records", "pg_wal_fpi", "pg_wal_bytes", "pg_wal_buffers_full"),
    "pg_relation_io_reset_id": tuple(f"pg_relation_{c}" for c in IO_COLUMNS),
    "pg_wal_io_reset_id": tuple(f"pg_wal_{c}" for c in IO_COLUMNS),
    "pg_lock_reset_id": ("pg_lock_waits", "pg_lock_wait_ms"),
}
GAUGES = ("pg_active_backends", "pg_io_waiters", "pg_wal_waiters", "pg_lock_waiters",
          "pg_blocker_backends", "pg_waiters_with_prepared_blocker")
RESET_KEYS = {"wal": "pg_wal_reset_us", "relation_io": "pg_relation_io_reset_id",
              "wal_io": "pg_wal_io_reset_id", "lock": "pg_lock_reset_id"}
DOMAINS = (*RESET_KEYS, "activity")
FIELDS = ("pg_status", *(f"pg_{d}_status" for d in DOMAINS), "pg_target_id", "pg_server_start_us",
          "pg_track_io_timing", "pg_track_wal_io_timing", *COUNTER_GROUPS,
          *(f for fields in COUNTER_GROUPS.values() for f in fields), *GAUGES)

# 统计视图可以有多个不同的重置时间。按每个贡献行的类别分别编码，再按确定顺序求摘要。
def reset_id(keys):
    return (f"md5(string_agg(concat_ws(':',{keys},coalesce(extract(epoch from stats_reset)::text,'initial')), "
            f"',' ORDER BY {keys}))")


# 客户端预检与服务端采样均使用这一表达式，归档中只保留摘要。
TARGET_EXPR = (
    "pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.concat_ws(':', "
    "(pg_catalog.extract('epoch', pg_catalog.pg_postmaster_start_time()) * 1000000)::pg_catalog.int8, "
    "(SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())), 'UTF8')), 'hex')"
)

# 观测窗口用实例启动时间区分，跨选参与正式运行比较端点、数据库和影响执行的设置。
CONDITIONS_EXPR = """pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
  pg_catalog.json_build_array(inet_server_addr(), inet_server_port(), current_database(),
    (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()),
    current_setting('server_version_num'), current_setting('shared_buffers'), current_setting('max_connections'),
    current_setting('jit'), current_setting('autovacuum'), current_setting('wal_sync_method'),
    current_setting('synchronous_commit'), current_setting('fsync'), current_setting('full_page_writes'),
    current_setting('ssl'), cpg_bench_admin.tls_minimum(),
    current_setting('track_io_timing'), current_setting('track_wal_io_timing'))::text, 'UTF8')), 'hex')"""
BASELINE_SQL = f"""
SELECT {TARGET_EXPR}, {CONDITIONS_EXPR}
WHERE current_setting('server_version_num')::int / 10000 = 19
  AND current_setting('synchronous_commit') = 'on' AND current_setting('fsync') = 'on'
  AND current_setting('full_page_writes') = 'on' AND current_setting('ssl') = 'on'
  AND cpg_bench_admin.tls_minimum() = 'TLSv1.3';
"""


def reset_copy_out_table(rows):
    """生成重建并填充持久 COPY OUT 源表的确定性 SQL，强制校验正整数行数。"""
    if type(rows) is not int or rows <= 0:
        raise ValueError("COPY OUT 夹具行数必须为正整数")
    return (
        "DROP TABLE IF EXISTS cpg_bench_copy_out;\n"
        "CREATE TABLE cpg_bench_copy_out (id int4 NOT NULL, tag text NOT NULL, payload text NOT NULL);\n"
        f"INSERT INTO cpg_bench_copy_out SELECT g, 'bench', repeat('x', 64) FROM generate_series(1, {rows}) AS g;\n"
        "VACUUM (FREEZE, ANALYZE) cpg_bench_copy_out;\n"
        "CHECKPOINT;"
    )

META = f"""
SELECT json_build_object('domain','meta','version', current_setting('server_version_num')::int / 10000,
 'pid',pg_backend_pid(),'local', inet_client_addr() IS NULL OR
   ((inet_client_addr() <<= inet '127.0.0.0/8' OR inet_client_addr() = inet '::1') AND
    (inet_server_addr() <<= inet '127.0.0.0/8' OR inet_server_addr() = inet '::1')),
 'pg_target_id',{TARGET_EXPR},
 'pg_server_start_us',(extract(epoch from pg_postmaster_start_time()) * 1000000)::bigint,
 'pg_track_io_timing',current_setting('track_io_timing')::boolean,
 'pg_track_wal_io_timing',current_setting('track_wal_io_timing')::boolean,
 'counts',current_setting('track_counts')::boolean,
 'activity',pg_has_role(current_user,'pg_read_all_stats','USAGE'),
 'wal_acl',has_table_privilege(to_regclass('pg_catalog.pg_stat_wal'),'SELECT'),
 'io_acl',has_table_privilege(to_regclass('pg_catalog.pg_stat_io'),'SELECT'),
 'lock_acl',has_table_privilege(to_regclass('pg_catalog.pg_stat_lock'),'SELECT'),
 'activity_acl',has_table_privilege(to_regclass('pg_catalog.pg_stat_activity'),'SELECT'))
"""
WAL = """
SELECT json_build_object('domain','wal',
 'pg_wal_reset_us',(extract(epoch from coalesce(stats_reset,pg_postmaster_start_time()))*1000000)::bigint,
 'pg_wal_records',wal_records,'pg_wal_fpi',wal_fpi,'pg_wal_bytes',wal_bytes,
 'pg_wal_buffers_full',wal_buffers_full) FROM pg_catalog.pg_stat_wal
"""
LOCK = f"""
SELECT json_build_object('domain','lock','pg_lock_reset_id',{reset_id("locktype")},
 'pg_lock_waits',sum(waits),'pg_lock_wait_ms',sum(wait_time)) FROM pg_catalog.pg_stat_lock
"""
# 只对已在等待重量锁的会话调用 pg_blocking_pids，减少在锁管理器上的访问。
ACTIVITY = """
WITH peers AS MATERIALIZED (
 SELECT pid,state,wait_event_type,wait_event FROM pg_catalog.pg_stat_activity
 WHERE datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
 AND pid<>pg_backend_pid() AND backend_type IN ('client backend','parallel worker')
 AND pg_has_role(current_user,'pg_read_all_stats','USAGE')
), waiters AS MATERIALIZED (SELECT pid FROM peers WHERE wait_event_type='Lock'),
blockers AS (SELECT w.pid AS waiter,b.pid AS blocker FROM waiters w
 CROSS JOIN LATERAL unnest(pg_blocking_pids(w.pid)) AS b(pid))
SELECT json_build_object('domain','activity',
 'visible',count(*) FILTER (WHERE state='disabled' OR state IS NULL)=0,
 'pg_active_backends',count(*) FILTER(WHERE state='active'),
 'pg_io_waiters',count(*) FILTER(WHERE wait_event_type='IO'),
 'pg_wal_waiters',count(*) FILTER(WHERE upper(wait_event) LIKE 'WAL%'),
 'pg_lock_waiters',(SELECT count(*) FROM waiters),
 'pg_blocker_backends',(SELECT count(DISTINCT blocker) FROM blockers WHERE blocker>0 AND blocker<>pg_backend_pid()),
 'pg_waiters_with_prepared_blocker',(SELECT count(DISTINCT waiter) FROM blockers WHERE blocker=0)) FROM peers
"""


def io_query():
    prefix = "('pg_' || object || '_')"
    columns = []
    for name in IO_COLUMNS:
        field = name.replace("_ms", "_time")
        value = f"sum({field})"
        if name.endswith("_ms"):
            value = (f"CASE WHEN current_setting(CASE object WHEN 'wal' THEN 'track_wal_io_timing' "
                     f"ELSE 'track_io_timing' END)::boolean THEN {value} END")
        columns.extend([f"{prefix} || '{name}'", value])
    return (f"SELECT json_build_object('domain',object||'_io',{prefix}||'io_reset_id',"
            f"{reset_id('backend_type,object,context')},{','.join(columns)}) "
            "FROM pg_catalog.pg_stat_io WHERE object IN ('relation','wal') GROUP BY object")


QUERIES = {"meta": META, "wal": WAL, "io": io_query(), "lock": LOCK, "activity": ACTIVITY}
END = "cpg_stats_sample_end"


def empty_sample(status):
    result = dict.fromkeys(FIELDS)
    result["pg_status"] = status
    for domain in DOMAINS:
        result[f"pg_{domain}_status"] = status
    return result


def sample_values(records):
    meta = records.get("meta", {})
    if meta.get("version") != 19:
        return empty_sample("unsupported_version" if meta else "unavailable")
    result = empty_sample("unavailable")
    result["pg_target_id"] = meta["pg_target_id"]
    for field in ("pg_server_start_us", "pg_track_io_timing", "pg_track_wal_io_timing"):
        result[field] = int(meta[field])
    for domain in DOMAINS:
        epoch = RESET_KEYS.get(domain)
        fields = GAUGES if epoch is None else (epoch, *COUNTER_GROUPS[epoch])
        acl = "io" if domain in ("relation_io", "wal_io") else domain
        values = records.get(domain)
        if not meta.get(acl + "_acl") or (domain == "activity" and not meta.get("activity")):
            status = "permission_denied"
        elif domain != "activity" and not meta["counts"]:
            status = "counts_disabled"
        elif values is None:
            status = "unavailable"
        elif domain == "activity" and not values.get("visible"):
            status = "activity_disabled"
        else:
            status = "ok"
            for field in fields:
                result[field] = values.get(field)
        result[f"pg_{domain}_status"] = status
    result["pg_status"] = "ok" if all(result[f"pg_{d}_status"] == "ok" for d in DOMAINS) else "partial"
    return result


class PostgresSampler:
    """进入上下文时连接一次。backend_pid/is_local 仅供采样端核对实例，不写入 FIELDS。"""

    def __init__(self, command=("psql",), env=None, timeout=3.0):
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("PostgreSQL 采样超时必须为正")
        self.command = tuple(command)
        self.env = env
        self.timeout = timeout
        self.backend_pid = self.is_local = None
        self.state = "unavailable"
        self.process = self.reader = None
        self.lines = queue.Queue()

    def __enter__(self):
        if self.process is not None:
            raise RuntimeError("采样会话已经打开")
        self.lines = queue.Queue()
        env = dict(os.environ if self.env is None else self.env)
        env.update(PGAPPNAME="cpg-stats-sampler", PGCONNECT_TIMEOUT=str(max(2, math.ceil(self.timeout))))
        try:
            self.process = subprocess.Popen([*self.command, "-X", "-qAtw", "-P", "pager=off", "-v", "ON_ERROR_STOP=off"],
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                           env=env, text=True, encoding="utf-8")
            self.reader = threading.Thread(target=self._read, args=(self.process.stdout,), daemon=True)
            self.reader.start()
            # 先确认连接已建立，再发送 PREPARE，以免建连挂起时写满管道。
            first = self._request("SET search_path=pg_catalog;\n" + META + ";").get("meta", {})
            if first.get("version") != 19 or not first.get("local"):
                self.state = "unsupported_version" if first and first.get("version") != 19 else "not_local" if first else "unavailable"
                self.close()
                return self
            self.backend_pid, self.is_local = first["pid"], True
            self._request("SET default_transaction_read_only=on; "
                          f"SET statement_timeout={max(1, int(self.timeout * 1000))};")
            for domain, query in QUERIES.items():
                self._request(f"PREPARE cpg_stats_{domain} AS {query};")
            self.state = "ok"
        except (OSError, ValueError, EOFError, TimeoutError) as error:
            self._failed(error)
        return self

    def _read(self, stream):
        try:
            for line in stream:
                self.lines.put(line.rstrip("\r\n"))
        finally:
            self.lines.put(None)

    def _request(self, sql):
        deadline = time.monotonic() + self.timeout
        self.process.stdin.write(sql + "\n\\echo " + END + "\n")
        self.process.stdin.flush()
        records = {}
        while True:
            try:
                line = self.lines.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                raise TimeoutError from None
            if line is None:
                raise EOFError
            if line == END:
                return records
            record = json.loads(line)
            records[record["domain"]] = record

    def _failed(self, error):
        self.state = "timeout" if isinstance(error, TimeoutError) else "unavailable"
        self.close()

    def sample(self):
        if self.state != "ok":
            return empty_sample(self.state)
        try:
            records = self._request("\n".join(f"EXECUTE cpg_stats_{d};" for d in QUERIES))
            if records.get("meta", {}).get("pid") != self.backend_pid:
                self._failed(EOFError())
                return empty_sample(self.state)
            return sample_values(records)
        except (OSError, ValueError, KeyError, EOFError, TimeoutError) as error:
            self._failed(error)
            return empty_sample(self.state)

    def close(self):
        process = self.process
        if process is not None:
            try:
                process.stdin.close()
            except OSError:
                pass
            try:
                process.wait(timeout=min(self.timeout, 1))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if self.reader is not None:
                self.reader.join(timeout=1)
            process.stdout.close()
            self.process = None
        self.backend_pid = self.is_local = None
        if self.state == "ok":
            self.state = "closed"

    def __exit__(self, *_):
        self.close()


def indicators(previous, current, seconds):
    """输出可加权的分子、分母。当前时点的等待者数按区间时长加权，未知值使用 (None,None)。"""
    valid = (previous is not None and current is not None and math.isfinite(seconds) and seconds > 0
             and previous.get("pg_target_id") is not None and previous["pg_target_id"] == current.get("pg_target_id")
             and previous.get("pg_server_start_us") is not None
             and previous["pg_server_start_us"] == current.get("pg_server_start_us"))
    deltas = {}
    for epoch, fields in COUNTER_GROUPS.items():
        same = valid and previous.get(epoch) is not None and previous[epoch] == current.get(epoch)
        if same:
            same = not any(previous.get(f) is not None and current.get(f) is not None
                           and current[f] < previous[f] for f in fields)
        for field in fields:
            available = same and previous.get(field) is not None and current.get(field) is not None
            delta = current[field] - previous[field] if available else None
            deltas[field] = delta
            yield "cluster", field + "_per_s", delta, seconds if available else None
    for prefix in ("pg_relation_", "pg_wal_"):
        for count, operation in IO_OPS.items():
            ms, n = deltas[prefix + operation + "_ms"], deltas[prefix + count]
            defined = ms is not None and n is not None and (n > 0 or ms == 0)
            yield "cluster", prefix + operation + "_ms_per_op", ms if defined else None, n if defined else None
    ms, n = deltas["pg_lock_wait_ms"], deltas["pg_lock_waits"]
    defined = ms is not None and n is not None and (n > 0 or ms == 0)
    yield "cluster", "pg_lock_wait_ms_per_counted_wait", ms if defined else None, n if defined else None
    for field in GAUGES:
        known = valid and previous.get(field) is not None and current.get(field) is not None
        yield "database", field + "_sample_mean", current[field] * seconds if known else None, seconds if known else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="输出两端共同核对 PostgreSQL 目标的表达式")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--target-expression", action="store_true",
                        help="打印单行 SQL 表达式")
    group.add_argument("--baseline-query", action="store_true", help="打印客户端环境预检 SQL")
    print(BASELINE_SQL if parser.parse_args().baseline_query else TARGET_EXPR)
