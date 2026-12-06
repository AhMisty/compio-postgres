#!/usr/bin/env bash
# 用法：[PHASE=<阶段>] [WORKLOAD=<负载>] [CONFIGS=<配置列表>] [DRY_RUN=1] [ALLOC_TIMESERIES=0|1]
#       [CLIENT_CPUS=<CPU0,CPU1>] [CPG_UNIX_PATH=<套接字路径> CPG_DB_CPUS=<数据库核列表>]
#       bash bench-compare/run-matrix.sh [--phase <阶段>]
#
# 在客户端机上轮转运行一组对照配置，每轮把每个客户端的一行 CSV 追加到统一结果文件，
# 同时用 client_monitor.py 记录客户端 CPU、RSS 与网卡时序，并在除 tls_connect 外的
# 所有数据负载前后重建/清理专用数据库表并执行 CHECKPOINT，消除表膨胀与 WAL 积压漂移。

set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
case ${OSTYPE:-} in
    cygwin*|msys*)
        # 保留 CPG_UNIX_PATH 的原始 POSIX 套接字路径，避免 MSYS2 调用原生 Python 时改写为宿主盘符路径。
        export MSYS2_ENV_CONV_EXCL="${MSYS2_ENV_CONV_EXCL:+${MSYS2_ENV_CONV_EXCL};}CPG_UNIX_PATH"
        ;;
esac

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"
}
if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    usage
    exit 0
fi

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
alloc_timeseries=${ALLOC_TIMESERIES:-0}
case $alloc_timeseries in
    0) default_build=native ;;
    1) default_build=allocations ;;
    *) echo 'ALLOC_TIMESERIES 须为 0 或 1' >&2; exit 2 ;;
esac
bin_dir=${BIN_DIR:-"$repo_root/bench-compare/bin/$default_build"}
out_dir=${OUT_DIR:-/root/cpg-bench}
phase=${PHASE:-}
workload=${WORKLOAD:-read}
dry_run=${DRY_RUN:-0}
configs=${CONFIGS:-"compio:1,compio:8,compio:64,compio:256,tokio:1,tokio:8,tokio:64,tokio:256,pgx:1,pgx:8,pgx:64,pgx:256,sqlx:1"}
connections=${CONNECTIONS:-16}
rounds=${ROUNDS:-2}
order_seed=${ORDER_SEED:-0}

measure_seconds=${MEASURE_SECONDS:-30}
seconds=$measure_seconds
if [[ $workload == copy_in ]]; then warmup=${WARMUP:-0}; else warmup=${WARMUP:-5}; fi
workers=${WORKERS:-2}
client_cpus=${CLIENT_CPUS:-auto}
min_samples=${MIN_SAMPLES:-${CPG_MIN_SAMPLES:-auto}}
max_seconds=${MAX_SECONDS:-604800}
write_rows=${WRITE_ROWS:-200000}
copy_in_rows=${COPY_IN_ROWS:-1000}
segment_batches=${COPY_IN_SEGMENT_BATCHES:-10000}
copy_out_rows=${COPY_OUT_ROWS:-200000}
tls_ca_pem=${CPG_TLS_CA_PEM:-/root/cpg-bench/tls/ca.pem}
tls_server_name=${CPG_TLS_SERVER_NAME:-postgres.local}

suffix=""
if [[ -n $phase ]]; then
    suffix="-$phase"
fi
all_csv="$out_dir/all$suffix.csv"
raw_dir="$out_dir/raw$suffix"


interface=""
unix_path=${CPG_UNIX_PATH:-}
unix_dir=""
unix_port=""
db_cpus=${CPG_DB_CPUS:-}

log() {
    printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2
}

warn() {
    printf '[%s] 警告：%s\n' "$(date +%H:%M:%S)" "$*" >&2
}

die() {
    printf '[%s] 错误：%s\n' "$(date +%H:%M:%S)" "$1" >&2
    exit "${2:-1}"
}

parse_arguments() {
    while (($# > 0)); do
        case $1 in
            --phase)
                (($# >= 2)) || die "--phase 需要一个阶段名" 2
                phase=$2
                suffix="-$phase"
                all_csv="$out_dir/all$suffix.csv"
                raw_dir="$out_dir/raw$suffix"
                shift 2
                ;;
            --help | -h)
                die "请单独使用 -h 或 --help 查看用法" 2
                ;;
            *)
                die "未知参数 $1；用 --help 查看用法" 2
                ;;
        esac
    done
    if [[ -n $phase && ! $phase =~ ^[A-Za-z0-9_-]+$ ]]; then
        die "PHASE 只能包含字母、数字、连字符和下划线：$phase" 2
    fi
}

require_environment() {
    if [[ -n $unix_path ]]; then
        if [[ $workload == tls || $workload == tls_connect ]]; then
            die "Unix 域套接字模式不支持 TLS 工作负载：$workload" 2
        fi
        if ((dry_run == 1)); then
            CPG_USER=${CPG_USER:-cpg}
            CPG_PASSWORD=${CPG_PASSWORD:-dry-run}
            db_cpus=${db_cpus:-2-15,18-31}
            read -r unix_port unix_dir < <(
                CPG_UNIX_PATH=$unix_path python3 "$repo_root/bench-compare/topology.py" --parse-unix
            ) || die "CPG_UNIX_PATH 格式无效：$unix_path" 2
        else
            local name
            for name in CPG_USER CPG_PASSWORD CPG_DB_CPUS; do
                [[ -n ${!name:-} ]] || die "同机 Unix 域套接字模式要求设置环境变量 $name" 2
            done
            db_cpus=$CPG_DB_CPUS
            read -r unix_port unix_dir < <(
                CPG_UNIX_PATH=$unix_path python3 "$repo_root/bench-compare/topology.py" --unix-socket
            ) || die "Unix 域套接字核验失败：$unix_path"
        fi
        CPG_PORT=$unix_port
        CPG_DATABASE=${CPG_DATABASE:-postgres}
        export CPG_UNIX_PATH=$unix_path CPG_PORT CPG_DATABASE CPG_USER CPG_PASSWORD CPG_DB_CPUS=$db_cpus
    else
        db_cpus=""
        if ((dry_run == 1)); then
            CPG_HOST=${CPG_HOST:-dry-run}
            CPG_PORT=${CPG_PORT:-55432}
            CPG_USER=${CPG_USER:-cpg}
            CPG_PASSWORD=${CPG_PASSWORD:-dry-run}
        else
            local name
            for name in CPG_HOST CPG_PORT CPG_USER CPG_PASSWORD; do
                [[ -n ${!name:-} ]] || die "环境变量 $name 未设置" 2
            done
        fi
        CPG_DATABASE=${CPG_DATABASE:-postgres}
        export CPG_HOST CPG_PORT CPG_DATABASE CPG_USER CPG_PASSWORD
    fi
    export CPG_WORKERS=$workers CPG_WORKLOAD=$workload
    export CPG_MAX_SECONDS=$max_seconds CPG_WRITE_ROWS=$write_rows
    export CPG_COPY_IN_ROWS=$copy_in_rows CPG_COPY_OUT_ROWS=$copy_out_rows
    export CPG_TLS_CA_PEM=$tls_ca_pem CPG_TLS_SERVER_NAME=$tls_server_name
    export ALLOC_TIMESERIES=$alloc_timeseries
}

binary_for_client() {
    case $1 in
        compio | compio-pool | compio-pool-crate | compio-service | compio-multishot | compio-ring | compio-group | compio-tx-pipeline) printf 'compare-compio' ;;
        compio-sync) printf 'compare-compio-sync' ;;
        compio-bridge) printf 'compare-compio-bridge' ;;
        zero-compio | zero-compio-group | zero-compio-pool | zero-compio-tx-pipeline)
            if [[ $workload == tls || $workload == tls_connect ]]; then
                printf 'compare-zero-compio-tls'
            else
                printf 'compare-zero-compio'
            fi
            ;;
        tokio | tokio-tpc | tokio-mux | tokio-tpc-mux | deadpool) printf 'compare-tokio' ;;
        sqlx | sqlx-pool) printf 'compare-sqlx' ;;
        diesel | diesel-sync-copy) printf 'compare-diesel' ;;
        seaorm | seaorm-sqlx-copy) printf 'compare-seaorm' ;;
        pgx | pgx-group | pgx-batch | pgx-tx-pipeline | pgxpool | pgx-mux | pgx-mux-drain) printf 'compare-pgx' ;;
        *) return 1 ;;
    esac
}

pick_monitor_cpu() {
    python3 "$repo_root/bench-compare/topology.py" --monitor "$client_cpus"
}

check_capability() {
    local client=$1 depth=$2 tasks=$3
    case $client in
        diesel-sync-copy | seaorm-sqlx-copy)
            [[ $workload == copy_in || $workload == copy_out ]] || die "$client 仅实现 COPY 模式"
            ;;
        compio-tx-pipeline | zero-compio-tx-pipeline | pgx-tx-pipeline)
            [[ $phase == tx_pipeline && $workload == write ]] && ((depth == 1)) || die "单往返流水线事务需在独立 tx_pipeline 阶段按 D=1 测量"
            ;;
    esac
    case $workload in
        tls_connect)
            case $client in
                compio | compio-sync | compio-bridge | zero-compio | tokio | tokio-tpc | sqlx | pgx | diesel | seaorm) ;;
                *) die "$client 未实现独立 TLS 建连测量" ;;
            esac
            ((depth == 1)) || die "每个建连任务只允许一个在途握手"
            ;;
        copy_in | copy_out)
            case $client in
                compio | compio-multishot | compio-sync | tokio | tokio-tpc | pgx | sqlx | diesel-sync-copy | seaorm-sqlx-copy) ;;
                *) die "$client 未提供本场景的流式 COPY 适配" ;;
            esac
            ((depth == 1)) || die "COPY 每连接只允许一个数据流"
            ;;
        write)
            if [[ $phase == tx_pipeline ]]; then
                case $client in
                    compio-tx-pipeline | zero-compio-tx-pipeline | pgx-tx-pipeline) ;;
                    *) die "tx_pipeline 阶段只接纳单往返流水线事务客户端" ;;
                esac
            else
                case $client in
                    compio | compio-multishot | compio-pool | compio-pool-crate | compio-service | compio-sync | compio-bridge | zero-compio | zero-compio-pool | tokio | tokio-tpc | deadpool | sqlx | sqlx-pool | diesel | seaorm | pgx | pgxpool) ;;
                    *) die "$client 未实现此写事务" ;;
                esac
            fi
            ((depth == 1)) || die "写事务每连接采用 D=1"
            ;;
        concurrency)
            case $client in
                compio-pool | compio-pool-crate | zero-compio-pool | deadpool | pgxpool | sqlx-pool | diesel | seaorm | compio-sync)
                    ((depth == 1)) || die "独占连接池每连接采用 D=1" ;;
                tokio-mux | tokio-tpc-mux | pgx-mux | pgx-mux-drain | compio-service)
                    ((depth > 1)) || die "多路复用比较需要 D>1" ;;
                compio-bridge)
                    ((depth >= 1)) || die "桥接并发比较需要 D>=1" ;;
                *) die "$client 未实现队列或租借完成时延测量" ;;
            esac
            ;;
        read | tls)
            case $client in
                compio-pool | compio-pool-crate | zero-compio-pool | compio-sync | pgxpool | sqlx-pool | sqlx | deadpool | seaorm)
                    ((depth == 1)) || die "$client 仅支持 D=1" ;;
                compio-group | zero-compio-group | pgx-group | pgx-batch)
                    [[ $phase == group_batch && $workload == read ]] && ((depth > 1)) || die "组同步需在独立阶段使用 D>1" ;;
                compio-ring)
                    ((depth > 1)) || die "批环适配器需要 D>1" ;;
                tokio-mux | tokio-tpc-mux | pgx-mux | pgx-mux-drain)
                    die "$client 只能用于并发阶段" ;;
            esac
            ;;
        *) die "未知的负载名称" ;;
    esac
    if [[ $phase == group_batch && $client != compio-group && $client != zero-compio-group && $client != pgx-group && $client != pgx-batch ]]; then
        die "组同步阶段只接纳独立组批接口"
    fi
    if [[ $phase == tx_pipeline && $client != compio-tx-pipeline && $client != zero-compio-tx-pipeline && $client != pgx-tx-pipeline ]]; then
        die "单往返流水线事务阶段只接纳独立流水线事务接口"
    fi
    if [[ $workload != concurrency ]] && ((tasks != connections * depth)); then
        die "只有排队场景可独立调整任务数"
    fi
}

validate_configs() {
    local value floor
    floor=$(python3 "$repo_root/bench-compare/summarize.py" --min-samples) || die "无法判定正式样本门槛"
    for value in "$rounds" "$workers" "$connections" "$copy_in_rows" "$copy_out_rows" "$seconds" "$write_rows" "$max_seconds"; do
        [[ $value =~ ^[1-9][0-9]*$ ]] || die "时间、轮数、并发参数及行数必须为正整数"
    done
    if [[ $min_samples == auto ]]; then
        min_samples=$floor
    else
        [[ $min_samples =~ ^[1-9][0-9]*$ ]] || die "MIN_SAMPLES 须为正整数或 auto"
        (( min_samples >= floor )) || die "每轮有效观测不足正式门槛（需 >= $floor）"
    fi
    export CPG_MIN_SAMPLES=$min_samples
    ((workers <= connections && max_seconds >= seconds)) || die "worker 超过连接数或最大运行时间小于采样时间"
    if [[ $workload == copy_in ]]; then
        [[ $warmup == 0 ]] || die "COPY IN 按等额批数单独预热，WARMUP 应为 0"
        [[ $segment_batches =~ ^[1-9][0-9]*$ ]] || die "每段 COPY 批数必须为正整数"
        ((connections % workers == 0 && segment_batches % connections == 0)) || die "分段批数须能均分到连接，连接数须能均分到 worker"
    else
        [[ $warmup =~ ^(0|[1-9][0-9]*)$ ]] || die "WARMUP 须为非负整数"
    fi
    IFS=',' read -r -a entries <<<"$configs"
    ((${#entries[@]} > 0)) || die "CONFIGS 为空"
    if (( ${#entries[@]} > 1 && rounds % 2 )); then die "多配置对照需要偶数轮次"; fi
    python3 "$repo_root/bench-compare/summarize.py" --round-order "$configs" "$connections" "$order_seed" "${phase:-$workload}" 1 >/dev/null || die "顺序计划无效"
    local entry client inflight concurrency
    for entry in "${entries[@]}"; do
        [[ $entry =~ ^[a-z0-9-]+:[0-9]+(:[0-9]+)?$ ]] \
            || die "CONFIGS 格式应为 <client>:<inflight>[:<concurrency>]：$entry"
        client=${entry%%:*}
        local rest=${entry#*:}
        inflight=${rest%%:*}
        concurrency=${rest#*:}
        if [[ $rest == "$inflight" ]]; then
            concurrency=$((connections * inflight))
        fi
        ((inflight >= 1 && concurrency >= 1)) || die "inflight 与 concurrency 必须为正：$entry"
        binary_for_client "$client" >/dev/null || die "未知客户端 $client"
        check_capability "$client" "$inflight" "$concurrency"
    done
}

# psql 错误正文可能含有数据库地址和角色名；保留操作阶段、文档定义的退出类别与原状态码。
bench_psql() (
    local status category
    unset PGSERVICE PGSERVICEFILE PGHOSTADDR PGSSLMODE PGSSLROOTCERT PGSSLCERT PGSSLKEY PGCHANNELBINDING PGPASSFILE PGAPPNAME PGCONNECT_TIMEOUT PGOPTIONS
    if [[ -n $unix_path ]]; then
        if PGOPTIONS="-c client_min_messages=warning" PGDATABASE="$CPG_DATABASE" PGPASSWORD="$CPG_PASSWORD" \
            psql -X -w -h "$unix_dir" -p "$unix_port" -U "$CPG_USER" \
            -v ON_ERROR_STOP=1 "$@" 2>/dev/null; then
            return 0
        else
            status=$?
        fi
    elif PGOPTIONS="-c client_min_messages=warning" PGHOSTADDR="$CPG_HOST" PGDATABASE="$CPG_DATABASE" PGPASSWORD="$CPG_PASSWORD" \
        psql -X -w -h "$CPG_HOST" -p "$CPG_PORT" -U "$CPG_USER" \
        -v ON_ERROR_STOP=1 "$@" 2>/dev/null; then
        return 0
    else
        status=$?
    fi
    case $status in
        1) category='psql 本地错误' ;;
        2) category='数据库连接失败' ;;
        3) category='SQL 执行失败' ;;
        *) category='psql 异常结束' ;;
    esac
    warn "${phase:-$workload}：$category（退出状态 $status）"
    return "$status"
)

preflight() {
    if ((dry_run == 0)); then
        [[ -r /proc/net/route && -r /proc/net/dev ]] || die "需要 Linux /proc 环境"
        command -v taskset >/dev/null 2>&1 || die "缺少 taskset"
        command -v timeout >/dev/null 2>&1 || die "缺少 timeout"
        command -v python3 >/dev/null 2>&1 || die "缺少 python3"
        command -v psql >/dev/null 2>&1 || die "缺少 psql"
        if [[ -n $unix_path ]]; then
            local mon_cpu
            read -r client_cpus mon_cpu < <(
                python3 "$repo_root/bench-compare/topology.py" --same-host "$client_cpus" "$db_cpus"
            ) || die "同机核隔离核验失败"
            export CLIENT_CPUS=$client_cpus
            monitor_cpu="taskset -c $mon_cpu"
            interface="unix"
        else
            client_cpus=$(python3 "$repo_root/bench-compare/topology.py" "$client_cpus") || die "SMT 兄弟核核验失败"
            export CLIENT_CPUS=$client_cpus
            monitor_cpu=$(pick_monitor_cpu) || die "无法选择独立监控 CPU"
            interface=$(python3 "$repo_root/bench-compare/topology.py" --interface) || die "无法确认数据库内网路由"
        fi
        clock_interval=$(python3 "$repo_root/bench-compare/clock_probe.py" --interval) || die "无法读取时钟探测周期"
        taskset -c "$client_cpus" true 2>/dev/null || die "非法 CPU 列表：$client_cpus"
        export CPG_INTERFACE=$interface
        export CPG_CLK_TCK=$(getconf CLK_TCK)
        if [[ -n ${CPG_DIAG_CLIENT_CGROUP:-} ]]; then
            CPG_EXPECTED_PROBE_SCOPE=$(python3 "$repo_root/bench-compare/paired_diagnostics.py" scope "$CPG_DIAG_CLIENT_CGROUP") || die "客户端探针 cgroup 身份核验失败"
            export CPG_EXPECTED_PROBE_SCOPE
        fi
        local db_target db_conditions query baseline
        query=$(python3 "$repo_root/bench-compare/db_postgres.py" --baseline-query)
        baseline=$(bench_psql -Atq -c "$query") || die "数据库基线检查失败" "$?"
        [[ $baseline =~ ^([0-9a-f]{64})\|([0-9a-f]{64})$ ]] || die "数据库版本、持久化或 TLS 设置与基准不符"
        db_target=${BASH_REMATCH[1]} db_conditions=${BASH_REMATCH[2]}
        [[ -z ${CPG_PILOT_DB_CONDITIONS:-} || $CPG_PILOT_DB_CONDITIONS == "$db_conditions" ]] || die "数据库端点、数据库或执行设置与选参时不同"
        if [[ -n $unix_path ]]; then
            log "传输：unix，CPU：$client_cpus，数据库核：$db_cpus，worker：$workers，workload=$workload"
        else
            log "网卡：$interface，CPU：$client_cpus，worker：$workers，workload=$workload"
        fi
    fi

    IFS=',' read -r -a entries <<<"$configs"
    local entry client bin
    for entry in "${entries[@]}"; do
        client=${entry%%:*}
        bin=$(binary_for_client "$client")
        if ((dry_run == 0)); then
            [[ -x "$bin_dir/$bin" ]] || die "缺少可执行文件 $bin_dir/$bin"
        fi
    done

    if ((dry_run == 0)); then
        mkdir -p "$out_dir"
        [[ ! -e $all_csv ]] || die "已有该阶段的结果，请使用新输出目录"
        mkdir -- "$raw_dir" || die "已有该阶段的原始数据目录"
        local manifest="$out_dir/run${phase:+-$phase}.txt"
        if [[ ! -f "$manifest" ]]; then
            local src_id meth_id clk_tck
            src_id=$(python3 "$repo_root/bench-compare/build_info.py" source)
            meth_id=$(python3 "$repo_root/bench-compare/build_info.py" method)
            clk_tck=$(getconf CLK_TCK 2>/dev/null || printf '100')
            local transport_mode=tcp
            if [[ -n $unix_path ]]; then transport_mode=unix; fi
            cat >"$manifest" <<EOF
workload=$workload
TRANSPORT=$transport_mode
CONFIGS=$configs
ROUNDS=$rounds
ORDER_SEED=$order_seed
SOURCE_SHA256=$src_id
METHOD_SHA256=$meth_id
PHASE=${phase:-}
SECONDS=$measure_seconds
WARMUP=$warmup
CONNECTIONS=$connections
WORKERS=$workers
CLIENT_CPUS=$client_cpus
${db_cpus:+CPG_DB_CPUS=$db_cpus
}ALLOC_TIMESERIES=$alloc_timeseries
MIN_SAMPLES=$min_samples
WRITE_ROWS=$write_rows
COPY_IN_ROWS=$copy_in_rows
COPY_IN_SEGMENT_BATCHES=$segment_batches
COPY_OUT_ROWS=$copy_out_rows
MAX_SECONDS=$max_seconds
CLIENT_CLK_TCK=$clk_tck
EOF
        fi
        if [[ -n ${CPG_DIAG_CLIENT_CGROUP:-} ]]; then
            printf 'CLIENT_PROBE_SCOPE_SHA256=%s\n' "$CPG_EXPECTED_PROBE_SCOPE" >>"$manifest"
        fi
        printf 'DB_OBSERVATION_TARGET=%s\n' "$db_target" >>"$manifest"
        printf 'DB_CONDITIONS_SHA256=%s\n' "$db_conditions" >>"$manifest"
        python3 "$repo_root/bench-compare/summarize.py" --csv-header >"$all_csv"
    fi
}

reset_db_for_workload() {
    if ((dry_run == 1)) || [[ $workload == tls_connect ]]; then
        return 0
    fi
    if [[ $workload != write && $workload != copy_in && $workload != copy_out ]]; then
        bench_psql -q <<'SQL' || return $?
DROP TABLE IF EXISTS cpg_bench_read;
CREATE TABLE cpg_bench_read (id integer PRIMARY KEY, val integer NOT NULL);
INSERT INTO cpg_bench_read SELECT g, g FROM generate_series(1, 200000) AS g;
VACUUM FREEZE ANALYZE cpg_bench_read;
CHECKPOINT;
SQL
    fi
    case $workload in
        write)
            log "重置写基准表 cpg_bench_tx（${write_rows} 行，fillfactor=70 HOT + 受控 autovacuum）并执行 VACUUM FREEZE + CHECKPOINT..."
            bench_psql -q <<SQL || return $?
DROP TABLE IF EXISTS cpg_bench_tx;
CREATE TABLE cpg_bench_tx (
    id int4 PRIMARY KEY,
    bal int8 NOT NULL,
    ver int4 NOT NULL,
    note text NOT NULL
) WITH (
    fillfactor = 70,
    autovacuum_enabled = true,
    autovacuum_vacuum_scale_factor = 0.05,
    autovacuum_vacuum_cost_limit = 2000
);
INSERT INTO cpg_bench_tx (id, bal, ver, note)
SELECT g, 0, 0, repeat('w', 32) FROM generate_series(1, ${write_rows}) AS g;
VACUUM FREEZE ANALYZE cpg_bench_tx;
CHECKPOINT;
SQL
            ;;
        copy_in)
            log "清空 COPY IN 目标表 cpg_bench_copy 并执行 CHECKPOINT..."
            bench_psql -q <<'SQL' || return $?
DROP TABLE IF EXISTS cpg_bench_copy;
CREATE TABLE cpg_bench_copy (
    id int4 NOT NULL,
    tag text NOT NULL,
    payload text NOT NULL
);
CHECKPOINT;
SQL
            ;;
        copy_out)
            bench_psql -q -v "rows=$copy_out_rows" <<'SQL' || return $?
DROP TABLE IF EXISTS cpg_bench_copy_out;
CREATE TABLE cpg_bench_copy_out (id int4 NOT NULL, tag text NOT NULL, payload text NOT NULL);
INSERT INTO cpg_bench_copy_out SELECT g, 'bench', repeat('x', 64) FROM generate_series(1, :rows) AS g;
VACUUM FREEZE ANALYZE cpg_bench_copy_out;
CHECKPOINT;
SQL
            ;;
    esac
}

verify_and_reset_copy() {
    local label=$1 ledger=$2 counts visible expected
    counts=$(bench_psql -Atq \
        -v "batches=$segment_batches" -v "batch_rows=$copy_in_rows" <<'SQL'
SELECT count(*), :batches::numeric * :batch_rows::numeric FROM cpg_bench_copy;
SQL
    ) || die "无法核对 COPY 分段 $label 的可见行数" "$?"
    [[ $counts =~ ^([0-9]+)\|([0-9]+)$ ]] || die "COPY 分段 $label 的数据库计数无效"
    visible=${BASH_REMATCH[1]} expected=${BASH_REMATCH[2]}
    printf '%s,%s,%s\n' "$label" "$expected" "$visible" >>"$ledger"
    [[ $visible == "$expected" ]] || die "COPY 分段 $label 的实际可见行数 $visible 与预期 $expected 不符"
    bench_psql -q \
        -c 'TRUNCATE TABLE cpg_bench_copy' -c CHECKPOINT >/dev/null || die "COPY 分段 $label 清表失败" "$?"
}

finish_batch() {
    if [[ $workload == tls_connect ]]; then return 0; fi
    bench_psql -q <<'SQL'
DROP TABLE IF EXISTS cpg_bench_read, cpg_bench_tx, cpg_bench_copy, cpg_bench_copy_out;
CHECKPOINT;
SQL
}

measure_clock_offset() {
    if ((dry_run == 1)); then return 0; fi
    local -a monitor_cmd=()
    read -ra monitor_cmd <<<"$monitor_cpu"
    "${monitor_cmd[@]}" python3 "$repo_root/bench-compare/clock_probe.py" "$out_dir/clock-offset${suffix}.csv" || die "跨机时钟有效探测不足"
}

capture_tcp_counters() {
    python3 "$repo_root/bench-compare/tcp_snapshot.py"
}

run_client_binary() (
    local client=$1 inflight=$2 concurrency=$3
    local bin
    bin=$(binary_for_client "$client")
    local binary="$bin_dir/$bin"
    local tag="${client}-d${inflight}-c${concurrency}"
    local log_file="$raw_dir/round-${round}-${tag}.log"
    local ts_file="$raw_dir/ts-round-${round}-${tag}.csv"

    if ((dry_run == 1)); then
        log "DRY_RUN：CPG_CLIENT_MODE=$client CPG_CONCURRENCY=$concurrency taskset -c $client_cpus $binary $connections $inflight $seconds $warmup"
        return 0
    fi

    local child_pid="" monitor_pid="" needs_cleanup=1
    on_exit() {
        local status=$?
        trap - EXIT
        trap '' HUP INT TERM
        if [[ -n $child_pid ]]; then
            kill -TERM "$child_pid" 2>/dev/null || true
            wait "$child_pid" 2>/dev/null || true
        fi
        if [[ -n $monitor_pid ]]; then
            kill -TERM "$monitor_pid" 2>/dev/null || true
            wait "$monitor_pid" 2>/dev/null || true
        fi
        if [[ $workload == tls_connect && -f "$raw_dir/tcp-before-round-$round-$tag.txt" && ! -e "$raw_dir/tcp-after-round-$round-$tag.txt" ]]; then
            capture_tcp_counters >"$raw_dir/tcp-after-round-$round-$tag.txt" || warn "未取得失败批次的 TCP 结束计数"
        fi
        if ((needs_cleanup)); then
            finish_batch || {
                local cleanup_status=$?
                warn "批次收尾失败，请核查专用数据库（退出状态 $cleanup_status）"
                if ((status == 0)); then status=$cleanup_status; fi
            }
        fi
        exit "$status"
    }
    trap on_exit EXIT
    trap 'exit 130' INT TERM HUP
    reset_db_for_workload || die "初始化基准表失败" "$?"
    local receive_multi=0
    if [[ $client == compio-multishot ]]; then receive_multi=1; fi
    local -a diagnostic_command=()
    if [[ -n ${CPG_DIAG_CLIENT_CGROUP:-} ]]; then
        diagnostic_command=(python3 "$repo_root/bench-compare/paired_diagnostics.py" enter "$CPG_DIAG_CLIENT_CGROUP" --)
    fi

    measure_window() {
        local log_file=$1 ts_file=$2 heap_trace=$3 histogram=$4 quota=$5 window_warmup=$6 hard_limit=$7
        local segmented=0 status=0 timeout_seconds=$((window_warmup + hard_limit + 60))
        if [[ -n $histogram ]]; then segmented=1; fi
        if (( ! alloc_timeseries )); then heap_trace=""; fi
        env -u PGHOST -u PGHOSTADDR -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
            -u PGPASSFILE -u PGOPTIONS -u PGSERVICE -u PGSERVICEFILE -u PGSSLMODE -u PGSSLROOTCERT \
            -u PGSSLCERT -u PGSSLKEY -u PGCHANNELBINDING -u PGAPPNAME -u PGCONNECT_TIMEOUT \
            CPG_MIN_SAMPLES="$quota" CPG_MAX_SECONDS="$hard_limit" \
            CPG_COPY_IN_SEGMENT="$segmented" CPG_HISTOGRAM_PATH="$histogram" \
            CPG_HEAP_TRACE_PATH="$heap_trace" \
            CPG_CLIENT_MODE="$client" \
            CPG_CONCURRENCY="$concurrency" \
            CPG_RECEIVE_MULTI="$receive_multi" \
            timeout --signal=INT --kill-after=10 "${timeout_seconds}s" \
            taskset -c "$client_cpus" "${diagnostic_command[@]}" "$binary" "$connections" "$inflight" "$seconds" "$window_warmup" \
            >"$log_file" 2>/dev/null &
        child_pid=$!

        local -a monitor_cmd=()
        read -ra monitor_cmd <<<"$monitor_cpu"
        "${monitor_cmd[@]}" python3 "$repo_root/bench-compare/client_monitor.py" "$child_pid" "$ts_file" \
            --clock-file "$out_dir/clock-offset${suffix}.csv" >/dev/null &
        monitor_pid=$!

        local first_finished
        wait -n -p first_finished "$child_pid" "$monitor_pid" || status=$?
        if [[ ${first_finished:-} == "$monitor_pid" ]]; then
            monitor_pid=""
            ((status == 0)) || die "$client 的资源监视器失败，退出状态 $status"
            wait "$child_pid" || status=$?
            child_pid=""
        else
            if [[ -z ${first_finished:-} ]]; then
                status=0
                wait "$child_pid" || status=$?
            fi
            child_pid=""
            local monitor_status=0
            wait "$monitor_pid" || monitor_status=$?
            monitor_pid=""
            ((monitor_status == 0)) || die "$client 的资源监视器失败，退出状态 $monitor_status"
        fi

        if ((status != 0)); then
            local category
            case $status in
                124|137) category='测量超时或进程被强制终止' ;;
                126|127) category='无法执行客户端或运行工具' ;;
                *) category='客户端或运行工具异常退出' ;;
            esac
            warn "${phase:-$workload} 第 $round 轮 $tag：$category（退出状态 $status）"
            exit "$status"
        fi
        if ((alloc_timeseries)); then
            python3 "$repo_root/bench-compare/summarize.py" --check-heap "$heap_trace" "$log_file" || die "堆时序无效：$tag"
        fi
    }

    local -a identity=("$workload" "$client" "$connections" "$inflight" "$concurrency" "$workers")
    local output_log=$log_file
    if [[ $workload == copy_in ]]; then
        local segment_rows=$((segment_batches * copy_in_rows))
        local segment_dir="$raw_dir/segments-round-$round-$tag"
        mkdir -- "$segment_dir"
        local visibility="$segment_dir/visible-rows.csv"
        printf 'segment,expected_rows,visible_rows\n' >"$visibility"
        # 用同一提交行配额预热数据库，再进入独立的计时窗口。预热观测单独存放。
        local stem="$segment_dir/warmup"
        measure_window "$stem.csv" "$stem.cpu.csv" "$stem.heap.csv" "$stem.hist.json" "$segment_rows" 0 "$max_seconds"
        python3 "$repo_root/bench-compare/summarize.py" --check-copy-warmup "$stem.csv" "$stem.hist.json" "$stem.cpu.csv" "$segment_batches" "$copy_in_rows" "${identity[@]}" || die "COPY 预热验证失败"
        verify_and_reset_copy warmup "$visibility"
        local start_ns now_ns remaining segment=0 active_ns=0 elapsed last_calibration=$SECONDS
        start_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
        while ((segment * segment_rows < min_samples || active_ns < seconds * 1000000000)); do
            now_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
            remaining=$((max_seconds - (now_ns - start_ns) / 1000000000))
            ((remaining > 0)) || die "COPY 整轮超时"
            segment=$((segment + 1))
            printf -v stem '%s/%06d' "$segment_dir" "$segment"
            measure_window "$stem.csv" "$stem.cpu.csv" "$stem.heap.csv" "$stem.hist.json" "$segment_rows" 0 "$remaining"
            elapsed=$(python3 "$repo_root/bench-compare/summarize.py" --segment-duration "$stem.csv" "$stem.cpu.csv" "$segment_batches" "$copy_in_rows" "${identity[@]}") || die "COPY 分段观测与计划不符"
            active_ns=$((active_ns + elapsed))
            verify_and_reset_copy "${stem##*/}" "$visibility"
            if ((SECONDS - last_calibration >= clock_interval)); then
                measure_clock_offset
                last_calibration=$SECONDS
            fi
        done
        now_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
        ((now_ns - start_ns <= max_seconds * 1000000000)) || die "COPY 整轮超时"
        output_log="$segment_dir/merged.csv"
        ts_file=""
        python3 "$repo_root/bench-compare/summarize.py" --merge-copy "$segment_dir" "$segment" "$segment_batches" "$copy_in_rows" "$((now_ns-start_ns))" "$min_samples" "${identity[@]}" || die "COPY 整轮合并失败"
    else
        if [[ $workload == tls_connect ]]; then
            capture_tcp_counters >"$raw_dir/tcp-before-round-$round-$tag.txt"
        fi
        measure_window "$log_file" "$ts_file" "$raw_dir/heap-round-${round}-${tag}.csv" "" "$min_samples" "$warmup" "$max_seconds"
        if [[ $workload == tls_connect ]]; then
            capture_tcp_counters >"$raw_dir/tcp-after-round-$round-$tag.txt"
        fi
    fi
    python3 "$repo_root/bench-compare/summarize.py" --check-row "$output_log" "$ts_file" "$min_samples" "$seconds" "$max_seconds" "$copy_in_rows" "$copy_out_rows" "${identity[@]}" || die "采样无效：$tag"
    local row
    row=$(sed -n '2p' "$output_log")
    finish_batch || die "数据库收尾失败" "$?"
    needs_cleanup=0
    printf '%s\n' "$row" >>"$all_csv"
    trap - EXIT
)

run_config() {
    local entry=$1
    local client=${entry%%:*}
    local rest=${entry#*:}
    local inflight=${rest%%:*}
    local concurrency=${rest#*:}
    if [[ $rest == "$inflight" ]]; then
        concurrency=$((connections * inflight))
    fi
    run_client_binary "$client" "$inflight" "$concurrency"
    measure_clock_offset
}

main() {
    parse_arguments "$@"
    require_environment
    validate_configs
    preflight
    measure_clock_offset
    log "阶段：${phase:-未命名}（workload=$workload）；输出：$all_csv"
    local round entry
    for ((round = 1; round <= rounds; round++)); do
        log "第 $round/$rounds 轮开始"
        local order
        order=$(python3 "$repo_root/bench-compare/summarize.py" --round-order "$configs" "$connections" "$order_seed" "${phase:-$workload}" "$round") || die "无法生成轮次顺序"
        IFS=',' read -r -a entries <<<"$order"
        for entry in "${entries[@]}"; do run_config "$entry"; done
        log "第 $round/$rounds 轮结束"
    done
    if ((dry_run == 0)); then
        log "阶段完成：$all_csv"
    fi
    printf '%s\n' "$all_csv"
}

main "$@"
