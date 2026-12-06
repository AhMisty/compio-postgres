#!/usr/bin/env bash
# 在同一对 SMT 兄弟核上轮转所有受支持的对照场景。

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    printf '%s\n' '用法：[PHASES=<阶段列表>] [DRY_RUN=1] [ALLOC_TIMESERIES=0|1] [CLIENT_CPUS=<CPU0,CPU1>] [CPG_UNIX_PATH=<套接字路径> CPG_DB_CPUS=<数据库核列表>] bash bench-compare/run-all.sh'
    exit 0
fi
if (($# > 0)); then
    printf '不支持的命令行参数：%s；请单独使用 --help 查看用法\n' "$*" >&2
    exit 2
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out_dir=${OUT_DIR:-/root/cpg-bench/runs/$(date -u +%Y%m%dT%H%M%SZ)}
alloc_timeseries=${ALLOC_TIMESERIES:-0}
case $alloc_timeseries in
    0) default_build=native ;;
    1) default_build=allocations ;;
    *) echo 'ALLOC_TIMESERIES 须为 0 或 1' >&2; exit 2 ;;
esac
bin_dir=${BIN_DIR:-"$script_dir/bin/$default_build"}
dry_run=${DRY_RUN:-0}
all_phases=read,group_batch,write,tx_pipeline,tls,tls_connect,copy_in,copy_out,concurrency
unix_phases=read,group_batch,write,tx_pipeline,copy_in,copy_out,concurrency
if [[ -n ${CPG_UNIX_PATH:-} ]]; then
    phases=${PHASES-$unix_phases}
else
    phases=${PHASES-$all_phases}
fi

log() {
    printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2
}

verify_inputs() {
    local current_source current_method
    current_source=$(python3 "$script_dir/build_info.py" verify "$bin_dir" "$default_build") || return 1
    current_method=$(python3 "$script_dir/build_info.py" method) || return 1
    [[ $current_source == "$source_id" && $current_method == "$method_id" ]] &&
        cmp -s "$bin_dir/build-info.json" "$out_dir/build-info.json" ||
        { echo '编译输入、测试方法或二进制在测量期间发生变化' >&2; return 1; }
}

concurrency_configs() {
    local k mode
    local -a configs=()
    for k in 64 256; do
        for mode in compio-pool compio-pool-crate zero-compio-pool compio-sync compio-bridge deadpool sqlx-pool diesel seaorm pgxpool; do
            configs+=("$mode:1:$k")
        done
        for mode in compio-service compio-bridge tokio-tpc-mux tokio-mux pgx-mux pgx-mux-drain; do
            configs+=("$mode:64:$k")
        done
    done
    local IFS=,
    printf '%s' "${configs[*]}"
}

run_phase() {
    local phase=$1 workload=$2 configs=$3 rounds=$4 seconds=$5 warmup=$6 connections=$7 workers=$8
    local min_samples=${9:-${MIN_SAMPLES:-auto}}
    local cpus=${CLIENT_CPUS:-auto} max_seconds=${MAX_SECONDS:-604800}
    local clk_tck
    clk_tck=$(getconf CLK_TCK 2>/dev/null || printf '100')
    log "=== 阶段 $phase (workload=$workload rounds=$rounds sec=${seconds}s conns=$connections workers=$workers cpus=$cpus min_samples=$min_samples)"
    if ((dry_run == 0)); then
        local transport_mode=tcp manifest_db_cpus=""
        if [[ -n ${CPG_UNIX_PATH:-} ]]; then
            transport_mode=unix
            [[ -n ${CPG_DB_CPUS:-} ]] || { echo '同机 Unix 域套接字压测须显式指定 CPG_DB_CPUS' >&2; exit 2; }
            manifest_db_cpus=$CPG_DB_CPUS
            python3 "$script_dir/topology.py" --unix-socket "$CPG_UNIX_PATH" >/dev/null
            read -r cpus _ < <(python3 "$script_dir/topology.py" --same-host "$cpus" "$CPG_DB_CPUS")
        else
            cpus=$(python3 "$script_dir/topology.py" "$cpus")
            python3 "$script_dir/topology.py" --interface >/dev/null
        fi
        mkdir -p "$out_dir"
        if [[ ! -f "$out_dir/machine-$phase.txt" ]]; then
            bash "$script_dir/capture-info.sh" >"$out_dir/machine-$phase.txt"
        fi
        cat >"$out_dir/run-$phase.txt" <<EOF
阶段：$phase
workload=$workload
TRANSPORT=$transport_mode
CONFIGS=$configs
ROUNDS=$rounds
ORDER_SEED=${ORDER_SEED:-0}
SOURCE_SHA256=$source_id
METHOD_SHA256=$method_id
PHASE=$phase
SECONDS=$seconds
WARMUP=$warmup
CONNECTIONS=$connections
WORKERS=$workers
CLIENT_CPUS=$cpus
${manifest_db_cpus:+CPG_DB_CPUS=$manifest_db_cpus
}ALLOC_TIMESERIES=$alloc_timeseries
MIN_SAMPLES=$min_samples
WRITE_ROWS=${WRITE_ROWS:-200000}
COPY_IN_ROWS=${COPY_IN_ROWS:-1000}
COPY_IN_SEGMENT_BATCHES=${COPY_IN_SEGMENT_BATCHES:-10000}
COPY_OUT_ROWS=${COPY_OUT_ROWS:-200000}
MAX_SECONDS=$max_seconds
CLIENT_CLK_TCK=$clk_tck
开始时间：$(date -Iseconds)（客户端 Unix 毫秒 $(date +%s%3N)）
EOF
    fi
    WORKLOAD=$workload CONFIGS=$configs ROUNDS=$rounds MEASURE_SECONDS=$seconds WARMUP=$warmup \
        CONNECTIONS=$connections WORKERS=$workers CLIENT_CPUS=$cpus \
        ALLOC_TIMESERIES=$alloc_timeseries \
        MIN_SAMPLES=$min_samples MAX_SECONDS=$max_seconds \
        OUT_DIR=$out_dir BIN_DIR=$bin_dir \
        PHASE=$phase DRY_RUN=$dry_run \
        bash "$script_dir/run-matrix.sh" --phase "$phase"
    if ((dry_run == 0)); then
        verify_inputs
        printf 'COMPLETE_SOURCE_SHA256=%s\nCOMPLETE_METHOD_SHA256=%s\n' "$source_id" "$method_id" >>"$out_dir/run-$phase.txt"
        printf '结束时间：%s（客户端 Unix 毫秒 %s）\n' "$(date -Iseconds)" "$(date +%s%3N)" >>"$out_dir/run-$phase.txt"
    fi
}

main() {
    local source_id method_id
    local p
    local -a phase_list
    local -A seen=()
    [[ $phases =~ ^[a-z_]+(,[a-z_]+)*$ ]] || { echo 'PHASES 须为逗号分隔的非空阶段列表' >&2; exit 2; }
    IFS=',' read -r -a phase_list <<<"$phases"
    for p in "${phase_list[@]}"; do
        [[ ,$all_phases, == *",$p,"* ]] || { echo "未知阶段：$p" >&2; exit 2; }
        if [[ -n ${CPG_UNIX_PATH:-} && ( $p == tls || $p == tls_connect ) ]]; then
            echo "Unix 域套接字模式不支持加密阶段：$p" >&2
            exit 2
        fi
        [[ ! -v seen[$p] ]] || { echo "PHASES 含有重复阶段：$p" >&2; exit 2; }
        seen[$p]=1
    done
    if ((dry_run == 0)); then
        source_id=$(python3 "$script_dir/build_info.py" verify "$bin_dir" "$default_build")
        method_id=$(python3 "$script_dir/build_info.py" method)
        mkdir -p "$(dirname -- "$out_dir")"
        mkdir -- "$out_dir" || { echo '请选择尚未创建的 OUT_DIR' >&2; exit 1; }
        cp "$bin_dir/build-info.json" "$out_dir/build-info.json"
        (cd "$bin_dir" && sha256sum \
            compare-compio compare-compio-sync compare-compio-bridge compare-zero-compio compare-zero-compio-tls \
            compare-tokio compare-sqlx compare-diesel compare-seaorm compare-pgx) >"$out_dir/binaries.sha256"
    fi
    local default_sec_std=12 default_sec_group=30 default_sec_copy=10
    local default_warm_std=3 default_warm_group=4
    if ((alloc_timeseries == 1)); then
        default_sec_std=2
        default_sec_group=2
        default_sec_copy=2
        default_warm_std=1
        default_warm_group=1
    fi
    for p in "${phase_list[@]}"; do
        case $p in
            read)
                # D>1 点查使用逐语句 Sync 的连续窗口；共享组尾 Sync 的配置在独立阶段测量。
                run_phase read read \
                    "${READ_CONFIGS:-compio:1,compio-multishot:1,compio-pool:1,compio-pool-crate:1,compio-service:1,compio-sync:1,compio-bridge:1,zero-compio:1,zero-compio-pool:1,tokio:1,tokio-tpc:1,deadpool:1,sqlx:1,sqlx-pool:1,diesel:1,seaorm:1,pgx:1,pgxpool:1,compio:64,compio-ring:64,compio-multishot:64,compio-service:64,compio-bridge:64,zero-compio:64,tokio:64,tokio-tpc:64,diesel:64,pgx:64}" \
                    "${READ_ROUNDS:-${ROUNDS:-2}}" "${READ_SECONDS:-$default_sec_std}" "${READ_WARMUP:-$default_warm_std}" \
                    "${READ_CONNECTIONS:-16}" "${READ_WORKERS:-2}" "${READ_MIN_SAMPLES:-}"
                ;;
            group_batch)
                # 各适配器均按组发送单次 Sync，并分别统计组内各成员的交付延迟。
                # 上游 zero-postgres 0.12.0 的 compio::stream::Stream::fill_buf 在批次响应跨 8 KiB 缓冲与 TCP 分段拆分 5 字节帧头时会从偏移 0 覆写未消费字节，故仅纳入 D=64。
                run_phase group_batch read \
                    "${GROUP_BATCH_CONFIGS:-compio-group:64,zero-compio-group:64,pgx-group:64,pgx-batch:64,compio-group:256,pgx-group:256,pgx-batch:256}" \
                    "${GROUP_BATCH_ROUNDS:-${ROUNDS:-2}}" "${GROUP_BATCH_SECONDS:-$default_sec_group}" "${GROUP_BATCH_WARMUP:-$default_warm_group}" \
                    "${GROUP_BATCH_CONNECTIONS:-16}" "${GROUP_BATCH_WORKERS:-2}" "${GROUP_BATCH_MIN_SAMPLES:-}"
                ;;
            write)
                run_phase write write \
                    "${WRITE_CONFIGS:-compio:1,compio-multishot:1,compio-pool:1,compio-pool-crate:1,compio-service:1,compio-sync:1,compio-bridge:1,zero-compio:1,zero-compio-pool:1,tokio:1,tokio-tpc:1,deadpool:1,sqlx:1,sqlx-pool:1,diesel:1,seaorm:1,pgx:1,pgxpool:1}" \
                    "${WRITE_ROUNDS:-${ROUNDS:-2}}" "${WRITE_SECONDS:-$default_sec_std}" "${WRITE_WARMUP:-$default_warm_std}" \
                    "${WRITE_CONNECTIONS:-64}" "${WRITE_WORKERS:-2}" "${WRITE_MIN_SAMPLES:-}"
                ;;
            tx_pipeline)
                # 单往返流水线写事务与标准 3 往返写事务分阶段独立测量，避免混淆不同协议往返语义。
                run_phase tx_pipeline write \
                    "${TX_PIPELINE_CONFIGS:-compio-tx-pipeline:1,zero-compio-tx-pipeline:1,pgx-tx-pipeline:1}" \
                    "${TX_PIPELINE_ROUNDS:-${ROUNDS:-2}}" "${TX_PIPELINE_SECONDS:-$default_sec_std}" "${TX_PIPELINE_WARMUP:-$default_warm_std}" \
                    "${TX_PIPELINE_CONNECTIONS:-64}" "${TX_PIPELINE_WORKERS:-2}" "${TX_PIPELINE_MIN_SAMPLES:-}"
                ;;
            tls)
                run_phase tls tls \
                    "${TLS_CONFIGS:-compio:1,compio-multishot:1,compio-pool:1,compio-pool-crate:1,compio-service:1,compio-sync:1,compio-bridge:1,zero-compio:1,zero-compio-pool:1,tokio:1,tokio-tpc:1,deadpool:1,sqlx:1,sqlx-pool:1,diesel:1,seaorm:1,pgx:1,pgxpool:1,compio:64,compio-ring:64,compio-multishot:64,compio-service:64,compio-bridge:64,zero-compio:64,tokio:64,tokio-tpc:64,diesel:64,pgx:64}" \
                    "${TLS_ROUNDS:-${ROUNDS:-2}}" "${TLS_SECONDS:-$default_sec_std}" "${TLS_WARMUP:-$default_warm_std}" \
                    "${TLS_CONNECTIONS:-16}" "${TLS_WORKERS:-2}" "${TLS_MIN_SAMPLES:-}"
                ;;
            tls_connect)
                run_phase tls_connect tls_connect \
                    "${TLS_CONNECT_CONFIGS:-compio:1,compio-sync:1,compio-bridge:1,zero-compio:1,tokio:1,tokio-tpc:1,sqlx:1,pgx:1,diesel:1,seaorm:1}" \
                    "${TLS_CONNECT_ROUNDS:-${ROUNDS:-2}}" "${TLS_CONNECT_SECONDS:-$default_sec_std}" "${TLS_CONNECT_WARMUP:-$default_warm_std}" \
                    "${TLS_CONNECT_CONNECTIONS:-4}" "${TLS_CONNECT_WORKERS:-2}" "${TLS_CONNECT_MIN_SAMPLES:-}"
                ;;
            copy_in)
                run_phase copy_in copy_in \
                    "${COPY_IN_CONFIGS:-compio:1,compio-multishot:1,compio-sync:1,tokio:1,tokio-tpc:1,sqlx:1,pgx:1,diesel-sync-copy:1,seaorm-sqlx-copy:1}" \
                    "${COPY_IN_ROUNDS:-${ROUNDS:-2}}" "${COPY_IN_SECONDS:-$default_sec_copy}" "${COPY_IN_WARMUP:-0}" \
                    "${COPY_IN_CONNECTIONS:-4}" "${COPY_IN_WORKERS:-2}" "${COPY_IN_MIN_SAMPLES:-}"
                ;;
            copy_out)
                run_phase copy_out copy_out \
                    "${COPY_OUT_CONFIGS:-compio:1,compio-multishot:1,compio-sync:1,tokio:1,tokio-tpc:1,sqlx:1,pgx:1,diesel-sync-copy:1,seaorm-sqlx-copy:1}" \
                    "${COPY_OUT_ROUNDS:-${ROUNDS:-2}}" "${COPY_OUT_SECONDS:-$default_sec_copy}" "${COPY_OUT_WARMUP:-$default_warm_std}" \
                    "${COPY_OUT_CONNECTIONS:-4}" "${COPY_OUT_WORKERS:-2}" "${COPY_OUT_MIN_SAMPLES:-}"
                ;;
            concurrency)
                run_phase concurrency concurrency \
                    "${CONC_CONFIGS:-$(concurrency_configs)}" \
                    "${CONC_ROUNDS:-${ROUNDS:-2}}" "${CONC_SECONDS:-$default_sec_std}" "${CONC_WARMUP:-$default_warm_std}" \
                    "${CONC_CONNECTIONS:-16}" "${CONC_WORKERS:-2}" "${CONC_MIN_SAMPLES:-}"
                ;;
            *)
                printf '未知阶段：%s\n' "$p" >&2
                exit 2
                ;;
        esac
    done
    log "全部基准阶段执行完毕！"
}

main "$@"
