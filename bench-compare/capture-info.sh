#!/usr/bin/env bash
# 采集对照基准的机器与软件信息，写入标准输出；调用方重定向到文件。
#
# 用法：bash bench-compare/capture-info.sh > machine.txt
# 该脚本只读取本机状态，不修改任何配置；缺少某个工具或文件时对应段落输出「不可用」，
# 不中断整体采集。由 run-all.sh 在每个阶段开始时调用。
#
# 环境变量：
#   CPG_HOST          数据库机地址；设置且本机有 ping 时附加延迟基线（默认不 ping）。
#   CPG_CAPTURE_PING  设为 0 时跳过逐单元 20 包 ping（默认 1）。

set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    printf '%s\n' '用法：[CPG_HOST=<数据库机地址>] bash bench-compare/capture-info.sh > machine.txt'
    exit 0
fi
if (($# > 0)); then
    printf '%s\n' '用法：[CPG_HOST=<数据库机地址>] bash bench-compare/capture-info.sh > machine.txt' >&2
    exit 2
fi
export LC_ALL=C

# rustup 默认把工具链放在 $HOME/.cargo/bin；软件版本段需要真实版本号。
if [[ -n ${HOME:-} ]]; then export PATH="$HOME/.cargo/bin:$PATH"; fi
shopt -s nullglob

section() {
    printf '\n## %s\n' "$1"
}

note() {
    printf '%s\n' "$1"
}

have() {
    command -v "$1" >/dev/null 2>&1
}

first_line() {
    head -n 1
}

section 系统
note "采集时间：$(date -Iseconds 2>/dev/null || date)"
note "主机名：<redacted>"
note "内核：$(uname -r 2>/dev/null || printf '不可用')"
note "架构：$(uname -srm 2>/dev/null || printf '不可用')"
if [[ -r /etc/os-release ]]; then
    note "发行版："
    sed -n 's/^\(PRETTY_NAME\|VERSION_ID\|ID\)=//p' /etc/os-release
else
    note "发行版：/etc/os-release 不可用"
fi
note "运行时长：$(uptime -p 2>/dev/null || printf '不可用')"

section CPU
if have lscpu; then
    lscpu
else
    note "lscpu 不可用"
fi
note "nproc：$(nproc 2>/dev/null || printf '不可用')"
note "SMT 状态：$(cat /sys/devices/system/cpu/smt/active 2>/dev/null || printf '不可用')（1=启用超线程）"
note ""
note "逻辑核、物理核与 SMT 兄弟关系："
for cpu in /sys/devices/system/cpu/cpu[0-9]*; do
    index=${cpu##*/cpu}
    core=$(cat "$cpu/topology/core_id" 2>/dev/null || printf '?')
    siblings=$(cat "$cpu/topology/thread_siblings_list" 2>/dev/null || printf '?')
    printf '%s core=%s siblings=%s\n' "$index" "$core" "$siblings"
done
note ""
note "CPUFreq："
if [[ -d /sys/devices/system/cpu/cpu0/cpufreq ]]; then
    for cpu in /sys/devices/system/cpu/cpu[0-9]*/cpufreq; do
        printf '%s governor=%s cur=%s max=%s\n' "${cpu%/cpufreq}" \
            "$(cat "$cpu/scaling_governor" 2>/dev/null || printf '?')" \
            "$(cat "$cpu/scaling_cur_freq" 2>/dev/null || printf '?')" \
            "$(cat "$cpu/cpuinfo_max_freq" 2>/dev/null || printf '?')"
    done
else
    note "无 cpufreq 目录（虚拟机或未启用调频）"
fi

section 内存
if have free; then
    free -h
else
    note "free 不可用"
fi
grep -E 'MemTotal|MemAvailable|Hugepagesize|HugePages_Total' /proc/meminfo 2>/dev/null || note "/proc/meminfo 不可用"
note ""
note "透明大页（THP）："
for path in /sys/kernel/mm/transparent_hugepage/enabled /sys/kernel/mm/transparent_hugepage/defrag /sys/kernel/mm/transparent_hugepage/khugepaged/defrag; do
    if [[ -r $path ]]; then
        printf '%s：%s\n' "$path" "$(cat "$path")"
    else
        printf '%s：不可用\n' "$path"
    fi
done

section 网络
note "已脱敏主机 IP 与路由详情，仅保留网卡队列、中断与内核网络参数。"
note ""
note "网卡队列、RPS 与中断（/sys/class/net）："
for device in /sys/class/net/*; do
    name=${device##*/}
    rx_queues=$(ls "$device/queues" 2>/dev/null | grep -c '^rx-' || true)
    tx_queues=$(ls "$device/queues" 2>/dev/null | grep -c '^tx-' || true)
    printf '%s queues rx=%s tx=%s' "$name" "$rx_queues" "$tx_queues"
    if compgen -G "$device/queues/rx-*/rps_cpus" >/dev/null; then
        for rps in "$device"/queues/rx-*/rps_cpus; do
            printf ' %s=%s' "$(basename "$(dirname "$rps")")" "$(tr ',' ' ' <"$rps" 2>/dev/null | xargs || printf '?')"
        done
    else
        printf ' rps=不可用'
    fi
    printf '\n'
done
if have ethtool; then
    note ""
    note "ethtool -S 软中断、队列丢弃与错误计数（每网卡最多 40 行）："
    for device in /sys/class/net/*; do
        name=${device##*/}
        [[ $name == "lo" ]] && continue
        printf '[%s]\n' "$name"
        timeout 5 ethtool -S "$name" 2>/dev/null \
            | grep -Ei 'softirq|tx_queue_[0-9]+_drops|rx_queue_[0-9]+_drops|errors|missed|no_buffer' \
            | head -n 40 || true
    done
else
    note ""
    note "ethtool 不可用；RPS 信息已从 /sys/class/net 读取"
fi
if have sysctl; then
    note ""
    note "内核网络参数："
    sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.rmem_max net.core.wmem_max \
        net.core.somaxconn net.core.netdev_max_backlog net.ipv4.tcp_congestion_control \
        net.ipv4.tcp_timestamps net.ipv4.tcp_sack net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse 2>/dev/null || note "部分 sysctl 键不可用"
fi
database_route_verified=0
unix_endpoint_verified=0
unix_dir=""
unix_port=""
if [[ -n ${CPG_UNIX_PATH:-} ]]; then
    if read -r unix_port unix_dir < <(python3 "$(dirname -- "$0")/topology.py" --unix-socket "$CPG_UNIX_PATH" 2>/dev/null); then
        unix_endpoint_verified=1
    fi
elif [[ -n ${CPG_HOST:-} ]] && python3 "$(dirname -- "$0")/topology.py" --interface >/dev/null 2>&1; then
    database_route_verified=1
fi
if ((unix_endpoint_verified)); then
    note ""
    note "同机 Unix 域套接字模式，跳过内网 TCP ping"
elif [[ -n ${CPG_UNIX_PATH:-} ]]; then
    note ""
    note "Unix 域套接字未通过核验，跳过网络探测"
elif ((database_route_verified)) && [[ ${CPG_CAPTURE_PING:-1} == "0" ]]; then
    note ""
    note "已按 CPG_CAPTURE_PING=0 跳过逐单元 ping（往返时延由 clock_probe.py 逐单元采集）"
elif have ping && ((database_route_verified)); then
    note ""
    note "到数据库机的内网 ping 延迟基线（20 包，间隔 0.2 秒）："
    ping -n -c 20 -i 0.2 -q "$CPG_HOST" 2>/dev/null | sed -E 's/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/<db-host>/g' || note "ping 失败（检查地址、网络或权限）"
elif [[ -z ${CPG_HOST:-} ]]; then
    note ""
    note "未设置 CPG_HOST，跳过数据库机 ping"
elif (( ! database_route_verified )); then
    note "数据库内网路由未通过核验，跳过网络探测"
fi

section 软件版本
repo_root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
printf 'Rust：'; (cd -- "$repo_root" && rustc --version) 2>/dev/null || printf '未安装\n'
printf 'Cargo：'; (cd -- "$repo_root" && cargo --version) 2>/dev/null || printf '未安装\n'
printf 'Go：'
go_mod="$(dirname -- "$0")/go-pgx-client/go.mod"
if [[ -f $go_mod ]] && have go; then
    go_chain=$(awk '$1 == "go" {print "go" $2}' "$go_mod")
    (cd -- "$(dirname -- "$go_mod")" && GOTOOLCHAIN="$go_chain" GOWORK=off go version) 2>/dev/null || go version 2>/dev/null || printf '未安装\n'
else
    go version 2>/dev/null || printf '未安装\n'
fi
printf 'Python3：'; python3 --version 2>/dev/null || printf '未安装\n'
if have pg_config; then
    printf 'PostgreSQL（pg_config）：'; pg_config --version 2>/dev/null || printf '未知\n'
fi
if have psql; then
    printf 'psql：'; psql --version 2>/dev/null || printf '未知\n'
fi
taskset_ver=$( (taskset --version 2>/dev/null || true) | first_line )
printf 'taskset：%s\n' "${taskset_ver:-不可用}"
timeout_ver=$( (timeout --version 2>/dev/null || true) | first_line )
printf 'timeout：%s\n' "${timeout_ver:-不可用}"

section "时钟、负载与 steal 基线"
note "当前时间：$(date -Iseconds 2>/dev/null || printf '不可用')"
if have timedatectl; then
    timedatectl show -p NTP -p Synchronized -p TimeUSec 2>/dev/null \
        || { timedatectl status 2>/dev/null || true; } | head -n 8 \
        || note "timedatectl 不可用"
fi
if have chronyc; then
    note "chronyc tracking（已脱敏上游参考地址）："
    { chronyc tracking 2>/dev/null || true; } | sed -E 's/^Reference ID[[:space:]]*:.*/Reference ID    : <redacted>/' | head -n 12
fi
note "当前负载：$(cat /proc/loadavg 2>/dev/null || printf '不可用')"
note ""
note "/proc/stat 全核首行（user nice system idle iowait irq softirq steal guest guest_nice）："
head -n 1 /proc/stat 2>/dev/null || note "/proc/stat 不可用"
note ""
note "从 /proc/stat 首行换算的 steal 基线："
awk 'NR == 1 && $1 == "cpu" {
    steal = $9
    total = 0
    for (i = 2; i <= 9; i++) total += $i
    if (total > 0) printf "steal=%s jiffies（占 user..steal 全部时间的 %.6f%%）\n", steal, steal * 100 / total
    else print "steal 字段缺失"
}' /proc/stat 2>/dev/null || note "无法解析 /proc/stat"
note "各逻辑核 steal jiffies（cpu0..N）："
awk '$1 ~ /^cpu[0-9]+$/ { printf "%s:%s ", $1, $9 } END { print "" }' /proc/stat 2>/dev/null \
    || note "无法解析 /proc/stat"
if [[ -r /proc/pressure/cpu ]]; then
    note ""
    note "CPU pressure（PSI）：$(cat /proc/pressure/cpu)"
fi

section 资源限制
note "文件描述符上限（ulimit -n）：$(ulimit -n 2>/dev/null || printf '不可用')"
note "硬上限（ulimit -Hn）：$(ulimit -Hn 2>/dev/null || printf '不可用')"
note "锁内存上限（ulimit -l）：$(ulimit -l 2>/dev/null || printf '不可用')"
note "最大用户进程数（ulimit -u）：$(ulimit -u 2>/dev/null || printf '不可用')"
if [[ -r /proc/sys/net/core/somaxconn ]]; then
    note "当前 somaxconn：$(cat /proc/sys/net/core/somaxconn)"
fi

section 数据库服务端参数
if ((unix_endpoint_verified)) && have psql && [[ -n ${CPG_USER:-} ]]; then
    (
        unset PGSERVICE PGSERVICEFILE PGOPTIONS PGHOSTADDR PGSSLMODE PGSSLROOTCERT PGSSLCERT PGSSLKEY PGCHANNELBINDING PGPASSFILE PGAPPNAME PGCONNECT_TIMEOUT
        PGDATABASE="${CPG_DATABASE:-postgres}" PGPASSWORD="${CPG_PASSWORD:-}" \
        psql -w -h "$unix_dir" -p "$unix_port" -U "$CPG_USER" \
        -X -qAt -c "SELECT name || '=' || setting FROM pg_settings WHERE name IN ('server_version','synchronous_commit','autovacuum','jit','ssl','max_connections','shared_buffers','track_io_timing','track_wal_io_timing','track_activities','track_counts','deadlock_timeout') UNION ALL SELECT 'ssl_min_protocol_version=' || cpg_bench_admin.tls_minimum() ORDER BY 1"
    ) 2>/dev/null || note "无法查询数据库服务端参数"
elif ((database_route_verified)) && have psql && [[ -n ${CPG_PORT:-} && -n ${CPG_USER:-} ]]; then
    (
        unset PGSERVICE PGSERVICEFILE PGOPTIONS PGHOSTADDR PGSSLMODE PGSSLROOTCERT PGSSLCERT PGSSLKEY PGCHANNELBINDING PGPASSFILE PGAPPNAME PGCONNECT_TIMEOUT
        PGHOSTADDR="$CPG_HOST" PGDATABASE="${CPG_DATABASE:-postgres}" PGPASSWORD="${CPG_PASSWORD:-}" \
        psql -w -h "$CPG_HOST" -p "$CPG_PORT" -U "$CPG_USER" \
        -X -qAt -c "SELECT name || '=' || setting FROM pg_settings WHERE name IN ('server_version','synchronous_commit','autovacuum','jit','ssl','max_connections','shared_buffers','track_io_timing','track_wal_io_timing','track_activities','track_counts','deadlock_timeout') UNION ALL SELECT 'ssl_min_protocol_version=' || cpg_bench_admin.tls_minimum() ORDER BY 1"
    ) 2>/dev/null || note "无法查询数据库服务端参数"
else
    note "数据库内网路由、连接参数或 psql 不可用，跳过服务端参数采集"
fi
