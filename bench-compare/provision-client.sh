#!/usr/bin/env bash
# 把一台干净的 Ubuntu 主机配置成对照基准的客户端机。
#
# 用法（root）：
#     bash bench-compare/provision-client.sh <数据库机内网地址> [数据库端口，默认 55432]
#
# 脚本安装构建工具、仓库指定的 Rust 工具链、Go、PostgreSQL 客户端与时钟服务，
# 把连接参数写入 /root/cpg-bench/client.env（权限 600），并固定客户端 CPU 与频率策略。
# 该脚本只用于专用测试机：它会修改 apt 源、系统配置并启用服务。

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
usage_msg='用法（root）：bash bench-compare/provision-client.sh <数据库机内网地址> [数据库端口，默认 55432]'
if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    printf '%s\n' "$usage_msg"
    exit 0
fi
if (($# < 1 || $# > 2)) || [[ -z $1 || $1 == -h || $1 == --help || ${2-} == -h || ${2-} == --help ]]; then
    printf '%s\n' "$usage_msg" >&2
    exit 2
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
cd "$script_dir/.."

db_host=$1
db_port=${2:-55432}
bench_dir=/root/cpg-bench
env_file=$bench_dir/client.env

if [[ $EUID -ne 0 ]]; then
    printf '请用 root 运行\n' >&2
    exit 2
fi
. /etc/os-release
if [[ ${ID:-} != ubuntu ]]; then
    printf '本脚本按 Ubuntu 26.04 编写，当前系统：%s\n' "${PRETTY_NAME:-unknown}" >&2
    exit 2
fi
source "$script_dir/provision-checks.sh"
check_endpoint "$db_host" "$db_port"
check_saved_env "$env_file" "$db_host" "$db_port" client

ntp_server=${NTP_SERVER:-}
check_ntp_server "$ntp_server"

export DEBIAN_FRONTEND=noninteractive
printf '== 安装构建工具、Go、psql 与时钟服务\n'
apt-get update -qq
apt-get install -y -qq curl ca-certificates python3 chrony
apt-get install -y -qq build-essential pkg-config golang-go
bash "$script_dir/install-postgres.sh" client
printf '== 安装仓库指定的 Rust 工具链\n'
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v rustup >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --quiet \
        --default-toolchain none
fi
rustup toolchain install
rustc --version

printf '== 固定客户端 CPU 与频率策略\n'
client_cpus=$(python3 "$script_dir/topology.py" "${CLIENT_CPUS:-auto}")
if [[ -d /sys/devices/system/cpu/cpu0/cpufreq ]]; then
    for governor in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
        printf 'performance\n' >"$governor" 2>/dev/null || true
    done
fi

printf '== 内核参数与时钟\n'
cat >/etc/sysctl.d/99-cpg-bench.conf <<'EOF'
net.core.somaxconn = 8192
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.ip_local_port_range = 10240 65535
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 262144 16777216
net.ipv4.tcp_wmem = 4096 262144 16777216
net.ipv4.tcp_congestion_control = bbr
EOF
sysctl --system >/dev/null
if [[ -n $ntp_server ]]; then
    mkdir -p /etc/chrony/sources.d
    printf 'server %s iburst\n' "$ntp_server" >/etc/chrony/sources.d/cpg-bench.sources
    chmod 644 /etc/chrony/sources.d/cpg-bench.sources
fi
systemctl enable --now chrony >/dev/null 2>&1 || true
chronyc reload sources >/dev/null 2>&1 || true
chronyc -a 'burst 4/4' >/dev/null 2>&1 || true

printf '== 写入连接参数\n'
mkdir -p "$bench_dir"
umask 077
if [[ ! -f $env_file ]]; then
cat >"$env_file" <<EOF
CPG_HOST=$db_host
CPG_PORT=$db_port
CPG_DATABASE=postgres
CPG_MTLS_DATABASE=cpg_mtls
CPG_USER=cpg
CPG_TLS_SERVER_NAME=postgres.local
CPG_TLS_CA_PEM=$bench_dir/tls/ca.pem
CPG_TLS_CLIENT_CERT_PEM=$bench_dir/tls/client.crt
CPG_TLS_CLIENT_KEY_PEM=$bench_dir/tls/client.key
CLIENT_CPUS=$client_cpus
# 数据库机 /root/cpg-bench/db.env 中的 CPG_PASSWORD 复制到这里。
CPG_PASSWORD=
EOF
fi
chmod 600 "$env_file"

printf '== 自检\n'
(cd "$script_dir/go-pgx-client" && GOTOOLCHAIN=$(awk '$1 == "go" {print "go" $2}' go.mod) GOWORK=off go version)
rustc --version
psql --version
printf '客户端配置完成；把数据库机的 CPG_PASSWORD 填入 %s，并确认 CLIENT_CPUS=%s。\n' \
    "$env_file" "$client_cpus"
