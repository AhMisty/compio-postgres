#!/usr/bin/env bash
# 把一台干净的 Ubuntu 主机配置成对照基准的数据库机。
#
# 用法（root）：
#     bash bench-compare/provision-db.sh <本机内网地址> [监听端口，默认 55432]
#
# 可选环境变量：
#     DB_CPUS          PostgreSQL CPU 亲和列表（留出独立核心给监控与系统）
#     SYNC_COMMIT      synchronous_commit 设置（正式基准准入要求保持默认 on；非 on 取值会被正式基线门禁拒绝，仅用于非正式单点排查）
#     ENABLE_TLS       是否生成自签 TLS 1.3 证书并强制 ssl_min_protocol_version='TLSv1.3'（正式基准准入要求保持默认 1）
#     ENABLE_UNIX_LOCAL 是否在 pg_hba.conf 启用同机 Unix 域套接字 `local postgres cpg scram-sha-256`（默认 0）
#     TLS_SERVER_NAME  服务端证书 CN/SAN（默认 postgres.local）
#     CLIENT_CIDR      允许接入 pg_hba.conf 的单个客户端内网 IPv4 /32
#     NTP_SERVER       可选自定义 chrony NTP 服务器

set -euo pipefail
usage_msg='用法（root）：DB_CPUS=<核列表> CLIENT_CIDR=<客户端/32> bash bench-compare/provision-db.sh <本机内网地址> [监听端口，默认 55432]'
if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    printf '%s\n' "$usage_msg"
    exit 0
fi
if (($# < 1 || $# > 2)) || [[ -z $1 || $1 == -h || $1 == --help || ${2-} == -h || ${2-} == --help ]]; then
    printf '%s\n' "$usage_msg" >&2
    exit 2
fi
if [[ -z ${DB_CPUS:-} ]]; then
    printf '缺少环境变量 DB_CPUS：请按实际拓扑指定数据库 CPU 并留出监控核心\n' >&2
    exit 2
fi
if [[ -z ${CLIENT_CIDR:-} ]]; then
    printf '缺少环境变量 CLIENT_CIDR：请指定客户端内网 /32 网段\n' >&2
    exit 2
fi

listen_address=$1
port=${2:-55432}
db_cpus=$DB_CPUS
sync_commit=${SYNC_COMMIT:-on}
enable_tls=${ENABLE_TLS:-1}
enable_unix_local=${ENABLE_UNIX_LOCAL:-0}
tls_server_name=${TLS_SERVER_NAME:-postgres.local}
client_cidr=$CLIENT_CIDR
ntp_server=${NTP_SERVER:-}
bench_dir=/root/cpg-bench
env_file=$bench_dir/db.env
conf_dir=/etc/postgresql/19/main/conf.d
hba=/etc/postgresql/19/main/pg_hba.conf
pg_tls_dir=/etc/postgresql/19/main/tls

if [[ $EUID -ne 0 ]]; then
    printf '请用 root 运行\n' >&2
    exit 2
fi
. /etc/os-release
if [[ ${ID:-} != ubuntu ]]; then
    printf '本脚本按 Ubuntu 26.04 编写，当前系统：%s\n' "${PRETTY_NAME:-unknown}" >&2
    exit 2
fi
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/provision-checks.sh"
check_endpoint "$listen_address" "$port"
check_cpu_list "$db_cpus"
check_sync_commit "$sync_commit"
check_unix_local "$enable_unix_local"
check_ntp_server "$ntp_server"
password=""
check_saved_env "$env_file" "$listen_address" "$port" database
check_database_state "$env_file" "$conf_dir/99-cpg-bench.conf" "$hba" "$pg_tls_dir" \
    "$bench_dir/tls/ca.pem" "$listen_address" "$port" "$client_cidr" "$enable_tls" "$tls_server_name"

export DEBIAN_FRONTEND=noninteractive
printf '== 安装 PostgreSQL 19、OpenSSL 与时钟服务\n'
apt-get update -qq
apt-get install -y -qq curl ca-certificates openssl python3 chrony
bash "$script_dir/install-postgres.sh" server

mkdir -p "$bench_dir"
umask 077
if [[ -z ${password:-} ]]; then
    password=$(openssl rand -hex 24)
fi
if [[ ! -f $env_file ]]; then
    {
        printf 'CPG_HOST=%q\nCPG_PORT=%q\n' "$listen_address" "$port"
        printf 'CPG_DATABASE=postgres\nCPG_USER=cpg\nCPG_PASSWORD=%q\n' "$password"
    } >"$env_file"
fi
chmod 600 "$env_file"

tls_conf=""
if ((enable_tls == 1)); then
    printf '== 生成基准专用 TLS 1.3（prime256v1 通道绑定 + 纯后量子 MLKEM1024 密钥交换）CA 与服务端证书（CN=%s）\n' "$tls_server_name"
    mkdir -p "$pg_tls_dir" "$bench_dir/tls"
    if [[ ! -f "$pg_tls_dir/server.crt" || ! -f "$pg_tls_dir/ca.crt" ]]; then
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
            -out "$pg_tls_dir/ca.key" >/dev/null 2>&1
        openssl req -x509 -new -sha256 -key "$pg_tls_dir/ca.key" -days 365 \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -out "$pg_tls_dir/ca.crt" \
            -subj "/CN=cpg-bench-ca" >/dev/null 2>&1
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
            -out "$pg_tls_dir/server.key" >/dev/null 2>&1
        openssl req -new -sha256 -key "$pg_tls_dir/server.key" \
            -out "$pg_tls_dir/server.csr" \
            -subj "/CN=${tls_server_name}" >/dev/null 2>&1
        cat >"$pg_tls_dir/ext.cnf" <<EOF
basicConstraints=CA:FALSE
subjectAltName=DNS:${tls_server_name},IP:${listen_address}
extendedKeyUsage=serverAuth
EOF
        openssl x509 -req -sha256 -in "$pg_tls_dir/server.csr" \
            -CA "$pg_tls_dir/ca.crt" -CAkey "$pg_tls_dir/ca.key" -CAcreateserial \
            -out "$pg_tls_dir/server.crt" -days 365 -extfile "$pg_tls_dir/ext.cnf" >/dev/null 2>&1
        rm -f "$pg_tls_dir/server.csr" "$pg_tls_dir/ext.cnf"
    fi
    chown postgres:postgres "$pg_tls_dir/server.crt" "$pg_tls_dir/server.key"
    chmod 755 "$pg_tls_dir"
    chmod 600 "$pg_tls_dir/server.key" "$pg_tls_dir/ca.key"
    chmod 644 "$pg_tls_dir/server.crt" "$pg_tls_dir/ca.crt"
    cp "$pg_tls_dir/ca.crt" "$bench_dir/tls/ca.pem"
    chmod 644 "$bench_dir/tls/ca.pem"
    if [[ ! -f "$bench_dir/tls/client.crt" || ! -f "$bench_dir/tls/client.key" ]]; then
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
            -out "$bench_dir/tls/client.key" >/dev/null 2>&1
        openssl req -new -sha256 -key "$bench_dir/tls/client.key" \
            -out "$bench_dir/tls/client.csr" \
            -subj "/CN=cpg" >/dev/null 2>&1
        cat >"$bench_dir/tls/client-ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
subjectAltName=DNS:cpg
extendedKeyUsage=clientAuth
EOF
        openssl x509 -req -sha256 -in "$bench_dir/tls/client.csr" \
            -CA "$pg_tls_dir/ca.crt" -CAkey "$pg_tls_dir/ca.key" -CAcreateserial \
            -out "$bench_dir/tls/client.crt" -days 365 -extfile "$bench_dir/tls/client-ext.cnf" >/dev/null 2>&1
        rm -f "$bench_dir/tls/client.csr" "$bench_dir/tls/client-ext.cnf"
    fi
    chmod 600 "$bench_dir/tls/client.key"
    chmod 644 "$bench_dir/tls/client.crt"
    # compio/zero-compio/tokio/compio-bridge/compio-sync/diesel/pgx 均协商纯后量子 MLKEM1024；保留 X25519MLKEM768 供固定内置默认 provider 的 sqlx/seaorm 使用，彻底禁绝纯经典椭圆曲线，并统一限定 256 位 AEAD 对称加密套件。
    tls_conf=$(cat <<EOF
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_groups = 'MLKEM1024:MLKEM768:X25519MLKEM768'
ssl_tls13_ciphers = 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256'
ssl_cert_file = '${pg_tls_dir}/server.crt'
ssl_key_file = '${pg_tls_dir}/server.key'
ssl_ca_file = '${pg_tls_dir}/ca.crt'
EOF
)
else
    tls_conf="ssl = off"
fi

mkdir -p "$conf_dir"
cat >"$conf_dir/99-cpg-bench.conf" <<EOF
# —— 对照基准配置 ——
listen_addresses = '$listen_address'
port = $port
max_connections = 500
shared_buffers = 8GB
effective_cache_size = 24GB
work_mem = 32MB
maintenance_work_mem = 2GB
max_wal_size = 16GB
min_wal_size = 4GB
checkpoint_timeout = 15min
synchronous_commit = $sync_commit
autovacuum = on
autovacuum_naptime = 5s
autovacuum_vacuum_cost_limit = 2000
jit = off
log_min_messages = warning
log_statement = none
log_checkpoints = off
$tls_conf
EOF

chmod 644 "$conf_dir/99-cpg-bench.conf"

hba_plain="hostnossl postgres cpg ${client_cidr} scram-sha-256"
hba_tls="hostssl postgres cpg ${client_cidr} scram-sha-256"
hba_mtls="hostssl cpg_mtls cpg ${client_cidr} scram-sha-256 clientcert=verify-full"
hba_mtls_reject="host cpg_mtls all ${client_cidr} reject"
hba_unix="local postgres cpg scram-sha-256"
grep -Fqx "$hba_plain" "$hba" || printf '%s\n' "$hba_plain" >>"$hba"
if ((enable_tls == 1)); then
    grep -Fqx "$hba_tls" "$hba" || printf '%s\n' "$hba_tls" >>"$hba"
    grep -Fqx "$hba_mtls" "$hba" || printf '%s\n' "$hba_mtls" >>"$hba"
    grep -Fqx "$hba_mtls_reject" "$hba" || printf '%s\n' "$hba_mtls_reject" >>"$hba"
fi
if ((enable_unix_local == 1)) && ! grep -Fqx "$hba_unix" "$hba"; then
    # 插在通用 `local all all` 之前，保留 `local all postgres peer` 超级用户管理通道。
    tmp_hba=$(mktemp "${hba}.XXXXXX")
    awk -v rule="$hba_unix" '
        !inserted && $1 == "local" && $2 == "all" && $3 == "all" { print rule; inserted = 1 }
        { print }
        END { if (!inserted) print rule }
    ' "$hba" >"$tmp_hba"
    chown postgres:postgres "$tmp_hba"
    chmod 640 "$tmp_hba"
    mv "$tmp_hba" "$hba"
fi

printf '== 固定服务器端 CPU、频率策略与启动实例\n'
if [[ -d /sys/devices/system/cpu/cpu0/cpufreq ]]; then
    for governor in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
        printf 'performance\n' >"$governor" 2>/dev/null || true
    done
fi
unit_dir=/etc/systemd/system/postgresql@19-main.service.d
mkdir -p "$unit_dir"
printf '[Service]\nCPUAffinity=%s\n' "$db_cpus" >"$unit_dir/affinity.conf"
chmod 644 "$unit_dir/affinity.conf"
systemctl daemon-reload
systemctl enable postgresql@19-main >/dev/null 2>&1 || true
systemctl restart postgresql@19-main

printf '== 配置基准数据库角色\n'
if ! CPG_ROLE_PASSWORD="$password" runuser -u postgres -- psql -Xw -q \
    -h /var/run/postgresql -p "$port" -d postgres -v ON_ERROR_STOP=1 2>/dev/null <<'SQL'
\getenv role_password CPG_ROLE_PASSWORD
BEGIN;
SELECT 'CREATE ROLE cpg LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'cpg')
\gexec
ALTER ROLE cpg LOGIN PASSWORD :'role_password';
COMMIT;
SELECT 'CREATE DATABASE cpg_mtls OWNER cpg' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'cpg_mtls')
\gexec
SQL
then
    printf '无法配置基准角色，请检查数据库是否已启动以及本地管理连接权限。\n' >&2
    exit 1
fi
runuser -u postgres -- psql -Xw -q -h /var/run/postgresql -p "$port" -d postgres \
    -v ON_ERROR_STOP=1 < "$script_dir/provision-role.sql"

printf '== 内核与时钟\n'
cat >/etc/sysctl.d/99-cpg-bench.conf <<'EOF'
net.core.somaxconn = 8192
net.ipv4.tcp_max_syn_backlog = 8192
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 262144 16777216
net.ipv4.tcp_wmem = 4096 262144 16777216
net.ipv4.tcp_congestion_control = bbr
EOF
sysctl --system >/dev/null
chmod 644 /etc/sysctl.d/99-cpg-bench.conf
if [[ -n $ntp_server ]]; then
    mkdir -p /etc/chrony/sources.d
    printf 'server %s iburst\n' "$ntp_server" >/etc/chrony/sources.d/cpg-bench.sources
    chmod 644 /etc/chrony/sources.d/cpg-bench.sources
fi
systemctl enable --now chrony >/dev/null 2>&1 || true
chronyc reload sources >/dev/null 2>&1 || true
chronyc -a 'burst 4/4' >/dev/null 2>&1 || true
timedatectl set-ntp true 2>/dev/null || true

printf '== 自检\n'
runuser -u postgres -- psql -h /var/run/postgresql -p "$port" -d postgres -X -qAt \
    -c "SELECT version(), current_setting('synchronous_commit'), current_setting('ssl'), current_setting('ssl_min_protocol_version'), current_setting('ssl_tls13_ciphers')"
printf '配置完成：%s（root 独占）；TLS CA：%s/tls/ca.pem\n' "$env_file" "$bench_dir"
