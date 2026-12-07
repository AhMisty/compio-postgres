#!/usr/bin/env bash
# 运行本地 TLS 夹具或 PostgreSQL 19 真库集成测试。
#
# 用法：bash scripts/test-postgres.sh [--tls-only | --native PORT] [--bench-clients BIN_DIR]
#   （无参数）                使用本机 Docker Engine 启动 PostgreSQL 19 容器并运行全部真库与 TLS 测试
#   --tls-only                仅用 OpenSSL 生成临时证书夹具并运行本地无缓冲 TLS 集成测试
#   --native PORT             使用 PATH 中的 PostgreSQL 19 initdb/pg_ctl 启动隔离实例并运行真库测试
#   --bench-clients BIN_DIR   对隔离真库运行对照基准客户端功能冒烟验证（不可与 --tls-only 同用）
#   -h, --help                显示帮助信息
#
# 环境变量与详细说明见 docs/testing.md 与 bench-compare/README.md。
set -euo pipefail

mode=
native_port=
bench_dir=
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
usage() {
    cat <<'EOF'
用法：bash scripts/test-postgres.sh [--tls-only | --native PORT] [--bench-clients BIN_DIR]

选项：
  （无参数）                使用本机 Docker Engine 启动 PostgreSQL 19 容器并运行全部真库与 TLS 测试
  --tls-only                仅用 OpenSSL 生成临时证书运行本地无缓冲 TLS 集成测试
  --native PORT             使用 PATH 中的 PostgreSQL 19 initdb/pg_ctl 启动隔离实例并运行真库测试
  --bench-clients BIN_DIR   对隔离真库运行对照基准客户端功能冒烟验证（不可与 --tls-only 同用）
  -h, --help                显示本帮助信息
EOF
}
if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    usage
    exit 0
fi
while (($#)); do
    case $1 in
        --native)
            [[ -z $mode && $# -ge 2 ]] || { usage >&2; exit 2; }
            mode=--native
            native_port=$2
            if [[ ! $native_port =~ ^[0-9]{1,5}$ ]] || (( 10#$native_port < 1 || 10#$native_port > 65535 )); then
                printf '原生 PostgreSQL 所用端口必须在 1 到 65535 之间\n' >&2
                exit 2
            fi
            shift 2
            ;;
        --tls-only)
            [[ -z $mode ]] || { usage >&2; exit 2; }
            mode=--tls-only
            shift
            ;;
        --bench-clients)
            [[ -z $bench_dir && $# -ge 2 ]] || { usage >&2; exit 2; }
            [[ -d "$2" ]] || { printf '对照客户端目录不存在：%s\n' "$2" >&2; exit 2; }
            bench_dir=$(cd -- "$2" && pwd)
            [[ -f "$root/bench-compare/smoke_clients.py" ]] || { echo '对照客户端测试需要完整的源码仓库' >&2; exit 2; }
            shift 2
            ;;
        *) usage >&2; exit 2 ;;
    esac
done
if [[ $mode == --tls-only && -n $bench_dir ]]; then
    usage >&2
    exit 2
fi
cd -- "$root"
umask 077
require_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        printf '缺少命令 %s：%s\n' "$1" "$2" >&2
        exit 1
    fi
}
require_command openssl '本地纯后量子 TLS 1.3 夹具需要支持 ML-DSA / ML-KEM 的 OpenSSL 3.5+'
if ! openssl genpkey -algorithm ML-DSA-87 >/dev/null 2>&1; then
    printf '当前 PATH 中的 openssl 不支持 ML-DSA-87 算法，请安装并使用 OpenSSL 3.5+\n' >&2
    exit 1
fi
if [[ -n "$bench_dir" ]]; then
    require_command python3 '对照客户端功能验证需要 Python 3'
else
    require_command cargo 'Rust 集成测试需要仓库指定工具链的 Cargo'
fi
native_as_postgres=0
if [[ -z $mode ]]; then
    require_command docker '容器夹具需要本机 Docker Engine'
elif [[ $mode == --native ]]; then
    if ! command -v postgres >/dev/null 2>&1 && [[ -x /usr/lib/postgresql/19/bin/postgres ]]; then
        export PATH="/usr/lib/postgresql/19/bin:$PATH"
    fi
    if (( EUID == 0 )); then
        if ! id -u postgres >/dev/null 2>&1 || ! command -v runuser >/dev/null 2>&1; then
            printf '以 root 启动原生 PostgreSQL 夹具需要存在 postgres 系统用户与 runuser 命令\n' >&2
            exit 1
        fi
        native_as_postgres=1
    fi
    require_command postgres '原生夹具需要 PostgreSQL 19 的 bin 目录加入 PATH'
    require_command initdb '原生夹具需要 PostgreSQL 19 的 bin 目录加入 PATH'
    require_command pg_ctl '原生夹具需要 PostgreSQL 19 的 bin 目录加入 PATH'
    if [[ -z $bench_dir ]]; then
        require_command createdb '原生双向 TLS 夹具需要 PostgreSQL 的 createdb 工具'
    else
        require_command psql '原生对照客户端功能验证需要 PostgreSQL 的 psql 工具'
    fi
    if [[ $(postgres --version) != "postgres (PostgreSQL) 19."* ]]; then
        printf '请将 PostgreSQL 19 的 bin 目录加入 PATH\n' >&2
        exit 1
    fi
fi

run_pg_daemon() {
    if (( native_as_postgres )); then
        runuser -u postgres -- env PATH="$PATH" "$@"
    else
        "$@"
    fi
}

fixture_root=$(cd -- "${TMPDIR:-/tmp}" && pwd -P)
fixture=$(mktemp -d "$fixture_root/cpg.XXXXXXXX")
if [[ $fixture != "$fixture_root"/cpg.???????? ]]; then
    printf '测试夹具路径无效：%s\n' "$fixture" >&2
    exit 1
fi
cid_file="$fixture/container.id"

cleanup() {
    trap - EXIT
    trap '' HUP INT TERM
    local native_data="$fixture/data"
    case $OSTYPE in
        cygwin*|msys*) native_data=$(cygpath -m "$native_data") ;;
    esac
    if [[ $mode == --native && -f "$fixture/data/postmaster.pid" ]] &&
        ! run_pg_daemon pg_ctl -D "$native_data" -m immediate -w -t 30 stop >/dev/null; then
        printf '无法停止 PostgreSQL 测试实例，保留夹具 %s\n' "$fixture" >&2
        exit 1
    fi
    if [[ -s "$cid_file" ]]; then
        local id remaining
        id=$(<"$cid_file")
        id=${id%$'\r'}
        if ! docker stop "$id" >/dev/null 2>&1; then
            if ! remaining=$(docker ps --all --quiet --filter "id=$id") || [[ -n "${remaining%$'\r'}" ]]; then
                printf '无法停止 PostgreSQL 测试容器 %s，保留夹具 %s\n' "$id" "$fixture" >&2
                exit 1
            fi
        fi
    fi
    rm -rf -- "$fixture"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

issue_pqc_certificate() {
    local destination=$1 name=$2 usage=$3 serial=$4
    local config="$destination/leaf.cnf"
    cat >"$config" <<EOF
[req]
distinguished_name = subject
prompt = no
[subject]
CN = $name
[leaf]
basicConstraints = CA:FALSE
extendedKeyUsage = $usage
subjectAltName = DNS:$name
EOF
    openssl genpkey -provparam ml-dsa.output_formats=seed-only -algorithm ML-DSA-87 \
        -out "$destination/leaf.key"
    openssl req -new -key "$destination/leaf.key" -config "$config" \
        -out "$destination/leaf.csr"
    openssl x509 -req -days 7 -CA "$fixture/pqc/ca.crt" -CAkey "$fixture/pqc/ca.key" \
        -set_serial "$serial" -in "$destination/leaf.csr" -extfile "$config" \
        -extensions leaf -out "$destination/leaf.crt"
}

issue_ec_certificate() {
    local destination=$1 name=$2 usage=$3 serial=$4 curve=$5 hash=$6 ca_crt=$7 ca_key=$8
    local config="$destination/leaf.cnf"
    cat >"$config" <<EOF
[req]
distinguished_name = subject
prompt = no
[subject]
CN = $name
[leaf]
basicConstraints = CA:FALSE
extendedKeyUsage = $usage
subjectAltName = DNS:$name
EOF
    openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -out "$destination/leaf.key"
    openssl req -new "-$hash" -key "$destination/leaf.key" -config "$config" \
        -out "$destination/leaf.csr"
    openssl x509 -req "-$hash" -days 7 -CA "$ca_crt" -CAkey "$ca_key" \
        -set_serial "$serial" -in "$destination/leaf.csr" -extfile "$config" \
        -extensions leaf -out "$destination/leaf.crt"
}

server_name=localhost
mkdir "$fixture/pqc" "$fixture/server" "$fixture/legacy"
cat >"$fixture/ca.cnf" <<'EOF'
[req]
distinguished_name = subject
prompt = no
[subject]
CN = cpg-test-ca
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
EOF

# 1. 纯后量子 ML-DSA-87 夹具：验证 PurePostQuantum 与 PostQuantumKem 纯后量子握手。
openssl genpkey -provparam ml-dsa.output_formats=seed-only -algorithm ML-DSA-87 \
    -out "$fixture/pqc/ca.key"
openssl req -new -x509 -days 7 -config "$fixture/ca.cnf" -extensions ca \
    -key "$fixture/pqc/ca.key" -out "$fixture/pqc/ca.crt"
issue_pqc_certificate "$fixture/pqc" "$server_name" serverAuth 1

# 2. 传统 P-256 辅助夹具：验证 PurePostQuantum 的证书/私钥拒绝边界与 HybridPostQuantum 过渡通道绑定。
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$fixture/legacy/ca.key"
openssl req -new -x509 -sha256 -days 7 -config "$fixture/ca.cnf" -extensions ca \
    -key "$fixture/legacy/ca.key" -out "$fixture/legacy/ca.crt"
issue_ec_certificate "$fixture/legacy" "$server_name" serverAuth 10 prime256v1 sha256 \
    "$fixture/legacy/ca.crt" "$fixture/legacy/ca.key"

test_fixture=$fixture
case $OSTYPE in
    cygwin*|msys*) test_fixture=$(cygpath -m "$fixture") ;;
esac
export CPG_TLS_SERVER_NAME="$server_name"
export CPG_TLS_PQC_CA_PEM="$test_fixture/pqc/ca.crt"
export CPG_TLS_PQC_CERT_PEM="$test_fixture/pqc/leaf.crt"
export CPG_TLS_PQC_KEY_PEM="$test_fixture/pqc/leaf.key"
export CPG_TLS_LEGACY_CA_PEM="$test_fixture/legacy/ca.crt"
export CPG_TLS_LEGACY_CERT_PEM="$test_fixture/legacy/leaf.crt"
export CPG_TLS_LEGACY_KEY_PEM="$test_fixture/legacy/leaf.key"

if [[ $mode == --tls-only ]]; then
    export CPG_TLS_CA_PEM="$CPG_TLS_PQC_CA_PEM"
    export CPG_TLS_SERVER_CERT_PEM="$CPG_TLS_PQC_CERT_PEM"
    export CPG_TLS_SERVER_KEY_PEM="$CPG_TLS_PQC_KEY_PEM"
    unset CPG_UNIX_PATH
    cargo test --locked --all-features --test transport_and_tls -- --ignored --test-threads=1
    cargo test --locked --all-features --lib -- --ignored --test-threads=1
    exit
fi

# 3. 真库夹具证书：避开原版 OpenSSL 3.5 SSL_use_cert_and_key 的 ML-DSA 空指针缺陷，同时启用 SCRAM-SHA-256-PLUS 通道绑定与纯 MLKEM1024 密钥交换。
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$fixture/ca.key"
openssl req -new -x509 -sha256 -days 7 -config "$fixture/ca.cnf" -extensions ca \
    -key "$fixture/ca.key" -out "$fixture/server/ca.crt"
issue_ec_certificate "$fixture/server" "$server_name" serverAuth 1 prime256v1 sha256 \
    "$fixture/server/ca.crt" "$fixture/ca.key"
export CPG_TLS_CA_PEM="$test_fixture/server/ca.crt"
export CPG_TLS_SERVER_CERT_PEM="$test_fixture/server/leaf.crt"
export CPG_TLS_SERVER_KEY_PEM="$test_fixture/server/leaf.key"

cat >"$fixture/openssl-pqc.cnf" <<'EOF'
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = MLKEM1024:MLKEM768
EOF

export CPG_HOST=127.0.0.1 CPG_USER=cpg_fixture CPG_DATABASE=postgres
CPG_PASSWORD=$(openssl rand -hex 24)
CPG_PASSWORD=${CPG_PASSWORD%$'\r'}
export CPG_PASSWORD

if [[ -z $bench_dir ]]; then
    export CPG_MTLS_DATABASE=cpg_mtls
    mkdir "$fixture/client"
    issue_ec_certificate "$fixture/client" "$CPG_USER" clientAuth 2 prime256v1 sha256 \
        "$fixture/server/ca.crt" "$fixture/ca.key"
    export CPG_TLS_CLIENT_CERT_PEM="$test_fixture/client/leaf.crt"
    export CPG_TLS_CLIENT_KEY_PEM="$test_fixture/client/leaf.key"
fi

write_mtls_hba() {
    # pg_hba.conf 采用首条匹配规则，专用数据库须在初始化生成的宽泛规则前要求客户端证书。
    printf 'hostssl %s all all scram-sha-256 clientcert=verify-full\n' "$CPG_MTLS_DATABASE"
    printf 'host %s all all reject\n' "$CPG_MTLS_DATABASE"
    printf 'include pg_hba.fixture-base.conf\n'
}

write_tls_config() {
    local directory=$1
    local groups='MLKEM1024:MLKEM768'
    if [[ -n $bench_dir ]]; then
        # sqlx 内部固定使用 aws_lc_rs::default_provider（首组 X25519MLKEM768），对照冒烟保留该混合组并禁绝纯经典椭圆曲线。
        groups='MLKEM1024:MLKEM768:X25519MLKEM768'
    fi
    cat <<EOF
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_groups = '$groups'
ssl_cert_file = '$directory/leaf.crt'
ssl_key_file = '$directory/leaf.key'
ssl_ca_file = '$directory/ca.crt'
EOF
}

if [[ $mode == --native ]]; then
    export CPG_PORT=$((10#$native_port))
    if (( native_as_postgres )); then
        chmod 711 "$fixture"
        chown -R postgres:postgres "$fixture/server"
        chmod 700 "$fixture/server"
        chmod 600 "$fixture/server/leaf.key"
        chmod 644 "$fixture/server/leaf.crt" "$fixture/server/ca.crt"
        mkdir -m 700 "$fixture/data"
        chown postgres:postgres "$fixture/data"
    fi
    printf '%s\n' "$CPG_PASSWORD" >"$fixture/password"
    if (( native_as_postgres )); then
        chown postgres:postgres "$fixture/password"
        chmod 600 "$fixture/password"
    fi
    run_pg_daemon initdb -D "$test_fixture/data" --username="$CPG_USER" --pwfile="$test_fixture/password" \
        --auth=scram-sha-256 --encoding=UTF8 --locale=C --no-instructions >/dev/null
    rm -f -- "$fixture/password"
    cat >>"$fixture/data/postgresql.conf" <<EOF
listen_addresses = '$CPG_HOST'
port = $CPG_PORT
EOF
    case $OSTYPE in
        cygwin*|msys*)
            # Windows 原生 PostgreSQL 不启用 Unix 域套接字，仅通过本地回环 TCP 验证。
            unset CPG_UNIX_PATH
            ;;
        *)
            export CPG_UNIX_PATH="$fixture/socket/.s.PGSQL.$CPG_PORT"
            mkdir "$fixture/socket"
            if (( native_as_postgres )); then
                chown postgres:postgres "$fixture/socket"
                chmod 755 "$fixture/socket"
            fi
            socket_dir=${fixture//\\/\\\\}/socket
            socket_dir=${socket_dir//\'/\'\'}
            printf "unix_socket_directories = '%s'\n" "$socket_dir" >>"$fixture/data/postgresql.conf"
            ;;
    esac
    write_tls_config ../server >>"$fixture/data/postgresql.conf"
    if [[ -z $bench_dir ]]; then
        mv "$fixture/data/pg_hba.conf" "$fixture/data/pg_hba.fixture-base.conf"
        write_mtls_hba >"$fixture/data/pg_hba.conf"
        if (( native_as_postgres )); then
            chown postgres:postgres "$fixture/data/pg_hba.conf"
            chmod 600 "$fixture/data/pg_hba.conf"
        fi
    fi
    if (( native_as_postgres )); then
        install -o postgres -g postgres -m 600 /dev/null "$fixture/postgres.log"
    fi
    if ! run_pg_daemon pg_ctl -D "$test_fixture/data" -l "$test_fixture/postgres.log" -w -t 60 start >/dev/null; then
        tail -n 30 "$fixture/postgres.log" >&2
        exit 1
    fi
else
    postgres_image=$(<"$root/scripts/postgres-image.txt")
    postgres_image=${postgres_image%$'\r'}
    socket_mount=()
    socket_dirs=/var/run/postgresql
    case $OSTYPE in
        cygwin*|msys*)
            # Windows 客户端通过发布的 TCP 端口访问 Linux 容器。
            unset CPG_UNIX_PATH
            export MSYS2_ARG_CONV_EXCL='*'
            ;;
        *)
            export CPG_UNIX_PATH="$fixture/socket/.s.PGSQL.5432"
            mkdir -m 1777 "$fixture/socket"
            socket_mount=(--mount "type=bind,source=$fixture/socket,target=/socket")
            socket_dirs+=,/socket
            ;;
    esac

    POSTGRES_USER="$CPG_USER" POSTGRES_PASSWORD="$CPG_PASSWORD" docker run \
        --detach --rm --cidfile "$test_fixture/container.id" --publish 127.0.0.1::5432 \
        --env POSTGRES_USER --env POSTGRES_PASSWORD \
        --env POSTGRES_INITDB_ARGS=--auth=scram-sha-256 \
        --env POSTGRES_HOST_AUTH_METHOD=scram-sha-256 \
        ${socket_mount[@]+"${socket_mount[@]}"} \
        "$postgres_image" postgres -c "unix_socket_directories=$socket_dirs" >/dev/null
    container=$(<"$cid_file")
    container=${container%$'\r'}

    for attempt in {1..60}; do
        if docker exec "$container" pg_isready -q -h "$CPG_HOST" -U "$CPG_USER" -d "$CPG_DATABASE"; then
            break
        fi
        if [[ "$attempt" == 60 ]]; then
            docker logs --tail 60 "$container" >&2
            exit 1
        fi
        sleep 1
    done

    docker exec --user postgres "$container" sh -eu -c 'umask 077; mkdir "$PGDATA/cpg-tls"'
    docker exec -i --user postgres "$container" sh -eu -c '
        umask 077
        cat >"$PGDATA/cpg-tls/openssl-pqc.cnf"
    ' <"$fixture/openssl-pqc.cnf"
    for file in ca.crt leaf.crt leaf.key; do
        docker exec -i --user postgres "$container" sh -eu -c '
            umask 077
            cat >"$PGDATA/cpg-tls/$1"
        ' sh "$file" <"$fixture/server/$file"
    done
    if [[ -z $bench_dir ]]; then
        write_mtls_hba | docker exec -i --user postgres "$container" sh -eu -c '
            umask 077
            cd "$PGDATA"
            cp pg_hba.conf pg_hba.fixture-base.conf
            cat >pg_hba.fixture-mtls.conf
            mv pg_hba.fixture-mtls.conf pg_hba.conf
        '
    fi
    write_tls_config cpg-tls | docker exec -i --user postgres "$container" sh -eu -c '
        cat >>"$PGDATA/postgresql.conf"
        exec pg_ctl -D "$PGDATA" reload
    ' >/dev/null

    for attempt in {1..60}; do
        if docker exec --user postgres "$container" sh -eu -c '
            OPENSSL_CONF="$PGDATA/cpg-tls/openssl-pqc.cnf" PGPASSWORD="$POSTGRES_PASSWORD" \
                PGSSLMODE=require PGCONNECT_TIMEOUT=2 exec psql -X -w -qAt \
                -h "$1" -U "$POSTGRES_USER" -d "$2" -c "SELECT 1"
        ' sh "$CPG_HOST" "$CPG_DATABASE" >/dev/null 2>&1; then
            break
        fi
        if [[ "$attempt" == 60 ]]; then
            docker logs --tail 60 "$container" >&2
            exit 1
        fi
        sleep 1
    done

    endpoint=$(docker port "$container" 5432/tcp)
    endpoint=${endpoint%%$'\n'*}
    endpoint=${endpoint%$'\r'}
    export CPG_PORT="${endpoint##*:}"
fi

if [[ -n $bench_dir ]]; then
    smoke_script="$root/bench-compare/smoke_clients.py"
    case $OSTYPE in
        cygwin*|msys*)
            smoke_script=$(cygpath -m "$smoke_script")
            bench_dir=$(cygpath -m "$bench_dir")
            ;;
    esac
    CPG_SMOKE_CONTAINER="${container:-}" python3 -B "$smoke_script" "$bench_dir"
    exit
fi

if [[ $mode == --native ]]; then
    env -u PGSERVICE -u PGSERVICEFILE -u PGHOSTADDR -u PGSSLMODE -u PGSSLROOTCERT \
        -u PGSSLCERT -u PGSSLKEY -u PGCHANNELBINDING -u PGPASSFILE -u PGOPTIONS \
        OPENSSL_CONF="$test_fixture/openssl-pqc.cnf" PGPASSWORD="$CPG_PASSWORD" \
        createdb -w -h "$CPG_HOST" -p "$CPG_PORT" -U "$CPG_USER" \
        --maintenance-db="$CPG_DATABASE" "$CPG_MTLS_DATABASE"
else
    docker exec --user postgres "$container" sh -eu -c '
        OPENSSL_CONF="$PGDATA/cpg-tls/openssl-pqc.cnf" PGPASSWORD="$POSTGRES_PASSWORD" \
            exec createdb -w -h "$1" -U "$POSTGRES_USER" --maintenance-db="$2" "$3"
    ' sh "$CPG_HOST" "$CPG_DATABASE" "$CPG_MTLS_DATABASE"
fi

# 串行运行本地无缓冲 TLS 与 PostgreSQL 19 真库 ignored 矩阵（堆分配契约由 --release 单独校验）。
cargo test --locked --all-features --lib --test live_pg19 --test live_mtls --test transport_and_tls -- --ignored --test-threads=1
