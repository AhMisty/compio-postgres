# 专机部署前只读核对端点、已保存的凭据配置和数据库访问范围。

private_ipv4() {
    local part
    local -a octets
    [[ $1 =~ ^([0-9]+\.){3}[0-9]+$ ]] || return 1
    IFS=. read -ra octets <<<"$1"
    ((${#octets[@]} == 4)) || return 1
    for part in "${octets[@]}"; do
        [[ $part =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((part <= 255)) || return 1
    done
    ((octets[0] == 10 || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
      (octets[0] == 192 && octets[1] == 168)))
}

check_endpoint() {
    local host=$1 port=$2
    if ! private_ipv4 "$host" || [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]] || ((port > 65535)); then
        echo '数据库端点须使用内网 IPv4 地址和 1 至 65535 的端口。' >&2
        return 1
    fi
}

check_cpu_list() {
    local cpus=$1
    if [[ ! $cpus =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]]; then
        echo 'DB_CPUS 须为非空数字核心列表（如 0-29 或 0,2-15），不得包含空白或控制字符。' >&2
        return 1
    fi
}

check_sync_commit() {
    case $1 in
        on|off|local|remote_write|remote_apply) return 0 ;;
        *)
            echo 'SYNC_COMMIT 须为 on、off、local、remote_write 或 remote_apply。' >&2
            return 1
            ;;
    esac
}

check_unix_local() {
    if [[ $1 != 0 && $1 != 1 ]]; then
        echo 'ENABLE_UNIX_LOCAL 须为 0 或 1。' >&2
        return 1
    fi
}

check_ntp_server() {
    local server=$1
    [[ -n $server ]] || return 0
    if (( ${#server} > 253 )) || [[ ! $server =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$ ]]; then
        echo 'NTP_SERVER 须为合法的 IPv4 地址或 DNS 主机名，不得包含空白或控制字符。' >&2
        return 1
    fi
}

check_saved_env() {
    local file=$1 host=$2 port=$3 role=$4
    local CPG_HOST= CPG_PORT= CPG_DATABASE= CPG_MTLS_DATABASE= CPG_USER= CPG_PASSWORD= CLIENT_CPUS=
    local CPG_TLS_SERVER_NAME= CPG_TLS_CA_PEM= CPG_TLS_CLIENT_CERT_PEM= CPG_TLS_CLIENT_KEY_PEM=
    [[ -e $file || -L $file ]] || return 0
    if [[ ! -f $file || -L $file || ! -O $file ]] || [[ $(stat -c '%a' -- "$file") != 600 ]]; then
        echo '已有连接配置须是部署账号拥有的普通文件，权限为 600。请核实来源和权限后重试。' >&2
        return 1
    fi
    if ! source "$file" >/dev/null 2>&1 ||
        [[ $CPG_HOST != "$host" || $CPG_PORT != "$port" || $CPG_DATABASE != postgres || $CPG_USER != cpg ]]; then
        echo '已有连接配置与本次部署不一致或不可读取。请核实原端点并按基准指南的专机迁移步骤处理。' >&2
        return 1
    fi
    if [[ $role == database ]]; then
        if [[ -z $CPG_PASSWORD ]]; then
            echo '已有数据库配置缺少角色凭据，请从受保护的备份恢复后再部署。' >&2
            return 1
        fi
        password=$CPG_PASSWORD
    fi
}

certificate_matches_key() {
    local certificate_key private_key_public
    certificate_key=$(openssl x509 -in "$1" -pubkey -noout 2>/dev/null) &&
        private_key_public=$(openssl pkey -in "$2" -passin pass: -pubout 2>/dev/null) &&
        [[ -n $certificate_key && $certificate_key == "$private_key_public" ]]
}

check_database_state() {
    local file=$1 conf=$2 hba=$3 tls=$4 exported_ca=$5 host=$6 port=$7 cidr=$8 enabled=$9 name=${10}
    local saved=no
    if [[ -f $file ]]; then saved=yes; fi
    if [[ $cidr != */32 ]] || ! private_ipv4 "${cidr%/32}"; then
        echo 'CLIENT_CIDR 须为单台客户端的内网 IPv4 /32。' >&2
        return 1
    fi
    if [[ $enabled != 0 && $enabled != 1 ]]; then
        echo 'ENABLE_TLS 须为 0 或 1。' >&2
        return 1
    fi
    if [[ $enabled == 1 && ( ${#name} -gt 253 || ! $name =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$ ) ]]; then
        echo 'TLS_SERVER_NAME 须为不带通配符的 DNS 主机名。' >&2
        return 1
    fi
    if [[ -e $conf ]] && { [[ ! -f $file ]] || ! grep -Fxq "listen_addresses = '$host'" "$conf" ||
        ! grep -Fxq "port = $port" "$conf"; }; then
        echo '数据库服务配置与已保存的端点不一致。请恢复匹配的 db.env，或按基准指南迁移。' >&2
        return 1
    fi
    if [[ -f $hba ]] && ! awk -v addr="$cidr" -v tls="$enabled" -v saved="$saved" '
        $1 ~ /^host(ssl|nossl)?$/ && $2 == "postgres" && $3 == "cpg" {
            if (saved != "yes" || $1 == "host" || $4 != addr || $5 != "scram-sha-256" ||
                ($1 == "hostssl" && tls != "1")) exit 1
        }
        $1 ~ /^host(ssl|nossl)?$/ && $2 == "cpg_mtls" {
            if (saved != "yes" || tls != "1" || $4 != addr) exit 1
            if ($1 == "hostssl") {
                if ($3 != "cpg" || $5 != "scram-sha-256" || $6 != "clientcert=verify-full") exit 1
            } else if ($1 != "host" || $3 != "all" || $5 != "reject") {
                exit 1
            }
        }' "$hba"; then
        echo '数据库已存在其他基准接入授权或缺少配套凭据。请先核对并撤销原客户端的专用 HBA 条目。' >&2
        return 1
    fi
    if [[ ! -e $tls && ! -e $exported_ca ]]; then
        if [[ ! -f $conf ]] || ! grep -Fxq 'ssl = on' "$conf"; then return 0; fi
    fi
    local exported_dir client_crt client_key
    exported_dir=$(dirname -- "$exported_ca")
    client_crt=$exported_dir/client.crt
    client_key=$exported_dir/client.key
    if [[ $enabled != 1 || ! -f $file || ! -s $tls/ca.crt || ! -s $tls/ca.key ||
          ! -s $tls/server.crt || ! -s $tls/server.key ]] ||
        ! openssl verify -CAfile "$tls/ca.crt" -purpose sslserver -verify_hostname "$name" "$tls/server.crt" >/dev/null 2>&1 ||
        ! openssl verify -CAfile "$tls/ca.crt" -purpose sslserver -verify_ip "$host" "$tls/server.crt" >/dev/null 2>&1 ||
        ! certificate_matches_key "$tls/server.crt" "$tls/server.key" ||
        ! certificate_matches_key "$tls/ca.crt" "$tls/ca.key" ||
        { [[ -e $exported_ca ]] && ! cmp -s "$tls/ca.crt" "$exported_ca"; } ||
        { [[ -e $client_crt || -e $client_key ]] && {
            [[ ! -s $client_crt || ! -s $client_key ]] ||
            ! openssl verify -CAfile "$tls/ca.crt" -purpose sslclient "$client_crt" >/dev/null 2>&1 ||
            ! certificate_matches_key "$client_crt" "$client_key";
        }; }; then
        echo '无法复用已有 TLS 配置。请核对启用策略、证书有效期、服务端名称和地址、配套密钥及导出 CA，再按基准指南恢复或轮换。' >&2
        return 1
    fi
}
