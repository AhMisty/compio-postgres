#!/usr/bin/env bash
# 在专用 Ubuntu 测试机或一次性 Linux CI 环境中安装对应角色的 PostgreSQL 19 软件包。
set -euo pipefail

if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    echo '用法：bash bench-compare/install-postgres.sh client|server'
    exit 0
fi
if (($# != 1)); then
    echo '用法：bash bench-compare/install-postgres.sh client|server' >&2
    exit 2
fi
case $1 in
    client) packages=(postgresql-client-19) ;;
    server) packages=(postgresql-19) ;;
    *) echo '用法：bash bench-compare/install-postgres.sh client|server' >&2; exit 2 ;;
esac
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
libpq_version() {
    (apt-cache madison libpq-dev 2>/dev/null || true) | awk '$3 ~ /^([0-9]+:)?19[.]/ && !found { print $3; found=1 }'
}
if [[ -z $(apt-cache show postgresql-19 2>/dev/null) || -z $(libpq_version) ]]; then
    apt-get install -y -qq --no-install-recommends ca-certificates curl postgresql-common
    /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
fi
if [[ $1 == client ]]; then
    selected=$(libpq_version)
    [[ -n $selected ]] || { echo '软件源缺少 libpq 19 开发包' >&2; exit 1; }
    packages+=("libpq-dev=$selected")
fi
apt-get install -y -qq --no-install-recommends "${packages[@]}"
