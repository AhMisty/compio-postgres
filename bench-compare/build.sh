#!/usr/bin/env bash
# 在客户端机生成普通与分配诊断两套 release 二进制。

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
if (($# == 1)) && [[ $1 == -h || $1 == --help ]]; then
    printf '%s\n' '用法：[BIN_DIR=<输出目录>] bash bench-compare/build.sh'
    printf '%s\n' '在客户端机生成 native 与 allocations 两套 release 对照基准二进制并签发 build-info.json。'
    exit 0
fi
if (($#)); then
    printf '%s\n' '用法：[BIN_DIR=<输出目录>] bash bench-compare/build.sh' >&2
    exit 2
fi
base=$(cd -- "$(dirname -- "$0")" && pwd)
out=${BIN_DIR:-"$base/bin"}
mkdir -p "$out"
out=$(cd -- "$out" && pwd)
cd "$base/.."
RUSTUP_TOOLCHAIN=$(python3 -c "import tomllib; print(tomllib.load(open('rust-toolchain.toml','rb'))['toolchain']['channel'])")
GOTOOLCHAIN=$(awk '$1 == "go" {print "go" $2}' "$base/go-pgx-client/go.mod")
# 使用仓库指定的 rustc，并在独立 Go 模块中解析构建，避免仓外 go.work 替换依赖。
export RUSTUP_TOOLCHAIN GOTOOLCHAIN GOWORK=off
RUSTC=$(rustup which --toolchain "$RUSTUP_TOOLCHAIN" rustc)
export RUSTC
cache_root=${CARGO_TARGET_DIR:-"$base/../target/bench-compare"}
source_id=$(python3 "$base/build_info.py" source)
# 源码归档可保留相同的文件时间戳，成品与中间编译文件均按实际源码内容隔离。
export CARGO_TARGET_DIR="$cache_root/$source_id"
export CARGO_BUILD_BUILD_DIR="$CARGO_TARGET_DIR"
inputs=$(python3 "$base/build_info.py" snapshot)
for mode in native allocations; do
    features=()
    if [[ $mode == allocations ]]; then features=(--features alloc-stats); fi
    mkdir -p "$out/$mode"
    for client in compio compio-sync compio-bridge zero-compio tokio sqlx diesel seaorm; do
        client_features=("${features[@]}")
        if [[ $client == diesel ]]; then client_features+=(--features libpq-copy); fi
        name="compare-$client"
        program=$(cargo build --locked --release --bin "$name" --message-format=json-render-diagnostics \
            "${client_features[@]}" --manifest-path "$base/$client-client/Cargo.toml" \
            | python3 "$base/build_info.py" cargo-executable "$name")
        install -m 755 -- "$program" "$out/$mode/$name"
        if [[ $client == zero-compio ]]; then
            tls_features=("${features[@]}" --features tls)
            tls_program=$(cargo build --locked --release --bin "$name" --message-format=json-render-diagnostics \
                "${tls_features[@]}" --manifest-path "$base/$client-client/Cargo.toml" \
                | python3 "$base/build_info.py" cargo-executable "$name")
            install -m 755 -- "$tls_program" "$out/$mode/${name}-tls"
        fi
    done
done
(cd "$base/go-pgx-client" && go build -mod=readonly -trimpath -buildvcs=false -o "$out/native/compare-pgx" .)
install -m 755 "$out/native/compare-pgx" "$out/allocations/compare-pgx"
for mode in native allocations; do
    python3 "$base/build_info.py" stamp "$out/$mode" "$mode" "$inputs"
done
