# 测试与验证指南

本文说明 `compio-postgres` 的离线契约测试、进程级稳态堆分配校验、
本地无缓冲 TLS 夹具测试以及真实 PostgreSQL 19 验证流程。

## 离线测试矩阵

无需安装 PostgreSQL 或 Docker，即可在任意平台运行全部单元测试与本地模拟对端集成测试。

### 全量构建、静态检查与文档校验

在源码仓库根目录运行以下命令。Rustup 从 `rust-toolchain.toml` 选择开发工具链；若 shell 设置了 `RUSTUP_TOOLCHAIN`，该环境变量优先。

发布包的 `Cargo.toml` 用 `rust-version` 声明可用编译器的版本下限，构建时使用调用方实际选择的工具链。
可运行以下命令核对编译器并完成格式、静态分析与文档校验：

```sh
rustc --version
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features --features service -- -D warnings
cargo clippy --locked --all-targets --no-default-features --features tls-custom -- -D warnings
cargo clippy --locked --all-targets --no-default-features --features diagnostics -- -D warnings
cargo rustdoc --locked --lib -- -D warnings
cargo rustdoc --locked --all-features --lib -- -D warnings
cargo rustdoc --locked --no-default-features --lib -- -D warnings
cargo rustdoc --locked --no-default-features --features service --lib -- -D warnings
cargo rustdoc --locked --no-default-features --features tls-custom --lib -- -D warnings
cargo rustdoc --locked --no-default-features --features diagnostics --lib -- -D warnings
```

使用 Python 3 可枚举 Cargo 清单声明的全部特性组合（附加 `--with-rustdoc` 时同步执行文档构建检查），同一组有效特性仅运行一次；需要并行验证时可按分片运行：

```sh
python3 -B scripts/check-features.py --with-rustdoc
python3 -B scripts/check-features.py --with-rustdoc --shards 4 --shard 0
```

### 运行离线测试与基准契约自检

```sh
cargo test --locked
cargo test --locked --all-features
cargo test --locked --no-default-features
cargo test --locked --no-default-features --features service
cargo test --locked --no-default-features --features tls-custom
cargo test --locked --no-default-features --features diagnostics
cargo bench --locked --bench workload -- --self-check
cargo bench --locked --bench workload -- --help
cargo run --locked --example basic -- --help
cargo run --locked --example service -- --help
```

在锁定内存上限较低的 Linux 容器或云主机上并行跑大量 `io_uring` 测试可能触发 `ENOMEM`，可先调高锁定内存上限或串行运行测试：

```sh
ulimit -l
RUST_TEST_THREADS=1 cargo test --locked --all-features
```

离线测试二进制按职责划分为以下模块：

- `tests/protocol_and_types.rs`：线协议 3.2 帧的编码与解析，以及标量、数组、记录、时间等类型的编解码边界。
- `tests/query_and_tx.rs`：
  启动版本与降级拦截、SCRAM（含 SASLprep）、共享 `Executor`、
  解码错误不毒化、`Portal`、`Listener`、`CancelHandle` 与跨 runtime 隔离。
- `tests/pipeline_and_copy.rs`：
  双环流水线背压与 `StopAdmission`、`SyncMode::Group` 严格单组与 `SyncMode::GroupStream` 连续多组、
  `COPY IN/OUT` 及流式回调展开保护。
- `tests/transport_and_tls.rs`：
  跨平台套接字选项、TLS 证书与自定义 `CryptoProvider`、TLS 上的 `OAUTHBEARER` 握手与错误挑战，以及 Unix 域套接字完成式驱动。
- `tests/service.rs`：`LocalPool`、`BatchDispatcher`（Slab FIFO 取消、背压与重入安全）与 `BatchRing`。

## 进程级稳态堆分配契约

`tests/alloc_contracts.rs` 安装独立的零依赖 `#[global_allocator]` 原子计数器，
用于校验预热后的热路径零堆分配与零缓冲重分配，必须以单线程串行方式运行：

```sh
cargo test --locked --release --all-features --test alloc_contracts -- --ignored --test-threads=1
```

## 本地无缓冲 TLS 夹具测试

无需启动数据库，仅用本地 OpenSSL（需支持 `ML-DSA` / `ML-KEM` 的 OpenSSL 3.5+）生成临时纯后量子 `ML-DSA-87` CA 与服务端证书
（以及用于拒绝边界与混合过渡验证的辅助夹具），自动导出 `CPG_TLS_SERVER_NAME`、`CPG_TLS_CA_PEM`、`CPG_TLS_SERVER_CERT_PEM`、
`CPG_TLS_SERVER_KEY_PEM`、`CPG_TLS_PQC_*` 与 `CPG_TLS_LEGACY_*`。

该模式验证跨平台无缓冲 TLS 1.3 的纯后量子 `MLKEM1024` + `ML-DSA-87` 握手、纯经典曲线与传统证书拒绝边界、
`HybridPostQuantum` 过渡通道绑定、`SSLRequest`、直连 ALPN 校验及断连关闭安全。

Windows CI 使用此模式验证本地无缓冲 TLS 与证书夹具：

```sh
bash scripts/test-postgres.sh --tls-only
```

## 真实 PostgreSQL 19 集成测试

Docker 测试夹具及本地基准工具共用 [PostgreSQL 镜像标签](../scripts/postgres-image.txt)。CI 在需要离线启动该镜像的检查前预先拉取。

`tests/live_pg19.rs` 覆盖 TCP、纯后量子密钥交换 TLS 1.3（`MLKEM1024` + `SCRAM-SHA-256-PLUS` 通道绑定）、Unix 域套接字、
PG 19 扩展类型、事务保存点、单往返 `PreparedTransaction`、双环流水线、游标、`COPY`、`LISTEN/NOTIFY`、`CancelHandle`
以及服务层组件（含 `BatchRing::drive_streaming`），
所有用例统一受 30 秒总超时保护。

Docker 和原生夹具另建专用数据库，配置 `ssl_groups = 'MLKEM1024:MLKEM768'` 并为夹具用户签发客户端证书。
`tests/live_mtls.rs` 检查无客户端证书时数据库拒绝连接，分别用 PEM 和 DER 身份完成
纯 `MLKEM1024` 密钥交换下的客户端证书与 `SCRAM-SHA-256-PLUS` 联合认证，再从 `pg_stat_ssl` 核实当前后端收到的证书。

### 方式一：使用 Docker 自动拉起 PostgreSQL 19

需要 Bash、OpenSSL 和本机 Docker Engine，Windows 可使用 Git Bash。TCP 与 TLS 用例通过发布的回环端口访问容器。

在 Unix 宿主运行完整矩阵时，测试还会通过共享目录连接容器创建的 Unix 域套接字，因此宿主必须能直接连接该套接字。
macOS Docker Desktop 的容器位于独立的 Linux 虚拟机中，TCP 和 TLS 可通过端口转发访问；要从 macOS 宿主验证包括 Unix 域套接字在内的整套用例，请使用下节的原生 PostgreSQL 夹具。

```sh
bash scripts/test-postgres.sh
```

### 方式二：使用本机已安装的 PostgreSQL 19

macOS 可使用 Homebrew 的 OpenSSL 3 与 PostgreSQL 19，并将原生工具加入当前 shell 的搜索路径。

```sh
brew install openssl@3 postgresql@19
export PATH="$(brew --prefix openssl@3)/bin:$(brew --prefix postgresql@19)/bin:$PATH"
```

确保 PostgreSQL 19 的 `initdb`、`pg_ctl`、`postgres` 和 `createdb` 位于 `PATH` 中
（Ubuntu PGDG 安装包若位于 `/usr/lib/postgresql/19/bin` 会自动识别；在 Linux 下以 `root` 执行时自动委托 `postgres` 系统账户运行数据库实例），
指定一个空闲端口启动临时隔离实例（测试结束后自动回收数据目录；macOS 上建议配合 `TMPDIR=/tmp` 避免临时路径逼近 104 字节 Unix 套接字长度上限）：

```sh
TMPDIR=/tmp bash scripts/test-postgres.sh --native 15432
```

### 方式三：对接外部已运行的 PostgreSQL 19

手动设置下列环境变量后再执行真库集成测试：

| 环境变量 | 适用范围 | 说明 |
| --- | --- | --- |
| `CPG_HOST` | TCP / TLS | 数据库主机地址（例如 `127.0.0.1`） |
| `CPG_PORT` | TCP / TLS | 数据库监听端口（例如 `5432`） |
| `CPG_USER` | 全部 | 数据库用户名 |
| `CPG_DATABASE` | 全部 | 目标数据库名 |
| `CPG_PASSWORD` | 全部 | SCRAM 密码 |
| `CPG_UNIX_PATH` | Unix | Unix 域套接字完整路径 |
| `CPG_TLS_SERVER_NAME` | TLS | 证书校验所用服务端主机名（SNI） |
| `CPG_TLS_CA_PEM` | TLS | 受信任 CA 证书 PEM 文件路径 |

环境变量就绪后运行：

```sh
cargo test --locked --all-features --test live_pg19 -- --ignored --test-threads=1
```

另行验证客户端身份时，设置 `CPG_MTLS_DATABASE` 指向测试专用数据库，并将 `CPG_TLS_CLIENT_CERT_PEM` 与 `CPG_TLS_CLIENT_KEY_PEM` 指向客户端证书链与私钥。

服务端须信任客户端 CA，并对该数据库和登录用户使用优先匹配的 `hostssl` 规则，认证方法为 `scram-sha-256 clientcert=verify-full`，
且证书身份与 `CPG_USER` 匹配。普通真库测试只需上表中的变量。

```sh
cargo test --locked --all-features --test live_mtls -- --ignored --test-threads=1
```

## 对照基准客户端与矩阵工具校验

在包含 `bench-compare/` 目录的完整源码仓库中，可离线校验 8 个 Rust 对照客户端、Go 对照客户端以及 Python 矩阵编排、报告与图表测试。

完整运行图表渲染测试需先按 `bench-compare/requirements-charts.txt` 安装 `Pillow`（否则该子集自动跳过）；
Linux 环境安装 `libpq` 开发包后可额外校验 `compare-diesel` 的 `libpq-copy` 特性：

```sh
cargo fmt --manifest-path bench-compare/Cargo.toml --all -- --check
cargo clippy --manifest-path bench-compare/Cargo.toml --workspace --locked --all-targets -- -D warnings
cargo clippy --manifest-path bench-compare/Cargo.toml --workspace --locked --all-targets --features alloc-stats -- -D warnings
cargo clippy --manifest-path bench-compare/Cargo.toml -p compare-zero-compio --locked --all-targets --features tls -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path bench-compare/Cargo.toml --workspace --locked --no-deps
cargo test --manifest-path bench-compare/Cargo.toml --workspace --locked
cargo test --manifest-path bench-compare/Cargo.toml --workspace --locked --features alloc-stats
cargo test --manifest-path bench-compare/Cargo.toml -p compare-zero-compio --locked --features tls
python3 -B -m unittest discover -s bench-compare
DRY_RUN=1 bash bench-compare/run-all.sh
ALLOC_TIMESERIES=1 DRY_RUN=1 bash bench-compare/run-all.sh
CPG_UNIX_PATH=/var/run/postgresql/.s.PGSQL.55432 DRY_RUN=1 bash bench-compare/run-all.sh
```

在安装 `libpq` 开发包的 Linux 环境上额外校验同步 Diesel `COPY` 特性，以及在具备本机 Docker 的环境上启用 PG 19 监控容器测试：

```sh
cargo clippy --manifest-path bench-compare/Cargo.toml -p compare-diesel --locked --all-targets --all-features -- -D warnings
cargo test --manifest-path bench-compare/Cargo.toml -p compare-diesel --locked --all-features
CPG_TEST_DB_POSTGRES=1 python3 -B -m unittest discover -s bench-compare -p test_db_postgres.py
```

在已安装 PostgreSQL 19 的 Linux 主机上，也可直接运行相同的原生采样契约测试（以普通用户或 `root` 执行均可；以 `root` 执行时自动委托 `postgres` 系统账户启动临时实例）。
确保该版本的 `postgres`、`initdb`、`pg_ctl` 和 `psql` 可用（或已安装于 `/usr/lib/postgresql/19/bin`）。
测试在临时私有目录内创建 Unix 套接字和数据目录，结束时停止实例并回收目录。

```sh
CPG_TEST_DB_POSTGRES=native python3 -B -m unittest discover -s bench-compare -p test_db_postgres.py
```

校验 Go 对照客户端（读取 `go.mod` 声明的工具链版本以与 CI 保持一致）：

```sh
(
    set -euo pipefail
    cd bench-compare/go-pgx-client
    export GOTOOLCHAIN="$(awk '$1 == "go" {print "go" $2}' go.mod)"
    export GOWORK=off
    test -z "$(gofmt -l .)"
    go vet -mod=readonly ./...
    go test -mod=readonly ./...
)
```

在已构建 `bench-compare/bin/native` 与 `bench-compare/bin/allocations` 的环境中，也可通过临时 PostgreSQL 19 夹具对全部对照客户端执行端到端功能冒烟测试：

```sh
bash scripts/test-postgres.sh --bench-clients bench-compare/bin/native
bash scripts/test-postgres.sh --bench-clients bench-compare/bin/allocations
```

## 发布包自检

列出发布文件，并构建解包后的 crate；对已核实的未提交改动进行预检时使用 `--allow-dirty`：

```sh
cargo package --locked --list
cargo package --locked
cargo package --locked --allow-dirty
```
