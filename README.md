# compio-postgres

面向 `compio`（Linux `io_uring`、Windows IOCP、macOS kqueue）单线程 worker 模型的 PostgreSQL 19 异步客户端（线协议 3.2）。

## 连接与查询

在使用连接的 Compio runtime 上建连。短查询可以直接复用连接和预备语句，
独占事务可以向同一 worker 的 `LocalPool` 租借热连接。
对一组相互独立的查询，可通过 `pipeline_window` 显式设置在途深度与同步边界。

连接请求 Wire 3.2，要求服务端报告 PostgreSQL 19 或更高主版本。
TCP 和 Unix 域套接字支持 SCRAM 认证；TLS 连接还支持通道绑定和 OAuth bearer token。
Rust 工具链最低版本见 [Cargo 清单](Cargo.toml)。

## Cargo 特性

默认启用 `["tls", "service"]`。

| 特性 | 默认 | 说明 |
| --- | --- | --- |
| `tls` | 是 | 使用 `rustls` + `aws-lc-rs` 提供跨平台无缓冲 TLS 1.3，`TlsConfig::from_ca_*` 使用纯后量子密钥交换策略 `PostQuantumKem`（`MLKEM1024`/`MLKEM768` + 256 位 AEAD）并支持纯 `ML-DSA` 策略 |
| `tls-custom` | 随 `tls` | 引入无默认后端的 `rustls`，由调用方显式注入自定义 `CryptoProvider` |
| `service` | 是 | 启用 `LocalPool`、`BatchDispatcher` 与 `BatchRing` |
| `postgres-types` | 否 | 桥接 `postgres-types` 生态 `ToSql` / `FromSql` 与 PG 19 `oid8`/`regdatabase` 离线查找 |
| `uuid` | 否 | 启用 `uuid::Uuid` 直接编解码与参数转换 |
| `jiff` | 否 | 启用 `jiff` 1.x 日期时间类型（`civil::Date`、`civil::Time`、`civil::DateTime`、`Timestamp`） |
| `serde_json` | 否 | 启用零 DOM `Json<T>` / `Jsonb<T>` 与 `serde_json::Value` |
| `diagnostics` | 否 | 启用当前线程轻量诊断计数快照 `diagnostics::snapshot()` |

## 快速开始

在 `Cargo.toml` 中添加依赖：

```toml
[dependencies]
compio = { version = "0.19", default-features = false, features = ["net"] }
compio-postgres = "0.3"
```

以下示例从 `PGPASSWORD` 读取本地数据库密码，查询 `users(id, name)` 表。连接与事务可调用同一个查询函数。

```rust,no_run
use std::net::SocketAddr;

use compio_postgres::{
    AuthenticationPolicy, Connection, ConnectionOptions, Error, Executor, PreparedStatement,
    TcpConfig, TcpOptions, types::Parameter,
};

async fn fetch_user_name(
    db: &mut impl Executor,
    stmt: &PreparedStatement,
    id: i64,
) -> Result<Option<String>, Error> {
    db.query_opt(stmt, &[Parameter::from(id)]).await
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = compio::runtime::Runtime::new()?;
    runtime.block_on(async {
        let addr: SocketAddr = "127.0.0.1:5432".parse()?;
        let config = TcpConfig::new(
            addr,
            "postgres",
            "app",
            AuthenticationPolicy::scram_sha256(std::env::var("PGPASSWORD")?),
            TcpOptions::low_latency(),
            ConnectionOptions::internet_service(),
        );

        let mut conn = Connection::connect_tcp(config).await?;
        let stmt = conn.prepare("SELECT name FROM users WHERE id = $1::int8").await?;
        let _user = fetch_user_name(&mut conn, &stmt, 42).await?;

        let mut tx = conn.begin().await?;
        let _in_tx = fetch_user_name(&mut tx, &stmt, 42).await?;
        tx.commit().await?;

        conn.close_statement(&stmt).await?;
        conn.close().await?;
        Ok(())
    })
}
```

## 文档导航

- [使用指南](docs/guide.md)：连接配置、认证、共享 `Executor`、事务、流水线、游标、`COPY`、异步通知与底层 `protocol` 原语（配套示例：[examples/basic.rs](examples/basic.rs)）。
- [服务层组件指南](docs/service.md)：`LocalPool`、`BatchDispatcher` 与 `BatchRing` 的选型边界、背压模型与可替换契约（配套示例：[examples/service.rs](examples/service.rs)）。
- [性能架构与调优指南](docs/performance.md)：worker-per-core 部署、Linux `io_uring` 多发射接收、发送合并、内存复用与基准入口。
- [跨客户端对照基准](https://github.com/AhMisty/compio-postgres/tree/main/bench-compare)：双机私网与同机 Unix 域套接字部署、按工作负载对照和统计方法（双赛道全量实测汇总、图表与全链路归因分析见[实测结果归档](https://github.com/AhMisty/compio-postgres/blob/main/bench-compare/results/README.md)）。
- [测试与验证指南](docs/testing.md)：离线测试、稳态堆分配契约、本地 TLS 夹具与 PostgreSQL 19 真库验证。
- [更新日志](CHANGELOG.md)：各版本契约演进与变更说明。

## 许可协议

本项目以 MIT 协议分发，详见 [LICENSE](LICENSE)。
