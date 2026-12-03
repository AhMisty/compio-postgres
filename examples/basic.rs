//! 基础示例：展示统一 `Connection`、共享 `Executor`（连接与事务复用）、流水线与 `COPY` 完整流程。
//!
//! 运行方式（需设置 `CPG_HOST`、`CPG_PORT`、`CPG_USER`、`CPG_DATABASE`、`CPG_PASSWORD`；
//! TLS 模式还需 `CPG_TLS_CA_PEM`、`CPG_TLS_SERVER_NAME`，Unix 模式需 `CPG_UNIX_PATH`；
//! 可选传输模式：`tcp`、`tls`、`unix`、`tcp_readiness`、`tls_readiness`、`unix_readiness`）：
//!
//! ```sh
//! cargo run --locked --example basic -- tcp
//! ```

#[path = "support/mod.rs"]
mod support;

use std::{
    env,
    io::{self, Write},
    num::NonZeroUsize,
};

use compio_postgres::{
    Connection, CopyInLimits, ExecutionScheduling, Executor, PipelineItemOutcome, PipelineOptions,
    PipelineRequest, TcpOptions, WireLimits, WireTransport, types::Parameter,
};
use support::{AppResult, TransportKind};

/// 同一套业务函数通过 `impl Executor` 同时支持连接与事务，零动态分发开销。
async fn query_sum(db: &mut impl Executor, a: i32, b: i32) -> Result<i32, compio_postgres::Error> {
    let stmt = db.prepare("SELECT $1::int4 + $2::int4").await?;
    let sum: i32 = db
        .query_one(&stmt, &[Parameter::from(a), Parameter::from(b)])
        .await?;
    db.close_statement(&stmt).await?;
    Ok(sum)
}

async fn run_demo<T: WireTransport>(mut conn: Connection<T>) -> AppResult {
    writeln!(
        io::stdout().lock(),
        "已连接 PostgreSQL {}（Wire 3.2，PID {}）",
        conn.server_info().server_version(),
        conn.server_info().backend_pid
    )?;

    // 1. 直接在连接上复用共享 Executor 函数。
    let direct_sum = query_sum(&mut conn, 19, 23).await?;
    writeln!(io::stdout().lock(), "连接直查结果：19 + 23 = {direct_sum}")?;

    // 2. 开启显式事务并复用同一个 Executor 函数，同时展示 COPY 与流水线。
    let mut tx = conn.begin().await?;
    let tx_sum = query_sum(&mut tx, 100, 200).await?;
    writeln!(io::stdout().lock(), "事务内查询结果：100 + 200 = {tx_sum}")?;

    tx.simple_execute("CREATE TEMP TABLE cpg_demo (id int4 PRIMARY KEY, label text)")
        .await?;
    let copy_in = tx
        .copy_in("COPY cpg_demo FROM STDIN", CopyInLimits::standard())
        .await?;
    let copy_done = copy_in.finish_with(b"1\talpha\n2\tbeta\n").await?;
    writeln!(
        io::stdout().lock(),
        "COPY IN 导入完成：{} 行",
        copy_done.rows
    )?;

    let stmt_get = tx
        .prepare("SELECT label FROM cpg_demo WHERE id = $1::int4")
        .await?;
    let p1 = [Parameter::from(1_i32)];
    let p2 = [Parameter::from(2_i32)];
    let outcomes = tx
        .pipeline_collect(
            &[
                PipelineRequest::new(&stmt_get, &p1),
                PipelineRequest::new(&stmt_get, &p2),
            ],
            PipelineOptions::per_statement(
                NonZeroUsize::new(8).ok_or("无效并发度")?,
                ExecutionScheduling::Uninterrupted,
            ),
            4 * 1024,
        )
        .await?;
    {
        let mut stdout = io::stdout().lock();
        for item in outcomes {
            match item {
                PipelineItemOutcome::Success { rows, .. } => {
                    let row = rows.rows().next().ok_or("点查未返回记录")?;
                    writeln!(stdout, "流水线查询结果 {}", row.get::<&str>(0)?)?;
                }
                PipelineItemOutcome::DatabaseError(err) => return Err(err.into()),
                PipelineItemOutcome::Skipped => return Err("流水线查询已跳过".into()),
            }
        }
    }

    tx.close_statement(&stmt_get).await?;
    tx.commit().await?;
    conn.close().await?;
    Ok(())
}

fn main() -> AppResult {
    let mut args = env::args().skip(1);
    let first = args.next();
    if args.next().is_some() {
        return Err("仅接受最多一个传输模式参数（使用 --help 查看用法）".into());
    }
    if matches!(first.as_deref(), Some("-h" | "--help")) {
        writeln!(
            io::stdout().lock(),
            "用法：cargo run --locked --example basic -- [-h | --help | <传输模式>]\n\
             传输模式：tcp（默认）| tls | unix | tcp_readiness | tls_readiness | unix_readiness\n\
             环境变量：CPG_USER、CPG_DATABASE、CPG_PASSWORD；\
             TCP/TLS 模式额外读取 CPG_HOST、CPG_PORT（TLS 另需 CPG_TLS_CA_PEM、CPG_TLS_SERVER_NAME），Unix 模式读取 CPG_UNIX_PATH"
        )?;
        return Ok(());
    }
    let kind = TransportKind::parse(first.as_deref())?;
    let runtime = compio::runtime::Runtime::new()?;
    runtime.block_on(async move {
        match kind {
            TransportKind::Tcp => {
                let cfg =
                    support::load_tcp_config(WireLimits::standard(), TcpOptions::low_latency())?;
                run_demo(Connection::connect_tcp(cfg).await?).await
            }
            #[cfg(feature = "tls")]
            TransportKind::Tls => {
                let cfg =
                    support::load_tls_config(WireLimits::standard(), TcpOptions::low_latency())?;
                run_demo(Connection::connect_tls(cfg).await?).await
            }
            #[cfg(not(feature = "tls"))]
            TransportKind::Tls => Err("请启用 tls 特性后运行 tls 模式".into()),
            #[cfg(unix)]
            TransportKind::Unix => {
                let cfg = support::load_unix_config(
                    WireLimits::standard(),
                    compio_postgres::SendPolicy::BeforeBufferedRead,
                )?;
                run_demo(Connection::connect_unix(cfg).await?).await
            }
            #[cfg(unix)]
            TransportKind::UnixReadiness => {
                let cfg = support::load_unix_config(
                    WireLimits::standard(),
                    compio_postgres::SendPolicy::BeforeBufferedRead,
                )?;
                run_demo(Connection::connect_unix_readiness(cfg).await?).await
            }
            #[cfg(unix)]
            TransportKind::TcpReadiness => {
                let cfg =
                    support::load_tcp_config(WireLimits::standard(), TcpOptions::low_latency())?;
                run_demo(Connection::connect_tcp_readiness(cfg).await?).await
            }
            #[cfg(all(unix, feature = "tls"))]
            TransportKind::TlsReadiness => {
                let cfg =
                    support::load_tls_config(WireLimits::standard(), TcpOptions::low_latency())?;
                run_demo(Connection::connect_tls_readiness(cfg).await?).await
            }
            #[cfg(not(all(unix, feature = "tls")))]
            TransportKind::TlsReadiness => {
                Err("tls_readiness 模式仅支持 Unix 平台并需启用 tls 特性".into())
            }
            #[cfg(not(unix))]
            TransportKind::Unix | TransportKind::UnixReadiness | TransportKind::TcpReadiness => {
                Err("该传输模式仅支持 Unix 平台".into())
            }
        }
    })
}
