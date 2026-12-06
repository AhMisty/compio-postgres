//! 面向 PostgreSQL 19 / Compio 的核心负载基准工具（支持 `--self-check` 离线 CSV 契约验证）。
//!
//! 连接参数通过环境变量 `CPG_HOST`、`CPG_PORT`、`CPG_USER`、`CPG_DATABASE`、`CPG_PASSWORD`、
//! `CPG_UNIX_PATH`、`CPG_TLS_CA_PEM`、`CPG_TLS_SERVER_NAME` 配置。
//!
//! 离线自检与真库标量查询示例：
//!
//! ```sh
//! cargo bench --locked --bench workload -- --self-check
//! cargo bench --locked --bench workload -- tcp scalar
//! ```

#![forbid(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::missing_asserts_for_indexing,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_in_result,
    clippy::dbg_macro,
    clippy::exit,
    clippy::mem_forget,
    clippy::empty_drop,
    clippy::infinite_loop,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

#[path = "../examples/support/mod.rs"]
mod support;

use std::{
    cell::{Cell, RefCell},
    env,
    io::{self, Write},
    num::NonZeroUsize,
    process::ExitCode,
    time::{Duration, Instant},
};

#[cfg(unix)]
use compio_postgres::UnixOptions;
use compio_postgres::{
    Connection, CopyInLimits, CopyOutLimits, Error, ExecutionScheduling, Executor, PipelineControl,
    PipelineMemberEvent, PipelineOptions, PipelineSupply, PreparedStatement, SyncMode, TcpConfig,
    TcpOptions, WireLimits, WireTransport, types::Parameter,
};
use support::{AppResult, ENV_VARS_HELP, TransportKind, build_runtime, report_error};

fn load_tcp_config(wire: WireLimits, tcp: TcpOptions) -> AppResult<TcpConfig> {
    let mut cfg = support::load_tcp_config(tcp)?;
    cfg.options.wire_limits = wire;
    Ok(cfg)
}

#[cfg(feature = "tls")]
fn load_tls_config(
    wire: WireLimits,
    tcp: TcpOptions,
) -> AppResult<compio_postgres::TlsConnectConfig> {
    let mut cfg = support::load_tls_config(tcp)?;
    cfg.options.wire_limits = wire;
    Ok(cfg)
}

#[cfg(unix)]
fn load_unix_config(wire: WireLimits, unix: UnixOptions) -> AppResult<compio_postgres::UnixConfig> {
    let mut cfg = support::load_unix_config(unix)?;
    cfg.options.wire_limits = wire;
    Ok(cfg)
}

/// 基准输出 CSV 固定表头。
const CSV_HEADER: &str = "workload,transport,operations,ops_per_sec,latency_unit,latency_samples,p50_us,p99_us,p999_us,max_us";

/// 预热轮次，确保连接收发缓冲、服务端计划缓存与 CPU 频率进入稳态后再计时。
const WARMUP_OPS: usize = 200;
const SCALAR_OPS: usize = 4_000;
const TX_PIPELINE_OPS: usize = 2_000;
const PIPELINE_ROUNDS: usize = 500;
const PIPELINE_BATCH: usize = 32;
const COPY_IN_ROUNDS: usize = 128;
const COPY_OUT_ROUNDS: usize = 128;
const SCALAR_SAMPLE_STRIDE: u64 = 4;
// 与 PIPELINE_BATCH(32) 及合并批大小 coalesce_target(8) 互质，避免同相锁定仅采样每批第 0 槽。
const SAMPLE_STRIDE: u64 = 17;

/// 分位统计摘要（仅当满足 `N × (1 - p) >= 1` 可分辨条件时输出对应分位，否则记 `None` 避免误导外推）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LatencySummary {
    samples: usize,
    p50: Option<u64>,
    p99: Option<u64>,
    p999: Option<u64>,
    max: Option<u64>,
}

/// 零非采样时钟与零非采样借用开销的固定步长延迟采样器。
///
/// 步长计数器置于独立的 `Cell<u64>` 中，未命中的请求既不调用 `Instant::now()` 也不触发 `RefCell::borrow_mut()`。
struct LatencySampler {
    stride: u64,
    counter: Cell<u64>,
    samples_us: RefCell<Vec<u64>>,
}

impl LatencySampler {
    fn new(stride: u64, reserve: usize) -> Self {
        Self {
            stride: stride.max(1),
            counter: Cell::new(0),
            samples_us: RefCell::new(Vec::with_capacity(reserve)),
        }
    }

    #[inline]
    fn maybe_start(&self) -> Option<Instant> {
        let idx = self.counter.get();
        self.counter.set(idx.saturating_add(1));
        if idx.is_multiple_of(self.stride) {
            Some(Instant::now())
        } else {
            None
        }
    }

    #[inline]
    fn finish(&self, started: Option<Instant>) {
        if let Some(t0) = started {
            let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.samples_us.borrow_mut().push(us);
        }
    }

    fn sample_count(&self) -> usize {
        self.samples_us.borrow().len()
    }

    fn summary(&self) -> LatencySummary {
        let mut samples = self.samples_us.borrow_mut();
        if samples.is_empty() {
            return LatencySummary {
                samples: 0,
                p50: None,
                p99: None,
                p999: None,
                max: None,
            };
        }
        samples.sort_unstable();
        let len = samples.len();
        let at = |pct_num: usize, pct_den: usize| -> Option<u64> {
            let tail = pct_den.saturating_sub(pct_num);
            if len.saturating_mul(tail) < pct_den {
                return None;
            }
            let rank = len.saturating_mul(pct_num).div_ceil(pct_den);
            let idx = rank.saturating_sub(1).min(len.saturating_sub(1));
            samples.get(idx).copied()
        };
        LatencySummary {
            samples: len,
            p50: at(50, 100),
            p99: at(99, 100),
            p999: at(999, 1000),
            max: samples.last().copied(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Scalar,
    TxPipeline,
    Pipeline,
    PipelineGroup,
    CopyIn,
    CopyOut,
    #[cfg(feature = "service")]
    Pool,
    #[cfg(feature = "service")]
    Dispatcher,
    #[cfg(feature = "service")]
    BatchRing,
}

enum ModeParseError {
    Usage(String),
    #[cfg(not(feature = "service"))]
    Feature(&'static str),
}

impl Mode {
    fn parse(arg: Option<&str>) -> Result<Self, ModeParseError> {
        match arg {
            None | Some("scalar") => Ok(Self::Scalar),
            Some("tx_pipeline") => Ok(Self::TxPipeline),
            Some("pipeline") => Ok(Self::Pipeline),
            Some("pipeline_group") => Ok(Self::PipelineGroup),
            Some("copy_in") => Ok(Self::CopyIn),
            Some("copy_out") => Ok(Self::CopyOut),
            #[cfg(feature = "service")]
            Some("pool") => Ok(Self::Pool),
            #[cfg(feature = "service")]
            Some("dispatcher") => Ok(Self::Dispatcher),
            #[cfg(feature = "service")]
            Some("batch_ring") => Ok(Self::BatchRing),
            #[cfg(not(feature = "service"))]
            Some("pool" | "dispatcher" | "batch_ring") => Err(ModeParseError::Feature(
                "运行服务层基准模式需要启用 service 特性（--features service）",
            )),
            Some(other) => Err(ModeParseError::Usage(format!(
                "未知基准模式 {other:?}，可选值为 scalar、tx_pipeline、pipeline、pipeline_group、copy_in、copy_out、pool、dispatcher、batch_ring"
            ))),
        }
    }
}

fn fmt_opt_us(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_owned(), |n| n.to_string())
}

fn format_csv_row(
    workload: &str,
    transport: &str,
    operations: usize,
    elapsed: Duration,
    summary: LatencySummary,
) -> String {
    let secs = elapsed.as_secs_f64().max(1e-9);
    #[expect(
        clippy::as_conversions,
        reason = "CSV 吞吐率展示允许将操作计数转换为 IEEE 754 浮点"
    )]
    let ops_per_sec = (operations as f64) / secs;
    let unit = match workload {
        "copy_in" | "copy_out" => "copy",
        "tx_pipeline" => "transaction",
        _ => "request",
    };
    format!(
        "{workload},{transport},{operations},{ops_per_sec:.2},{unit},{},{},{},{},{}",
        summary.samples,
        fmt_opt_us(summary.p50),
        fmt_opt_us(summary.p99),
        fmt_opt_us(summary.p999),
        fmt_opt_us(summary.max),
    )
}

/// 离线校验 CSV 表头、列数、基准模式解析与延迟采样器可分辨分位契约（供 CI 执行，不连接数据库）。
fn run_self_check() -> AppResult {
    let expected_cols = CSV_HEADER.split(',').count();
    if expected_cols != 10 {
        return Err(format!("CSV 表头列数异常：{expected_cols}").into());
    }
    if !matches!(Mode::parse(None), Ok(Mode::Scalar))
        || !matches!(Mode::parse(Some("scalar")), Ok(Mode::Scalar))
        || !matches!(Mode::parse(Some("tx_pipeline")), Ok(Mode::TxPipeline))
        || !matches!(Mode::parse(Some("pipeline")), Ok(Mode::Pipeline))
        || !matches!(Mode::parse(Some("pipeline_group")), Ok(Mode::PipelineGroup))
        || !matches!(Mode::parse(Some("copy_in")), Ok(Mode::CopyIn))
        || !matches!(Mode::parse(Some("copy_out")), Ok(Mode::CopyOut))
    {
        return Err("核心基准模式解析校验失败".into());
    }
    let sampler = LatencySampler::new(SAMPLE_STRIDE, 64);
    for _ in 0..64 {
        let token = sampler.maybe_start();
        sampler.finish(token);
    }
    let sample_len = sampler.sample_count();
    if sample_len != 4 {
        return Err(format!("固定步长采样数不匹配，期望 4 实际 {sample_len}").into());
    }
    let summary = sampler.summary();
    if summary.p50.is_none() || summary.p99.is_some() || summary.p999.is_some() {
        return Err(format!("小样本分位可分辨门控异常：{summary:?}").into());
    }
    for (workload, expected_unit) in [
        ("scalar", "request"),
        ("tx_pipeline", "transaction"),
        ("pipeline", "request"),
        ("pipeline_group", "request"),
        ("copy_in", "copy"),
        ("copy_out", "copy"),
    ] {
        let row = format_csv_row(
            workload,
            "tcp",
            SCALAR_OPS,
            Duration::from_millis(100),
            summary,
        );
        let cols: Vec<&str> = row.split(',').collect();
        if cols.len() != expected_cols || cols.get(4).copied() != Some(expected_unit) {
            return Err(format!("CSV 数据行列宽或延迟单位异常：{row}").into());
        }
    }
    writeln!(io::stderr().lock(), "CSV 格式与固定步长采样自检通过")?;
    Ok(())
}

async fn bench_scalar<T: WireTransport>(
    conn: &mut Connection<T>,
    transport_name: &str,
) -> AppResult {
    let stmt = conn.prepare("SELECT $1::int4").await?;
    for i in 0..WARMUP_OPS {
        let v = i32::try_from(i).unwrap_or(0);
        let got: i32 = conn.query_one(&stmt, &[Parameter::from(v)]).await?;
        if got != v {
            return Err("标量查询预热返回值校验失败".into());
        }
    }

    let reserve = SCALAR_OPS / usize::try_from(SCALAR_SAMPLE_STRIDE).unwrap_or(1) + 1;
    let sampler = LatencySampler::new(SCALAR_SAMPLE_STRIDE, reserve);
    let started = Instant::now();
    for i in 0..SCALAR_OPS {
        let v = i32::try_from(i).unwrap_or(0);
        let t0 = sampler.maybe_start();
        let got: i32 = conn.query_one(&stmt, &[Parameter::from(v)]).await?;
        if got != v {
            return Err("标量查询返回值校验失败".into());
        }
        sampler.finish(t0);
    }
    let elapsed = started.elapsed();
    conn.close_statement(&stmt).await?;

    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{CSV_HEADER}")?;
    writeln!(
        stdout,
        "{}",
        format_csv_row(
            "scalar",
            transport_name,
            SCALAR_OPS,
            elapsed,
            sampler.summary()
        )
    )?;
    Ok(())
}

async fn bench_tx_pipeline<T: WireTransport>(
    conn: &mut Connection<T>,
    transport_name: &str,
) -> AppResult {
    let tx = conn.prepare_transaction().await?;
    let stmt = conn.prepare("SELECT $1::int4").await?;
    for i in 0..WARMUP_OPS {
        let v = i32::try_from(i).unwrap_or(0);
        let got: i32 = conn
            .query_transaction_one(&tx, &stmt, &[Parameter::from(v)])
            .await?;
        if got != v {
            return Err("单往返事务预热返回值校验失败".into());
        }
    }

    let reserve = TX_PIPELINE_OPS / usize::try_from(SCALAR_SAMPLE_STRIDE).unwrap_or(1) + 1;
    let sampler = LatencySampler::new(SCALAR_SAMPLE_STRIDE, reserve);
    let started = Instant::now();
    for i in 0..TX_PIPELINE_OPS {
        let v = i32::try_from(i).unwrap_or(0);
        let t0 = sampler.maybe_start();
        let got: i32 = conn
            .query_transaction_one(&tx, &stmt, &[Parameter::from(v)])
            .await?;
        if got != v {
            return Err("单往返事务返回值校验失败".into());
        }
        sampler.finish(t0);
    }
    let elapsed = started.elapsed();
    conn.close_statement(&stmt).await?;
    conn.close_transaction(&tx).await?;

    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{CSV_HEADER}")?;
    writeln!(
        stdout,
        "{}",
        format_csv_row(
            "tx_pipeline",
            transport_name,
            TX_PIPELINE_OPS,
            elapsed,
            sampler.summary()
        )
    )?;
    Ok(())
}

fn scalar_result(event: PipelineMemberEvent, value: Option<i32>) -> Result<i32, Error> {
    match event {
        PipelineMemberEvent::Completed(done) if done.rows_returned == 1 => {
            value.ok_or(Error::InvalidInput("标量查询缺少结果"))
        }
        PipelineMemberEvent::DatabaseError(err) => Err(Error::Database(err)),
        PipelineMemberEvent::Skipped | PipelineMemberEvent::Completed(_) => {
            Err(Error::InvalidInput("标量查询未返回一行"))
        }
    }
}

async fn run_sliding_pipeline<T: WireTransport>(
    conn: &mut Connection<T>,
    stmt: &PreparedStatement,
    opts: PipelineOptions,
    total_ops: usize,
    sampler: Option<&LatencySampler>,
    starts: &[Cell<Option<Instant>>],
) -> AppResult {
    let slot_mask = starts.len().saturating_sub(1);
    let mut next = 0_usize;
    let mut completed = 0_usize;
    let row_value = Cell::new(None);
    conn.pipeline_window(
        opts,
        |stage| {
            if next == total_ops {
                return Ok(PipelineSupply::Exhausted);
            }
            let value =
                i32::try_from(next).map_err(|_| Error::Limit("流水线参数超出 int4 范围"))?;
            if let Some(s) = sampler
                && let Some(slot) = starts.get(next & slot_mask)
            {
                slot.set(s.maybe_start());
            }
            next += 1;
            stage.push(stmt, &[Parameter::from(value)])
        },
        |_, row| {
            row_value.set(Some(row.get(0)?));
            Ok(PipelineControl::Continue)
        },
        |index, event| {
            let value = scalar_result(event, row_value.take())?;
            if usize::try_from(value).ok() != Some(index) {
                return Err(Error::InvalidInput("流水线返回值与请求不符"));
            }
            if let Some(s) = sampler
                && let Some(slot) = starts.get(index & slot_mask)
                && let Some(t0) = slot.take()
            {
                s.finish(Some(t0));
            }
            completed += 1;
            Ok(PipelineControl::Continue)
        },
    )
    .await?;
    if completed != total_ops {
        return Err("流水线完成数与提交数不符".into());
    }
    Ok(())
}

async fn bench_pipeline_mode<T: WireTransport>(
    conn: &mut Connection<T>,
    transport_name: &str,
    workload_name: &str,
    sync_mode: SyncMode,
) -> AppResult {
    let stmt = conn.prepare("SELECT $1::int4").await?;
    let depth = NonZeroUsize::new(PIPELINE_BATCH).ok_or("无效批大小")?;
    let opts = match sync_mode {
        SyncMode::PerStatement => {
            PipelineOptions::per_statement(depth, ExecutionScheduling::Uninterrupted)
        }
        SyncMode::Group => PipelineOptions::group(depth, ExecutionScheduling::Uninterrupted),
        SyncMode::GroupStream => {
            PipelineOptions::group_stream(depth, ExecutionScheduling::Uninterrupted)
        }
    };
    // 持续滑动窗口或连续组流预热，避免停等批间 RTT 气泡。
    run_sliding_pipeline(conn, &stmt, opts, 16 * PIPELINE_BATCH, None, &[]).await?;

    let total_ops = PIPELINE_ROUNDS.saturating_mul(PIPELINE_BATCH);
    let reserve = total_ops / usize::try_from(SAMPLE_STRIDE).unwrap_or(1) + 1;
    let sampler = LatencySampler::new(SAMPLE_STRIDE, reserve);
    let slot_cap = PIPELINE_BATCH.next_power_of_two();
    let starts: Vec<Cell<Option<Instant>>> = (0..slot_cap).map(|_| Cell::new(None)).collect();
    let started = Instant::now();
    run_sliding_pipeline(conn, &stmt, opts, total_ops, Some(&sampler), &starts).await?;
    let elapsed = started.elapsed();
    conn.close_statement(&stmt).await?;

    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{CSV_HEADER}")?;
    writeln!(
        stdout,
        "{}",
        format_csv_row(
            workload_name,
            transport_name,
            total_ops,
            elapsed,
            sampler.summary()
        )
    )?;
    Ok(())
}

async fn bench_copy_in<T: WireTransport>(
    conn: &mut Connection<T>,
    transport_name: &str,
) -> AppResult {
    conn.simple_execute("CREATE TEMP TABLE cpg_bench_in (payload text)")
        .await?;
    let stmt = conn
        .prepare_with(
            "COPY cpg_bench_in FROM STDIN",
            &[],
            compio_postgres::PreparedStatementStorage::Named,
            compio_postgres::ResultFormats::TEXT,
        )
        .await?;
    let trunc_stmt = conn
        .prepare_with(
            "TRUNCATE cpg_bench_in",
            &[],
            compio_postgres::PreparedStatementStorage::Named,
            compio_postgres::ResultFormats::BINARY,
        )
        .await?;
    let mut batch = Vec::with_capacity(64 * 1025);
    for _ in 0..64 {
        batch.extend_from_slice(&[b'x'; 1024]);
        batch.push(b'\n');
    }
    let limits = CopyInLimits::standard();
    for _ in 0..4 {
        let copy = conn.copy_in_prepared(&stmt, limits).await?;
        let completed = copy.send_and_finish(&batch).await?;
        if completed.rows != 64 || completed.bytes != batch.len() {
            return Err("COPY IN 确认行数或字节数与负载定义不符".into());
        }
    }
    conn.execute(&trunc_stmt, &[]).await?;

    let sampler = LatencySampler::new(1, COPY_IN_ROUNDS);
    let started = Instant::now();
    for _ in 0..COPY_IN_ROUNDS {
        let t0 = sampler.maybe_start();
        let copy = conn.copy_in_prepared(&stmt, limits).await?;
        let completed = copy.send_and_finish(&batch).await?;
        if completed.rows != 64 || completed.bytes != batch.len() {
            return Err("COPY IN 确认行数或字节数与负载定义不符".into());
        }
        sampler.finish(t0);
    }
    let elapsed = started.elapsed();
    conn.execute(&trunc_stmt, &[]).await?;
    conn.close_statements(&[trunc_stmt, stmt]).await?;

    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{CSV_HEADER}")?;
    writeln!(
        stdout,
        "{}",
        format_csv_row(
            "copy_in",
            transport_name,
            COPY_IN_ROUNDS,
            elapsed,
            sampler.summary(),
        )
    )?;
    Ok(())
}

async fn bench_copy_out<T: WireTransport>(
    conn: &mut Connection<T>,
    transport_name: &str,
) -> AppResult {
    let sql = "COPY (SELECT repeat('x', 4096) FROM generate_series(1, 64)) TO STDOUT";
    let stmt = conn
        .prepare_with(
            sql,
            &[],
            compio_postgres::PreparedStatementStorage::Named,
            compio_postgres::ResultFormats::TEXT,
        )
        .await?;
    let limits = CopyOutLimits::standard();
    for _ in 0..4 {
        let copy = conn.copy_out_prepared(&stmt, limits).await?;
        let completed = copy.for_each_chunk(|_chunk| Ok(())).await?;
        if completed.rows != 64 || completed.bytes != 64 * (4096 + 1) {
            return Err("COPY 返回的行数或字节数与负载定义不符".into());
        }
    }

    let sampler = LatencySampler::new(1, COPY_OUT_ROUNDS);
    let started = Instant::now();
    for _ in 0..COPY_OUT_ROUNDS {
        let t0 = sampler.maybe_start();
        let copy = conn.copy_out_prepared(&stmt, limits).await?;
        let completed = copy.for_each_chunk(|_chunk| Ok(())).await?;
        if completed.rows != 64 || completed.bytes != 64 * (4096 + 1) {
            return Err("COPY 返回的行数或字节数与负载定义不符".into());
        }
        sampler.finish(t0);
    }
    let elapsed = started.elapsed();
    conn.close_statement(&stmt).await?;

    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{CSV_HEADER}")?;
    writeln!(
        stdout,
        "{}",
        format_csv_row(
            "copy_out",
            transport_name,
            COPY_OUT_ROUNDS,
            elapsed,
            sampler.summary(),
        )
    )?;
    Ok(())
}

#[cfg(feature = "service")]
mod service_benches {
    use std::rc::Rc;

    use super::*;
    use compio_postgres::{
        ReuseState,
        service::{
            BatchDeliverer, BatchDispatcher, BatchOperation, BatchRing, BatchRingLimits,
            DispatchLimits, LocalPool, PoolEntry, PoolReuse, PrewarmFailure, SessionHygiene,
        },
    };

    #[derive(Debug, Clone)]
    struct BenchDispatchOp;

    impl<T: WireTransport> BatchOperation<T, PreparedStatement> for BenchDispatchOp {
        type Request = i32;
        type Response = i32;
        type Error = Error;

        fn request_bytes(&self, _request: &Self::Request) -> usize {
            4
        }

        async fn execute_batch(
            &self,
            connection: &mut Connection<T>,
            stmt: &mut PreparedStatement,
            deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
        ) -> SessionHygiene {
            let depth = deliverer.max_batch_size();
            let opts = PipelineOptions::per_statement(depth, connection.options().scheduling);
            let last_val = Cell::new(None::<i32>);
            let res = connection
                .pipeline_window(
                    opts,
                    |stage| match deliverer.try_pull() {
                        Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                        None => Ok(PipelineSupply::Pending),
                    },
                    |_i, row| {
                        last_val.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |i, ev| {
                        if !deliverer.deliver(i, scalar_result(ev, last_val.take())) {
                            return Err(Error::InvalidInput("派发结果下标无效或已交付"));
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await;
            if res.is_err() {
                deliverer.fail_remaining(|| Error::Broken);
            }
            if res.is_ok() && connection.reuse_state() == ReuseState::ProtocolIdle {
                SessionHygiene::Verified
            } else {
                SessionHygiene::Quarantine
            }
        }
    }

    pub(crate) async fn run_service_mode_on<T, F, Fut>(
        mode: Mode,
        transport_name: &str,
        connect: F,
    ) -> AppResult
    where
        T: WireTransport + 'static,
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Connection<T>, Error>>,
    {
        let pool_cap = if mode == Mode::BatchRing { 1 } else { 4 };
        let pool: LocalPool<T, PreparedStatement> = LocalPool::try_new(
            NonZeroUsize::new(pool_cap).ok_or("无效池容量")?,
            if mode == Mode::Dispatcher { 4 } else { 0 },
            PoolReuse::VerifyOnRelease,
        )?;
        pool.prewarm(|| {
            let fut = connect();
            async move {
                let mut conn = fut.await.map_err(PrewarmFailure::NotConnected)?;
                let stmt = conn
                    .prepare("SELECT $1::int4")
                    .await
                    .map_err(PrewarmFailure::Uncertain)?;
                Ok::<_, PrewarmFailure<Error>>(PoolEntry::new(conn, stmt))
            }
        })
        .await?;

        let csv_row = match mode {
            Mode::Pool => {
                let reserve = SCALAR_OPS / usize::try_from(SCALAR_SAMPLE_STRIDE).unwrap_or(1) + 1;
                let sampler = LatencySampler::new(SCALAR_SAMPLE_STRIDE, reserve);
                for i in 0..WARMUP_OPS {
                    let mut lease = match pool.try_acquire()? {
                        Some(l) => l,
                        None => pool.acquire().await?,
                    };
                    let (conn, stmt) = lease.connection_and_state();
                    let expected = i32::try_from(i)?;
                    if conn
                        .query_one::<i32>(stmt, &[Parameter::from(expected)])
                        .await?
                        != expected
                    {
                        return Err("池租约查询返回值与请求不符".into());
                    }
                    let _ = lease.release(SessionHygiene::Verified);
                }
                let started = Instant::now();
                for i in 0..SCALAR_OPS {
                    let t0 = sampler.maybe_start();
                    let mut lease = match pool.try_acquire()? {
                        Some(l) => l,
                        None => pool.acquire().await?,
                    };
                    let (conn, stmt) = lease.connection_and_state();
                    let expected = i32::try_from(i)?;
                    if conn
                        .query_one::<i32>(stmt, &[Parameter::from(expected)])
                        .await?
                        != expected
                    {
                        return Err("池租约查询返回值与请求不符".into());
                    }
                    let _ = lease.release(SessionHygiene::Verified);
                    sampler.finish(t0);
                }
                let elapsed = started.elapsed();
                Some(format_csv_row(
                    "pool",
                    transport_name,
                    SCALAR_OPS,
                    elapsed,
                    sampler.summary(),
                ))
            }
            Mode::Dispatcher => {
                // 并发任务数覆盖全部连接×每连接流水线深度（4×32=128），确保 4 个 worker 满窗打满。
                let concurrency = pool_cap.saturating_mul(PIPELINE_BATCH);
                let rounds_per_task = (PIPELINE_ROUNDS / pool_cap).max(1);
                let limits = DispatchLimits::pipelined(
                    NonZeroUsize::new(pool_cap).ok_or("无效 worker 数")?,
                    NonZeroUsize::new(PIPELINE_BATCH).ok_or("无效批大小")?,
                    NonZeroUsize::new(concurrency.saturating_mul(2)).ok_or("无效队列上限")?,
                    NonZeroUsize::new(512 * 1024).ok_or("无效字节上限")?,
                )?;
                let disp = BatchDispatcher::try_new(pool.clone(), BenchDispatchOp, limits)?;
                // 持续滑动窗口预热：并行协程不间断补推，消除批尾空窗。
                let mut warm_handles = Vec::with_capacity(concurrency);
                for task_id in 0..concurrency {
                    let d = disp.clone();
                    warm_handles.push(compio::runtime::spawn(async move {
                        for iter in 0..4_usize {
                            let val = i32::try_from(task_id.wrapping_add(iter)).unwrap_or(0);
                            if d.submit(val).await? != val {
                                return Err("派发响应与请求不符".into());
                            }
                        }
                        AppResult::Ok(())
                    }));
                }
                for h in warm_handles {
                    h.await.map_err(|_| "预热协程 panic")??;
                }

                let total_ops = rounds_per_task.saturating_mul(concurrency);
                let reserve = total_ops / usize::try_from(SAMPLE_STRIDE).unwrap_or(1) + 1;
                let sampler = Rc::new(LatencySampler::new(SAMPLE_STRIDE, reserve));
                // 等待全部协程就位后再开启计时，避免 spawn 与 join 调度开销混入稳态吞吐窗口。
                let ready_count = Rc::new(Cell::new(0_usize));
                let go = Rc::new(Cell::new(false));
                let waiters: Rc<RefCell<Vec<std::task::Waker>>> =
                    Rc::new(RefCell::new(Vec::with_capacity(concurrency)));
                let ready_waker: Rc<RefCell<Option<std::task::Waker>>> =
                    Rc::new(RefCell::new(None));
                let finished_at: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
                let remaining = Rc::new(Cell::new(concurrency));

                let mut handles = Vec::with_capacity(concurrency);
                for task_id in 0..concurrency {
                    let d = disp.clone();
                    let s = Rc::clone(&sampler);
                    let ready_c = Rc::clone(&ready_count);
                    let go_c = Rc::clone(&go);
                    let waiters_c = Rc::clone(&waiters);
                    let ready_w_c = Rc::clone(&ready_waker);
                    let fin_c = Rc::clone(&finished_at);
                    let rem_c = Rc::clone(&remaining);
                    handles.push(compio::runtime::spawn(async move {
                        let arrived = ready_c.get().saturating_add(1);
                        ready_c.set(arrived);
                        if arrived == concurrency
                            && let Some(w) = ready_w_c.borrow_mut().take()
                        {
                            w.wake();
                        }
                        std::future::poll_fn(|cx| {
                            if go_c.get() {
                                std::task::Poll::Ready(())
                            } else {
                                waiters_c.borrow_mut().push(cx.waker().clone());
                                std::task::Poll::Pending
                            }
                        })
                        .await;
                        for iter in 0..rounds_per_task {
                            let t0 = s.maybe_start();
                            let val = i32::try_from(task_id.wrapping_add(iter)).unwrap_or(0);
                            if d.submit(val).await? != val {
                                return Err("派发响应与请求不符".into());
                            }
                            if t0.is_some() {
                                s.finish(t0);
                            }
                        }
                        let left = rem_c.get().saturating_sub(1);
                        rem_c.set(left);
                        if left == 0 {
                            fin_c.set(Some(Instant::now()));
                        }
                        AppResult::Ok(())
                    }));
                }
                std::future::poll_fn(|cx| {
                    if ready_count.get() == concurrency {
                        std::task::Poll::Ready(())
                    } else {
                        *ready_waker.borrow_mut() = Some(cx.waker().clone());
                        std::task::Poll::Pending
                    }
                })
                .await;
                let started = Instant::now();
                go.set(true);
                let to_wake = std::mem::take(&mut *waiters.borrow_mut());
                for w in to_wake {
                    w.wake();
                }
                for h in handles {
                    h.await.map_err(|_| "派发基准协程 panic")??;
                }
                let elapsed = finished_at.get().map_or_else(
                    || started.elapsed(),
                    |end| end.saturating_duration_since(started),
                );
                disp.close()?;
                let summary = sampler.summary();
                Some(format_csv_row(
                    "dispatcher",
                    transport_name,
                    total_ops,
                    elapsed,
                    summary,
                ))
            }
            Mode::BatchRing => {
                let mut lease = match pool.try_acquire()? {
                    Some(l) => l,
                    None => pool.acquire().await?,
                };
                let (conn, stmt) = lease.connection_and_state();
                let depth = NonZeroUsize::new(PIPELINE_BATCH).ok_or("无效批上限")?;
                let ring_cap =
                    NonZeroUsize::new(PIPELINE_BATCH.saturating_mul(2)).ok_or("无效环形容量")?;
                let limits = BatchRingLimits::streaming(ring_cap, ring_cap)?;
                let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(limits)?;
                let opts =
                    PipelineOptions::per_statement(depth, ExecutionScheduling::Uninterrupted);

                // 使用持续流式双环驱动预热，消除批间 RTT 气泡。
                let warm_total = 16_usize.saturating_mul(PIPELINE_BATCH);
                let mut warm_admitted = 0_usize;
                while warm_admitted < PIPELINE_BATCH {
                    ring.try_push(
                        u64::try_from(warm_admitted).unwrap_or(0),
                        i32::try_from(warm_admitted).unwrap_or(0),
                    )?;
                    warm_admitted = warm_admitted.saturating_add(1);
                }
                let last_val = Cell::new(None::<i32>);
                let completed = ring
                    .drive_streaming(
                        conn,
                        stmt,
                        opts,
                        |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                        |_s, _i, row| {
                            last_val.set(Some(row.get::<i32>(0)?));
                            Ok(PipelineControl::Continue)
                        },
                        |_s, i, ev| {
                            let result = scalar_result(ev, last_val.take())?;
                            if usize::try_from(result).ok() != Some(i) {
                                return Err(Error::InvalidInput("双环响应与请求不符"));
                            }
                            Ok(Ok(result))
                        },
                        |submitter, _cq| {
                            if warm_admitted < warm_total
                                && submitter
                                    .try_push(
                                        u64::try_from(warm_admitted).unwrap_or(0),
                                        i32::try_from(warm_admitted).unwrap_or(0),
                                    )
                                    .is_ok()
                            {
                                warm_admitted += 1;
                            }
                            PipelineControl::Continue
                        },
                    )
                    .await?;
                if completed != warm_total {
                    return Err("双环预热完成数与工作量不符".into());
                }

                let total_ops = PIPELINE_ROUNDS.saturating_mul(PIPELINE_BATCH);
                let reserve = total_ops / usize::try_from(SAMPLE_STRIDE).unwrap_or(1) + 1;
                let sampler = LatencySampler::new(SAMPLE_STRIDE, reserve);
                let slot_cap = ring_cap.get().next_power_of_two();
                let slot_mask = slot_cap - 1;
                let mut starts: Vec<Option<Instant>> = vec![None; slot_cap];
                let mut admitted = 0_usize;
                let started = Instant::now();
                while admitted < PIPELINE_BATCH && admitted < total_ops {
                    if let Some(slot) = starts.get_mut(admitted & slot_mask) {
                        *slot = sampler.maybe_start();
                    }
                    ring.try_push(
                        u64::try_from(admitted).unwrap_or(0),
                        i32::try_from(admitted).unwrap_or(0),
                    )?;
                    admitted = admitted.saturating_add(1);
                }
                let completed = ring
                    .drive_streaming(
                        conn,
                        stmt,
                        opts,
                        |s, &req, stage| stage.push(s, &[Parameter::from(req)]),
                        |_s, _i, row| {
                            last_val.set(Some(row.get::<i32>(0)?));
                            Ok(PipelineControl::Continue)
                        },
                        |_s, i, ev| {
                            let result = scalar_result(ev, last_val.take())?;
                            if usize::try_from(result).ok() != Some(i) {
                                return Err(Error::InvalidInput("双环响应与请求不符"));
                            }
                            Ok(Ok(result))
                        },
                        |submitter, cq| {
                            let idx = usize::try_from(cq.user_data).unwrap_or(0) & slot_mask;
                            if let Some(slot) = starts.get_mut(idx) {
                                sampler.finish(slot.take());
                            }
                            if admitted < total_ops {
                                // 在入环前采样起点（与预填充阶段及 run_sliding_pipeline 口径一致），背压未入环时回退步长计数。
                                let prev_counter = sampler.counter.get();
                                let t0 = sampler.maybe_start();
                                if submitter
                                    .try_push(
                                        u64::try_from(admitted).unwrap_or(0),
                                        i32::try_from(admitted).unwrap_or(0),
                                    )
                                    .is_ok()
                                {
                                    if let Some(slot) = starts.get_mut(admitted & slot_mask) {
                                        *slot = t0;
                                    }
                                    admitted = admitted.saturating_add(1);
                                } else {
                                    sampler.counter.set(prev_counter);
                                }
                            }
                            PipelineControl::Continue
                        },
                    )
                    .await?;
                let elapsed = started.elapsed();
                if completed != total_ops {
                    return Err("双环完成数与工作量不符".into());
                }
                let _ = lease.release(SessionHygiene::Verified);
                Some(format_csv_row(
                    "batch_ring",
                    transport_name,
                    total_ops,
                    elapsed,
                    sampler.summary(),
                ))
            }
            _ => None,
        };

        pool.close().await?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{CSV_HEADER}")?;
        if let Some(row) = csv_row {
            writeln!(stdout, "{row}")?;
        }
        Ok(())
    }
}

async fn run_single_connection<T: WireTransport>(
    mut conn: Connection<T>,
    mode: Mode,
    transport_name: &str,
) -> AppResult {
    match mode {
        Mode::Scalar => bench_scalar(&mut conn, transport_name).await?,
        Mode::TxPipeline => bench_tx_pipeline(&mut conn, transport_name).await?,
        Mode::Pipeline => {
            bench_pipeline_mode(
                &mut conn,
                transport_name,
                "pipeline",
                SyncMode::PerStatement,
            )
            .await?;
        }
        Mode::PipelineGroup => {
            bench_pipeline_mode(
                &mut conn,
                transport_name,
                "pipeline_group",
                SyncMode::GroupStream,
            )
            .await?;
        }
        Mode::CopyIn => bench_copy_in(&mut conn, transport_name).await?,
        Mode::CopyOut => bench_copy_out(&mut conn, transport_name).await?,
        #[cfg(feature = "service")]
        Mode::Pool | Mode::Dispatcher | Mode::BatchRing => {}
    }
    conn.close().await?;
    Ok(())
}

fn main() -> ExitCode {
    // Cargo 会向自定义基准程序传递 libtest 的 --bench 标记。
    let raw_args: Vec<String> = env::args().skip(1).filter(|arg| arg != "--bench").collect();
    if raw_args.len() == 1 && matches!(raw_args.first().map(String::as_str), Some("-h" | "--help"))
    {
        if let Err(err) = writeln!(
            io::stdout().lock(),
            "用法：cargo bench --locked --bench workload -- [-h | --help | --self-check | [<传输模式> [<工作负载>]]]\n\
             传输模式：tcp（默认）| tls（须启用 tls 特性）| unix（仅 Unix 平台）\n\
             工作负载：scalar（默认）| tx_pipeline | pipeline | pipeline_group | copy_in | copy_out | pool | dispatcher | batch_ring（后三项需启用 service 特性）\n\
             {ENV_VARS_HELP}"
        ) {
            return report_error(&err, 1);
        }
        return ExitCode::SUCCESS;
    }
    if raw_args.len() > 2
        || raw_args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
        || (raw_args.iter().any(|arg| arg == "--self-check") && raw_args.len() > 1)
    {
        return report_error(
            &"请单独使用 -h / --help / --self-check，或指定传输模式和一个工作负载",
            2,
        );
    }
    let transport = raw_args.first().map(String::as_str);
    let workload = raw_args.get(1).map(String::as_str);
    if transport == Some("--self-check") {
        return match run_self_check() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => report_error(&*err, 1),
        };
    }

    let kind = match TransportKind::parse(transport) {
        Ok(kind) => kind,
        Err(msg) => return report_error(&msg, 2),
    };
    let mode = match Mode::parse(workload) {
        Ok(mode) => mode,
        Err(ModeParseError::Usage(msg)) => return report_error(&msg, 2),
        #[cfg(not(feature = "service"))]
        Err(ModeParseError::Feature(msg)) => return report_error(&msg, 1),
    };

    let result: AppResult = (|| {
        let runtime = build_runtime()?;
        runtime.block_on(async move {
            #[cfg(feature = "service")]
            let is_service = matches!(mode, Mode::Pool | Mode::Dispatcher | Mode::BatchRing);
            // 单连接网络套接字（Pipeline / PipelineGroup / BatchRing，C=1）采用 TcpOptions::low_latency()（BeforeBufferedRead），
            // 避免跨网收包分段边界造成半批合并气泡；多连接共享 worker 的 Dispatcher（C=4）采用 TcpOptions::high_throughput()（CoalesceBuffered）；
            // 同机 AF_UNIX IPC 往返极短，所有高深度流水线模式（Pipeline / PipelineGroup / Dispatcher / BatchRing）统一采用 UnixOptions::high_throughput()（CoalesceBuffered）。
            #[cfg(feature = "service")]
            let tcp_high_throughput = mode == Mode::Dispatcher;
            #[cfg(not(feature = "service"))]
            let tcp_high_throughput = false;
            #[cfg(all(unix, feature = "service"))]
            let unix_coalesce = matches!(
                mode,
                Mode::Pipeline | Mode::PipelineGroup | Mode::Dispatcher | Mode::BatchRing
            );
            #[cfg(all(unix, not(feature = "service")))]
            let unix_coalesce = matches!(mode, Mode::Pipeline | Mode::PipelineGroup);
            #[cfg(feature = "service")]
            let scheduling = if mode == Mode::Dispatcher {
                const DISPATCHER_QUANTUM: NonZeroUsize = NonZeroUsize::MIN.saturating_add(255);
                ExecutionScheduling::cooperative(DISPATCHER_QUANTUM)
            } else {
                ExecutionScheduling::Uninterrupted
            };
            #[cfg(not(feature = "service"))]
            let scheduling = ExecutionScheduling::Uninterrupted;
            let tcp_opts = if tcp_high_throughput {
                TcpOptions::high_throughput()
            } else {
                TcpOptions::low_latency()
            };
            #[cfg(unix)]
            let unix_opts = if unix_coalesce {
                UnixOptions::high_throughput()
            } else {
                UnixOptions::low_latency()
            };

            let mut wire = WireLimits::standard();
            match mode {
                Mode::CopyIn => {
                    wire.receive_capacity = 128 * 1024;
                    wire.max_request_len = 256 * 1024;
                }
                Mode::CopyOut => {
                    wire.receive_capacity = 256 * 1024;
                    wire.max_request_len = 256 * 1024;
                }
                _ => {}
            }
            match kind {
                TransportKind::Tcp => {
                    let mut cfg = load_tcp_config(wire, tcp_opts)?;
                    cfg.options.scheduling = scheduling;
                    #[cfg(feature = "service")]
                    if is_service {
                        return service_benches::run_service_mode_on(mode, "tcp", || {
                            Connection::connect_tcp(cfg.clone())
                        })
                        .await;
                    }
                    run_single_connection(Connection::connect_tcp(cfg).await?, mode, "tcp").await
                }
                #[cfg(feature = "tls")]
                TransportKind::Tls => {
                    let mut cfg = load_tls_config(wire, tcp_opts)?;
                    cfg.options.scheduling = scheduling;
                    #[cfg(feature = "service")]
                    if is_service {
                        return service_benches::run_service_mode_on(mode, "tls", || {
                            Connection::connect_tls(cfg.clone())
                        })
                        .await;
                    }
                    run_single_connection(Connection::connect_tls(cfg).await?, mode, "tls").await
                }
                #[cfg(not(feature = "tls"))]
                TransportKind::Tls => {
                    Err("运行 tls 模式需要启用 tls 特性（--features tls）".into())
                }
                #[cfg(unix)]
                TransportKind::Unix => {
                    let mut cfg = load_unix_config(wire, unix_opts)?;
                    cfg.options.scheduling = scheduling;
                    #[cfg(feature = "service")]
                    if is_service {
                        return service_benches::run_service_mode_on(mode, "unix", || {
                            Connection::connect_unix(cfg.clone())
                        })
                        .await;
                    }
                    run_single_connection(Connection::connect_unix(cfg).await?, mode, "unix").await
                }
                #[cfg(not(unix))]
                TransportKind::Unix => Err("unix 传输模式仅支持 Unix 平台".into()),
            }
        })
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => report_error(&*err, 1),
    }
}
