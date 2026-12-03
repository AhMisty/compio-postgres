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

#[path = "../examples/support/mod.rs"]
mod support;

use std::{
    env,
    io::{self, Write},
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use compio_postgres::{
    Connection, CopyOutLimits, Error, ExecutionScheduling, Executor, PipelineControl,
    PipelineMemberEvent, PipelineOptions, PipelineSupply, PreparedStatement, TcpOptions,
    WireLimits, WireTransport, types::Parameter,
};
use support::{AppResult, TransportKind};

/// 基准输出 CSV 固定表头。
const CSV_HEADER: &str = "workload,transport,operations,ops_per_sec,latency_unit,latency_samples,p50_us,p99_us,p999_us,max_us";

/// 预热轮次，确保连接收发缓冲、服务端计划缓存与 CPU 频率进入稳态后再计时。
const WARMUP_OPS: usize = 200;
const SCALAR_OPS: usize = 4_000;
const PIPELINE_ROUNDS: usize = 500;
const PIPELINE_BATCH: usize = 32;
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

/// 零非采样时钟开销的固定步长延迟采样器。
///
/// 仅在命中的采样步长上读取 `Instant::now()`，避免未采样请求产生多余的 `clock_gettime` 系统调用。
struct LatencySampler {
    stride: u64,
    counter: u64,
    samples_us: Vec<u64>,
}

impl LatencySampler {
    fn new(stride: u64, reserve: usize) -> Self {
        Self {
            stride: stride.max(1),
            counter: 0,
            samples_us: Vec::with_capacity(reserve),
        }
    }

    #[inline]
    fn maybe_start(&mut self) -> Option<Instant> {
        let idx = self.counter;
        self.counter = self.counter.saturating_add(1);
        if idx.is_multiple_of(self.stride) {
            Some(Instant::now())
        } else {
            None
        }
    }

    #[inline]
    fn finish(&mut self, started: Option<Instant>) {
        if let Some(t0) = started {
            let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.samples_us.push(us);
        }
    }

    fn summary(&mut self) -> LatencySummary {
        if self.samples_us.is_empty() {
            return LatencySummary {
                samples: 0,
                p50: None,
                p99: None,
                p999: None,
                max: None,
            };
        }
        self.samples_us.sort_unstable();
        let len = self.samples_us.len();
        let at = |pct_num: usize, pct_den: usize| -> Option<u64> {
            let tail = pct_den.saturating_sub(pct_num);
            if len.saturating_mul(tail) < pct_den {
                return None;
            }
            let rank = len.saturating_mul(pct_num).div_ceil(pct_den);
            let idx = rank.saturating_sub(1).min(len.saturating_sub(1));
            self.samples_us.get(idx).copied()
        };
        LatencySummary {
            samples: len,
            p50: at(50, 100),
            p99: at(99, 100),
            p999: at(999, 1000),
            max: self.samples_us.last().copied(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Scalar,
    Pipeline,
    CopyOut,
    #[cfg(feature = "service")]
    Pool,
    #[cfg(feature = "service")]
    Dispatcher,
    #[cfg(feature = "service")]
    BatchRing,
}

impl Mode {
    fn parse(arg: Option<&str>) -> AppResult<Self> {
        match arg {
            None | Some("scalar") => Ok(Self::Scalar),
            Some("pipeline") => Ok(Self::Pipeline),
            Some("copy_out") => Ok(Self::CopyOut),
            #[cfg(feature = "service")]
            Some("pool") => Ok(Self::Pool),
            #[cfg(feature = "service")]
            Some("dispatcher") => Ok(Self::Dispatcher),
            #[cfg(feature = "service")]
            Some("batch_ring") => Ok(Self::BatchRing),
            #[cfg(not(feature = "service"))]
            Some("pool" | "dispatcher" | "batch_ring") => {
                Err("运行服务层基准模式需要启用 service 特性".into())
            }
            Some(other) => Err(format!(
                "未知基准模式 {other:?}，可选值为 scalar、pipeline、copy_out、pool、dispatcher、batch_ring"
            )
            .into()),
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
        "copy_out" => "copy",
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

/// 离线校验 CSV 表头、列数与延迟采样器可分辨分位契约（供 CI 执行，不连接数据库）。
fn run_self_check() -> AppResult {
    let expected_cols = CSV_HEADER.split(',').count();
    if expected_cols != 10 {
        return Err(format!("CSV 表头列数异常：{expected_cols}").into());
    }
    let mut sampler = LatencySampler::new(SAMPLE_STRIDE, 64);
    for _ in 0..64 {
        let token = sampler.maybe_start();
        sampler.finish(token);
    }
    if sampler.samples_us.len() != 4 {
        return Err(format!(
            "固定步长采样数不匹配，期望 4 实际 {}",
            sampler.samples_us.len()
        )
        .into());
    }
    let summary = sampler.summary();
    if summary.p50.is_none() || summary.p99.is_some() || summary.p999.is_some() {
        return Err(format!("小样本分位可分辨门控异常：{summary:?}").into());
    }
    let row = format_csv_row(
        "scalar",
        "tcp",
        SCALAR_OPS,
        Duration::from_millis(100),
        summary,
    );
    if row.split(',').count() != expected_cols {
        return Err(format!("CSV 数据行列宽与表头不一致：{row}").into());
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
    let mut sampler = LatencySampler::new(SCALAR_SAMPLE_STRIDE, reserve);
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
    sampler: Option<&std::cell::RefCell<LatencySampler>>,
    starts: &[std::cell::Cell<Option<Instant>>],
) -> AppResult {
    let slot_mask = starts.len().saturating_sub(1);
    let mut next = 0_usize;
    let mut completed = 0_usize;
    let row_value = std::cell::Cell::new(None);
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
                slot.set(s.borrow_mut().maybe_start());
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
                s.borrow_mut().finish(Some(t0));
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

async fn bench_pipeline<T: WireTransport>(
    conn: &mut Connection<T>,
    transport_name: &str,
) -> AppResult {
    let stmt = conn.prepare("SELECT $1::int4").await?;
    let opts = PipelineOptions::per_statement(
        NonZeroUsize::new(PIPELINE_BATCH).ok_or("无效批大小")?,
        ExecutionScheduling::Uninterrupted,
    );
    // 持续滑动窗口预热，避免停等批间 RTT 气泡。
    run_sliding_pipeline(conn, &stmt, opts, 16 * PIPELINE_BATCH, None, &[]).await?;

    let total_ops = PIPELINE_ROUNDS.saturating_mul(PIPELINE_BATCH);
    let reserve = total_ops / usize::try_from(SAMPLE_STRIDE).unwrap_or(1) + 1;
    let sampler = std::cell::RefCell::new(LatencySampler::new(SAMPLE_STRIDE, reserve));
    let slot_cap = PIPELINE_BATCH.next_power_of_two();
    let starts: Vec<std::cell::Cell<Option<Instant>>> =
        (0..slot_cap).map(|_| std::cell::Cell::new(None)).collect();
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
            "pipeline",
            transport_name,
            total_ops,
            elapsed,
            sampler.borrow_mut().summary()
        )
    )?;
    Ok(())
}

async fn bench_copy_out<T: WireTransport>(
    conn: &mut Connection<T>,
    transport_name: &str,
) -> AppResult {
    let sql = "COPY (SELECT repeat('x', 4096) FROM generate_series(1, 64)) TO STDOUT";
    let limits = CopyOutLimits::standard();
    for _ in 0..4 {
        let copy = conn.copy_out(sql, limits).await?;
        let completed = copy.for_each_chunk(|_chunk| Ok(())).await?;
        if completed.rows != 64 || completed.bytes != 64 * (4096 + 1) {
            return Err("COPY 返回的行数或字节数与负载定义不符".into());
        }
    }

    let mut sampler = LatencySampler::new(1, COPY_OUT_ROUNDS);
    let started = Instant::now();
    for _ in 0..COPY_OUT_ROUNDS {
        let t0 = sampler.maybe_start();
        let copy = conn.copy_out(sql, limits).await?;
        let completed = copy.for_each_chunk(|_chunk| Ok(())).await?;
        if completed.rows != 64 || completed.bytes != 64 * (4096 + 1) {
            return Err("COPY 返回的行数或字节数与负载定义不符".into());
        }
        sampler.finish(t0);
    }
    let elapsed = started.elapsed();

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
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };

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
            let quantum_units = depth.get().saturating_mul(2).clamp(4, 256);
            let scheduling = NonZeroUsize::new(quantum_units).map_or(
                ExecutionScheduling::Uninterrupted,
                ExecutionScheduling::cooperative,
            );
            let opts = PipelineOptions::per_statement(depth, scheduling);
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
                let mut sampler = LatencySampler::new(SCALAR_SAMPLE_STRIDE, reserve);
                for i in 0..WARMUP_OPS {
                    let mut lease = pool.acquire().await?;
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
                    let mut lease = pool.acquire().await?;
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
                            if d.try_submit(val)?.await? != val {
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
                let sampler = Rc::new(RefCell::new(LatencySampler::new(SAMPLE_STRIDE, reserve)));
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
                            let t0 = s.borrow_mut().maybe_start();
                            let val = i32::try_from(task_id.wrapping_add(iter)).unwrap_or(0);
                            if d.try_submit(val)?.await? != val {
                                return Err("派发响应与请求不符".into());
                            }
                            if t0.is_some() {
                                s.borrow_mut().finish(t0);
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
                let summary = sampler.borrow_mut().summary();
                Some(format_csv_row(
                    "dispatcher",
                    transport_name,
                    total_ops,
                    elapsed,
                    summary,
                ))
            }
            Mode::BatchRing => {
                let mut lease = pool.acquire().await?;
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
                let mut sampler = LatencySampler::new(SAMPLE_STRIDE, reserve);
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
                                // 确认 SQ 仍有容量后再推进采样步长，避免异常背压偏移采样节奏。
                                if submitter
                                    .try_push(
                                        u64::try_from(admitted).unwrap_or(0),
                                        i32::try_from(admitted).unwrap_or(0),
                                    )
                                    .is_ok()
                                {
                                    let t0 = sampler.maybe_start();
                                    if let Some(slot) = starts.get_mut(admitted & slot_mask) {
                                        *slot = t0;
                                    }
                                    admitted = admitted.saturating_add(1);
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
        Mode::Pipeline => bench_pipeline(&mut conn, transport_name).await?,
        Mode::CopyOut => bench_copy_out(&mut conn, transport_name).await?,
        #[cfg(feature = "service")]
        Mode::Pool | Mode::Dispatcher | Mode::BatchRing => {}
    }
    conn.close().await?;
    Ok(())
}

/// 在单线程 worker-per-core 基准进程中优先启用 Linux 6.1+ `io_uring` 低锁竞争配置，旧内核自动回退默认配置。
fn build_bench_runtime() -> io::Result<compio::runtime::Runtime> {
    #[cfg(target_os = "linux")]
    {
        let mut proactor = compio::driver::ProactorBuilder::new();
        proactor
            .single_issuer(true)
            .coop_taskrun(true)
            .taskrun_flag(true)
            .defer_taskrun(true);
        if let Ok(rt) = compio::runtime::RuntimeBuilder::new()
            .with_proactor(proactor)
            .build()
        {
            return Ok(rt);
        }
    }
    compio::runtime::Runtime::new()
}

fn main() -> AppResult {
    // Cargo 会向自定义基准程序传递 libtest 的 --bench 标记。
    let raw_args: Vec<String> = env::args().skip(1).filter(|arg| arg != "--bench").collect();
    if raw_args.len() == 1 && matches!(raw_args.first().map(String::as_str), Some("-h" | "--help"))
    {
        writeln!(
            io::stdout().lock(),
            "用法：cargo bench --locked --bench workload -- [-h | --help | --self-check | [<传输模式> [<工作负载>]]]\n\
             传输模式：tcp（默认）| tls | unix | tcp_readiness | tls_readiness | unix_readiness\n\
             工作负载：scalar（默认）| pipeline | copy_out | pool | dispatcher | batch_ring（后三项需启用 service 特性）\n\
             环境变量：CPG_USER、CPG_DATABASE、CPG_PASSWORD；\
             TCP/TLS 模式额外读取 CPG_HOST、CPG_PORT（TLS 另需 CPG_TLS_CA_PEM、CPG_TLS_SERVER_NAME），Unix 模式读取 CPG_UNIX_PATH"
        )?;
        return Ok(());
    }
    if raw_args.len() > 2
        || raw_args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
        || (raw_args.iter().any(|arg| arg == "--self-check") && raw_args.len() > 1)
    {
        return Err("请单独使用 -h / --help / --self-check，或指定传输模式和一个工作负载。".into());
    }
    let transport = raw_args.first().map(String::as_str);
    let workload = raw_args.get(1).map(String::as_str);
    if transport == Some("--self-check") {
        return run_self_check();
    }

    let kind = TransportKind::parse(transport)?;
    let mode = Mode::parse(workload)?;
    let runtime = build_bench_runtime()?;

    runtime.block_on(async move {
        #[cfg(feature = "service")]
        let is_service = matches!(mode, Mode::Pool | Mode::Dispatcher | Mode::BatchRing);
        #[cfg(feature = "service")]
        let high_throughput = matches!(mode, Mode::Pipeline | Mode::Dispatcher | Mode::BatchRing);
        #[cfg(not(feature = "service"))]
        let high_throughput = matches!(mode, Mode::Pipeline);
        #[cfg(feature = "service")]
        let single_task = mode != Mode::Dispatcher;
        #[cfg(not(feature = "service"))]
        let single_task = true;
        let tcp_opts = if high_throughput {
            TcpOptions::high_throughput()
        } else {
            TcpOptions::low_latency()
        };
        #[cfg(unix)]
        let unix_send_policy = if high_throughput {
            compio_postgres::SendPolicy::CoalesceBuffered
        } else {
            compio_postgres::SendPolicy::BeforeBufferedRead
        };

        match kind {
            TransportKind::Tcp => {
                let mut cfg = support::load_tcp_config(WireLimits::standard(), tcp_opts)?;
                if single_task {
                    cfg.options.scheduling = ExecutionScheduling::Uninterrupted;
                }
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
                let mut cfg = support::load_tls_config(WireLimits::standard(), tcp_opts)?;
                if single_task {
                    cfg.options.scheduling = ExecutionScheduling::Uninterrupted;
                }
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
            TransportKind::Tls => Err("请启用 tls 特性后运行 tls 模式".into()),
            #[cfg(unix)]
            TransportKind::Unix => {
                let mut cfg = support::load_unix_config(WireLimits::standard(), unix_send_policy)?;
                if single_task {
                    cfg.options.scheduling = ExecutionScheduling::Uninterrupted;
                }
                #[cfg(feature = "service")]
                if is_service {
                    return service_benches::run_service_mode_on(mode, "unix", || {
                        Connection::connect_unix(cfg.clone())
                    })
                    .await;
                }
                run_single_connection(Connection::connect_unix(cfg).await?, mode, "unix").await
            }
            #[cfg(unix)]
            TransportKind::UnixReadiness => {
                let mut cfg = support::load_unix_config(WireLimits::standard(), unix_send_policy)?;
                if single_task {
                    cfg.options.scheduling = ExecutionScheduling::Uninterrupted;
                }
                #[cfg(feature = "service")]
                if is_service {
                    return service_benches::run_service_mode_on(mode, "unix_readiness", || {
                        Connection::connect_unix_readiness(cfg.clone())
                    })
                    .await;
                }
                run_single_connection(
                    Connection::connect_unix_readiness(cfg).await?,
                    mode,
                    "unix_readiness",
                )
                .await
            }
            #[cfg(unix)]
            TransportKind::TcpReadiness => {
                let mut cfg = support::load_tcp_config(WireLimits::standard(), tcp_opts)?;
                if single_task {
                    cfg.options.scheduling = ExecutionScheduling::Uninterrupted;
                }
                #[cfg(feature = "service")]
                if is_service {
                    return service_benches::run_service_mode_on(mode, "tcp_readiness", || {
                        Connection::connect_tcp_readiness(cfg.clone())
                    })
                    .await;
                }
                run_single_connection(
                    Connection::connect_tcp_readiness(cfg).await?,
                    mode,
                    "tcp_readiness",
                )
                .await
            }
            #[cfg(all(unix, feature = "tls"))]
            TransportKind::TlsReadiness => {
                let mut cfg = support::load_tls_config(WireLimits::standard(), tcp_opts)?;
                if single_task {
                    cfg.options.scheduling = ExecutionScheduling::Uninterrupted;
                }
                #[cfg(feature = "service")]
                if is_service {
                    return service_benches::run_service_mode_on(mode, "tls_readiness", || {
                        Connection::connect_tls_readiness(cfg.clone())
                    })
                    .await;
                }
                run_single_connection(
                    Connection::connect_tls_readiness(cfg).await?,
                    mode,
                    "tls_readiness",
                )
                .await
            }
            #[cfg(not(all(unix, feature = "tls")))]
            TransportKind::TlsReadiness => {
                Err("tls_readiness 基准仅支持 Unix 平台并需启用 tls 特性".into())
            }
            #[cfg(not(unix))]
            TransportKind::Unix | TransportKind::UnixReadiness | TransportKind::TcpReadiness => {
                Err("该基准传输模式仅支持 Unix 平台".into())
            }
        }
    })
}
