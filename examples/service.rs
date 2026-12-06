//! 服务层示例：展示同 worker 内的 `LocalPool` 并发预热、`BatchDispatcher` 批式流水线派发
//! 与 `BatchRing` 的单批及持续流式驱动。
//!
//! 运行方式（需设置 `CPG_HOST`、`CPG_PORT`、`CPG_USER`、`CPG_DATABASE`、`CPG_PASSWORD`；
//! TLS 模式还需 `CPG_TLS_CA_PEM`、`CPG_TLS_SERVER_NAME`，Unix 模式需 `CPG_UNIX_PATH`；
//! 可选传输模式：`tcp`、`tls`、`unix`）：
//!
//! ```sh
//! cargo run --locked --example service -- tcp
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

#[path = "support/mod.rs"]
#[cfg_attr(
    not(feature = "service"),
    expect(
        dead_code,
        reason = "关闭 service 特性时仅复用命令行参数解析与共享帮助文本"
    )
)]
mod support;

#[cfg(feature = "service")]
mod app {
    use std::{
        cell::Cell,
        io::{self, Write},
        num::NonZeroUsize,
    };

    use compio_postgres::{
        Connection, Error, ExecutionScheduling, Executor, PipelineControl, PipelineMemberEvent,
        PipelineOptions, PipelineSupply, PreparedStatement, ReuseState, TcpOptions, WireTransport,
        service::{
            BatchDeliverer, BatchDispatcher, BatchOperation, BatchRing, BatchRingCompleter,
            BatchRingLimits, BatchRingOp, DispatchLimits, LocalPool, PoolEntry, PoolReuse,
            PrewarmFailure, SessionHygiene, SqBatch,
        },
        types::Parameter,
    };

    use crate::support::{self, AppResult, TransportKind};

    fn scalar_result(event: PipelineMemberEvent, value: Option<i32>) -> Result<i32, Error> {
        match event {
            PipelineMemberEvent::Completed(done) if done.rows_returned == 1 => {
                value.ok_or(Error::InvalidInput("点查未返回标量值"))
            }
            PipelineMemberEvent::Completed(_) => Err(Error::InvalidInput("点查必须返回一行")),
            PipelineMemberEvent::DatabaseError(err) => Err(Error::Database(err)),
            PipelineMemberEvent::Skipped => Err(Error::InvalidInput("流水线请求已跳过")),
        }
    }

    #[derive(Debug, Clone)]
    struct ScalarOp;

    impl<T: WireTransport> BatchOperation<T, PreparedStatement> for ScalarOp {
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
            // 4 条连接共享同一单线程 worker runtime，按 8 单位协作时间片让出以兼顾同核伙伴连接公平调度。
            const COOPERATIVE_QUANTUM: NonZeroUsize = NonZeroUsize::MIN.saturating_add(7);
            let opts = PipelineOptions::per_statement(
                deliverer.max_batch_size(),
                ExecutionScheduling::cooperative(COOPERATIVE_QUANTUM),
            );
            let current_val = Cell::new(None::<i32>);
            let res = connection
                .pipeline_window(
                    opts,
                    |stage| match deliverer.try_pull() {
                        Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                        None => Ok(PipelineSupply::Pending),
                    },
                    |_i, row| {
                        current_val.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |i, ev| {
                        if !deliverer.deliver(i, scalar_result(ev, current_val.take())) {
                            return Err(Error::InvalidInput("派发结果下标无效或已交付"));
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await;

            if res.is_err() {
                deliverer.fail_remaining(|| Error::InvalidInput("批执行已中止"));
                return SessionHygiene::Quarantine;
            }
            if connection.reuse_state() == ReuseState::ProtocolIdle {
                SessionHygiene::Verified
            } else {
                SessionHygiene::Quarantine
            }
        }
    }

    struct RingScalarOp;

    impl<T: WireTransport> BatchRingOp<T, PreparedStatement> for RingScalarOp {
        type Request = i32;
        type Response = i32;
        type Error = Error;

        async fn execute_ring_batch(
            &mut self,
            connection: &mut Connection<T>,
            stmt: &mut PreparedStatement,
            batch: &mut SqBatch<'_, Self::Request>,
            completer: &mut BatchRingCompleter<'_, Self::Response, Self::Error>,
        ) -> Result<(), Error> {
            let mut idx = 0_usize;
            let depth =
                NonZeroUsize::new(batch.len().max(1)).ok_or(Error::InvalidInput("空批次"))?;
            let opts = PipelineOptions::per_statement(depth, ExecutionScheduling::Uninterrupted);
            let current_val = Cell::new(None::<i32>);
            connection
                .pipeline_window(
                    opts,
                    |stage| {
                        if let Some(&request) = batch.request(idx) {
                            idx = idx.saturating_add(1);
                            stage.push(stmt, &[Parameter::from(request)])
                        } else {
                            Ok(PipelineSupply::Exhausted)
                        }
                    },
                    |_i, row| {
                        current_val.set(Some(row.get::<i32>(0)?));
                        Ok(PipelineControl::Continue)
                    },
                    |i, ev| {
                        if !completer.complete(i, scalar_result(ev, current_val.take())) {
                            return Err(Error::InvalidInput("完成项下标无效或已被交付"));
                        }
                        Ok(PipelineControl::Continue)
                    },
                )
                .await
        }
    }

    async fn run_service_demo<T, F, Fut>(connect: F) -> AppResult
    where
        T: WireTransport,
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Connection<T>, Error>>,
    {
        let pool: LocalPool<T, PreparedStatement> = LocalPool::try_new(
            NonZeroUsize::new(4).ok_or("无效池容量")?,
            4,
            PoolReuse::VerifyOnRelease,
        )?;
        let warmed = pool
            .prewarm(|| {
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
        writeln!(io::stdout().lock(), "并发预热连接池完成：{warmed} 条热连接")?;

        // 1. BatchDispatcher：异步任务透明聚合流水线执行。
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(4).ok_or("无效 worker 数")?,
            NonZeroUsize::new(16).ok_or("无效批宽")?,
            NonZeroUsize::new(128).ok_or("无效队列容量")?,
            NonZeroUsize::new(256 * 1024).ok_or("无效字节上限")?,
        )?;
        let dispatcher = BatchDispatcher::try_new(pool.clone(), ScalarOp, limits)?;
        let mut futures = Vec::with_capacity(64);
        for i in 1_i32..=64 {
            futures.push(dispatcher.try_submit(i)?);
        }
        let mut sum = 0_i64;
        for fut in futures {
            sum = sum.saturating_add(i64::from(fut.await?));
        }
        writeln!(
            io::stdout().lock(),
            "BatchDispatcher 完成 64 并发请求，累加和 = {sum}"
        )?;
        dispatcher.close()?;

        // 2. BatchRing::drive_once：单批零 Future 双环驱动。
        let mut lease = match pool.try_acquire()? {
            Some(lease) => lease,
            None => pool.acquire().await?,
        };
        let (conn, stmt) = lease.connection_and_state();
        let mut ring: BatchRing<i32, i32, Error> = BatchRing::try_new(BatchRingLimits::new(
            NonZeroUsize::new(64).ok_or("无效 SQ 容量")?,
            NonZeroUsize::new(64).ok_or("无效 CQ 容量")?,
            NonZeroUsize::new(16).ok_or("无效单批上限")?,
        )?)?;
        for i in 1_i32..=16 {
            ring.try_push(u64::try_from(i)?, i * 10)?;
        }
        let mut ring_op = RingScalarOp;
        let driven = ring.drive_once(conn, stmt, &mut ring_op).await?;
        let mut completed = Vec::with_capacity(driven);
        let popped = ring.drain_completions(&mut completed)?;
        {
            let mut stdout = io::stdout().lock();
            for item in completed {
                let value = item.result?;
                writeln!(stdout, "请求 {} 返回 {value}", item.user_data)?;
            }
            writeln!(
                stdout,
                "BatchRing::drive_once 驱动 {driven} 条，收割 {popped} 条"
            )?;
        }

        // 3. BatchRing::drive_streaming：每次交付结果时向窗口补充请求。
        for i in 1_i32..=16 {
            ring.try_push(u64::try_from(i)?, i)?;
        }
        let mut next_id = 17_i32;
        let mut stream_sum = 0_i64;
        let mut stream_error = None;
        let current_val = Cell::new(None::<i32>);
        let stream_opts = PipelineOptions::per_statement(
            NonZeroUsize::new(16).ok_or("无效流式批宽")?,
            ExecutionScheduling::Uninterrupted,
        );
        let streamed = ring
            .drive_streaming(
                conn,
                stmt,
                stream_opts,
                |s, req, stage| stage.push(s, &[Parameter::from(*req)]),
                |_s, _idx, row| {
                    current_val.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_s, _idx, ev| Ok(scalar_result(ev, current_val.take())),
                |submitter, cq| {
                    match cq.result {
                        Ok(value) => stream_sum += i64::from(value),
                        Err(err) => {
                            stream_error.get_or_insert(err);
                        }
                    }
                    if stream_error.is_some() {
                        return PipelineControl::StopAdmission;
                    }
                    if next_id <= 32 {
                        let Ok(uid) = u64::try_from(next_id) else {
                            stream_error = Some(Error::InvalidInput("请求编号无效"));
                            return PipelineControl::StopAdmission;
                        };
                        if submitter.try_push(uid, next_id).is_err() {
                            stream_error = Some(Error::Limit("补充提交触发背压"));
                            return PipelineControl::StopAdmission;
                        }
                        next_id += 1;
                    }
                    PipelineControl::Continue
                },
            )
            .await?;
        if let Some(err) = stream_error {
            return Err(err.into());
        }
        writeln!(
            io::stdout().lock(),
            "BatchRing::drive_streaming 连续驱动 {streamed} 条，累加和 = {stream_sum}"
        )?;
        let outcome = lease.release(SessionHygiene::Verified);
        writeln!(io::stdout().lock(), "连接租约归还状态：{outcome:?}")?;

        pool.close().await?;
        Ok(())
    }

    pub(crate) fn run(kind: TransportKind) -> AppResult {
        let runtime = support::build_runtime()?;
        runtime.block_on(async move {
            match kind {
                TransportKind::Tcp => {
                    let cfg = support::load_tcp_config(TcpOptions::high_throughput())?;
                    run_service_demo(|| Connection::connect_tcp(cfg.clone())).await
                }
                #[cfg(feature = "tls")]
                TransportKind::Tls => {
                    let cfg = support::load_tls_config(TcpOptions::high_throughput())?;
                    run_service_demo(|| Connection::connect_tls(cfg.clone())).await
                }
                #[cfg(not(feature = "tls"))]
                TransportKind::Tls => {
                    Err("运行 tls 模式需要启用 tls 特性（--features tls）".into())
                }
                #[cfg(unix)]
                TransportKind::Unix => {
                    let cfg =
                        support::load_unix_config(compio_postgres::UnixOptions::high_throughput())?;
                    run_service_demo(|| Connection::connect_unix(cfg.clone())).await
                }
                #[cfg(not(unix))]
                TransportKind::Unix => Err("unix 传输模式仅支持 Unix 平台".into()),
            }
        })
    }
}

fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if args.next().is_some() {
        return support::report_error(&"仅接受最多一个传输模式参数（使用 --help 查看用法）", 2);
    }
    if matches!(first.as_deref(), Some("-h" | "--help")) {
        use std::io::Write as _;
        if let Err(err) = writeln!(
            std::io::stdout().lock(),
            "用法：cargo run --locked --example service -- [-h | --help | <传输模式>]（须启用 service 特性）\n\
             传输模式：tcp（默认）| tls（须启用 tls 特性）| unix（仅 Unix 平台）\n\
             {}",
            support::ENV_VARS_HELP
        ) {
            return support::report_error(&err, 1);
        }
        return std::process::ExitCode::SUCCESS;
    }
    let kind = match support::TransportKind::parse(first.as_deref()) {
        Ok(kind) => kind,
        Err(msg) => return support::report_error(&msg, 2),
    };
    #[cfg(feature = "service")]
    let result = app::run(kind);
    #[cfg(not(feature = "service"))]
    let result: support::AppResult = {
        let _ = kind;
        Err("运行 service 示例需要启用 service 特性（--features service）".into())
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => support::report_error(&*err, 1),
    }
}
