//! `sqlx`（直连 `PgConnection` 与 `PgPool` 连接池）对照基准客户端。
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason,
        clippy::unwrap_used,
        clippy::unwrap_in_result,
        clippy::expect_used,
        clippy::panic,
        clippy::panic_in_result_fn,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::missing_asserts_for_indexing,
        clippy::todo,
        clippy::unimplemented,
        clippy::dbg_macro,
        clippy::exit,
        clippy::mem_forget,
        clippy::empty_drop,
        clippy::infinite_loop,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::undocumented_unsafe_blocks,
        clippy::multiple_unsafe_ops_per_block
    )
)]

use bench_common::{latency, tokio_login, tokio_snapshot};

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static BENCH_GLOBAL_ALLOC: latency::CountingSystemAlloc = latency::CountingSystemAlloc;

use std::{
    io::Write,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::TryStreamExt;
use latency::{
    CSV_HEADER, LaneQuota, MeasurementClock, RunConfig, RunResult, RunWindow, SharedQuota,
    ThreadLocalLatencyCollector, Workload, build_copy_in_payload, copy_in_rows, copy_out_rows,
    diff_process, duration_nanos, elapsed_nanos, env_string, record_thread_local, sample_process,
    write_key, write_rows,
};
use sqlx::{
    ConnectOptions, Connection,
    postgres::{PgConnectOptions, PgConnection, PgPool, PgPoolOptions, PgSslMode},
};
use tokio::sync::Barrier;

use latency::SQL_READ;
use latency::SQL_WRITE;
use latency::{SQL_COPY_IN, SQL_COPY_OUT};
const VALUE: i32 = 42;

fn main() -> ExitCode {
    // 安装进程级 aws-lc-rs 默认提供方；sqlx（tls-rustls-aws-lc-rs）内部独立构造 aws-lc-rs TLS 1.3 配置（首选混合后量子组 X25519MLKEM768），
    // 并由服务端 ssl_groups 与 ssl_tls13_ciphers 统一强制后量子密钥交换与 256 位 TLS_AES_256_GCM_SHA384 对称套件。
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-sqlx", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn connect_options(workload: Workload) -> Result<PgConnectOptions, String> {
    let encrypted = matches!(workload, Workload::Tls | Workload::TlsConnect);
    let user = env_string("CPG_USER", "postgres");
    let password = std::env::var("CPG_PASSWORD").unwrap_or_default();
    let database = env_string("CPG_DATABASE", "postgres");
    if let Some(unix) = latency::unix_endpoint_from_env(encrypted)? {
        return Ok(PgConnectOptions::new_without_pgpass()
            .socket(&unix.socket_dir)
            .port(unix.port)
            .username(&user)
            .password(&password)
            .database(&database)
            .ssl_mode(PgSslMode::Disable)
            .disable_statement_logging());
    }
    let host = env_string("CPG_HOST", "127.0.0.1");
    let port = env_string("CPG_PORT", "5432")
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| "CPG_PORT 无效".to_owned())?;

    use std::net::ToSocketAddrs as _;
    let endpoint = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| "无法解析数据库端点".to_owned())?
        .next()
        .ok_or_else(|| "数据库端点为空".to_owned())?;
    let mut opts = PgConnectOptions::new_without_pgpass()
        .host(&host)
        .hostaddr(endpoint.ip())
        .port(port)
        .username(&user)
        .password(&password)
        .database(&database)
        .disable_statement_logging();
    if encrypted {
        let (server_name, pem) = latency::tls_settings()?;
        opts = opts
            .host(&server_name)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(pem);
    } else {
        opts = opts.ssl_mode(PgSslMode::Disable);
    }
    Ok(opts)
}

fn run_tls_logins(config: &RunConfig) -> Result<RunResult, String> {
    if config.client != "sqlx" {
        return Err("TLS 登录需要 SQLx 直连适配器".into());
    }
    let opts = Arc::new(connect_options(config.workload)?);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.workers)
        .enable_all()
        .build()
        .map_err(|_| "建立 Tokio runtime 失败".to_owned())?;
    latency::measure_tls_connect(config, |phase| {
        let opts = Arc::clone(&opts);
        rt.block_on(tokio_login::lanes(
            config.connections,
            phase,
            move |phase: latency::LoginPhase| {
                let opts = Arc::clone(&opts);
                phase.run(async move || {
                    let start = Instant::now();
                    let conn = PgConnection::connect_with(&opts)
                        .await
                        .map_err(|_| "TLS 登录失败".to_owned())?;
                    let nanos = elapsed_nanos(start);
                    conn.close()
                        .await
                        .map_err(|_| "关闭已认证连接失败".to_owned())?;
                    Ok(nanos)
                })
            },
        ))
    })
}

fn run(config: &RunConfig) -> Result<(), String> {
    let use_pool = config.client == "sqlx-pool" || config.workload == Workload::Concurrency;
    let result = if config.workload == Workload::TlsConnect {
        run_tls_logins(config)?
    } else {
        let collector = ThreadLocalLatencyCollector::new(config.workers);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(config.workers)
            .on_thread_start(collector.on_thread_start_hook())
            .on_thread_stop(collector.on_thread_stop_hook())
            .enable_all()
            .build()
            .map_err(|_| "创建 tokio runtime 失败".to_owned())?;
        let window = if use_pool {
            runtime.block_on(async_pool_main(config))
        } else {
            runtime.block_on(async_main(config))
        };
        runtime.shutdown_timeout(Duration::from_secs(10));
        window?.with_latency(collector.into_merged())
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{CSV_HEADER}").map_err(|_| "写入 CSV 表头失败".to_owned())?;
    latency::write_row(config, &result, &mut out)?;
    Ok(())
}

async fn async_pool_main(config: &RunConfig) -> Result<RunWindow, String> {
    let opts = connect_options(config.workload)?;
    run_pool(config, opts).await
}

async fn warm_connection_cache(conn: &mut PgConnection, workload: Workload) -> Result<(), String> {
    match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => {
            let v = sqlx::query_scalar::<_, i32>(SQL_READ)
                .bind(VALUE)
                .fetch_one(&mut *conn)
                .await
                .map_err(|_| "sqlx 预热读语句缓存失败".to_owned())?;
            if v != VALUE {
                return Err("预热查询返回值与输入不符".to_owned());
            }
        }
        Workload::Write => {
            // 使用不存在的主键 id=0 触发服务端 Parse/Describe 并写入连接本地语句缓存，不修改任何夹具行与提交计数。
            let _ = sqlx::query_as::<_, (i64, i32)>(SQL_WRITE)
                .bind(0_i64)
                .bind(0_i32)
                .bind(0_i32)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|_| "sqlx 预热写语句缓存失败".to_owned())?;
        }
        Workload::CopyIn | Workload::CopyOut | Workload::TlsConnect => {}
    }
    Ok(())
}

async fn async_main(config: &RunConfig) -> Result<RunWindow, String> {
    if config.workload != Workload::Concurrency && config.inflight != 1 {
        return Err(format!(
            "sqlx 直连仅支持 inflight=1，当前：{}",
            config.inflight
        ));
    }
    let opts = connect_options(config.workload)?;

    let mut connections = Vec::with_capacity(config.connections);
    for _ in 0..config.connections {
        let mut conn = PgConnection::connect_with(&opts)
            .await
            .map_err(|_| "sqlx 建连失败".to_owned())?;
        warm_connection_cache(&mut conn, config.workload).await?;
        connections.push(conn);
    }

    let copy_in_payload = Arc::new(if config.workload == Workload::CopyIn {
        build_copy_in_payload(copy_in_rows())
    } else {
        Vec::new()
    });
    let total_write_rows = write_rows();
    let quota = SharedQuota::from_config(config);

    // 每条直连作为独立 Tokio 任务派发到全部 worker 线程，共用每 worker 直方图（与其余客户端一致，避免按连接膨胀 RSS）。
    let start_gate = Arc::new(Barrier::new(config.connections + 1));
    let (end_gate, snapshot) = tokio_snapshot::channel();
    let warmup_failed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(config.connections);
    for (idx, mut conn) in connections.into_iter().enumerate() {
        let start_gate = Arc::clone(&start_gate);
        let end_gate = end_gate.clone();
        let warmup_failed = Arc::clone(&warmup_failed);
        let copy_in_payload = Arc::clone(&copy_in_payload);
        let mut lane_quota = quota.lane();
        let workload = config.workload;
        let total_conns = config.connections;
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;

        handles.push(tokio::spawn(async move {
            let warm_dl = Instant::now() + Duration::from_secs(warmup);
            let mut warm_quota = LaneQuota::warmup();
            let lane = LaneCtx {
                workload,
                lane_id: idx,
                total_lanes: total_conns,
                write_total: total_write_rows,
                copy_in_payload: &copy_in_payload,
            };
            let warmup_err = run_lane(&mut conn, lane, warm_dl, warm_dl, &mut warm_quota, false)
                .await
                .inspect(|(count, _)| latency::write_warmup::record(*count))
                .err();
            if warmup_err.is_some() {
                warmup_failed.store(true, Ordering::Release);
            }
            start_gate.wait().await;
            start_gate.wait().await;
            if let Some(err) = warmup_err {
                latency::mark_failure(&err);
                end_gate.finish().await;
                drop(conn.close().await);
                return Err(err);
            }
            if warmup_failed.load(Ordering::Acquire) {
                end_gate.finish().await;
                drop(conn.close().await);
                return Ok((0, 0));
            }
            let dl = Instant::now() + Duration::from_secs(seconds);
            let hard = Instant::now() + Duration::from_secs(max_seconds);
            let res = run_lane(&mut conn, lane, dl, hard, &mut lane_quota, true)
                .await
                .inspect_err(latency::mark_failure);
            end_gate.finish().await;
            drop(conn.close().await);
            res
        }));
    }

    drop(end_gate);
    start_gate.wait().await;
    if warmup_failed.load(Ordering::Acquire) {
        start_gate.wait().await;
        snapshot.wait().await;
        drop(snapshot);
        for h in handles {
            let _ = h.await.map_err(|_| "lane 异常".to_owned())??;
        }
        return Err("sqlx 预热阶段失败".to_owned());
    }
    latency::write_warmup::synchronize();
    let before = sample_process(&config.interface);
    let clock = MeasurementClock::start();
    start_gate.wait().await;
    snapshot.wait().await;
    let interval = clock.finish();
    let after = sample_process(&config.interface);
    drop(snapshot);

    let mut total_completed = 0_u64;
    let mut total_bytes = 0_u64;
    for h in handles {
        let (c, b) = h.await.map_err(|_| "lane 异常".to_owned())??;
        total_completed += c;
        total_bytes += b;
    }

    Ok(RunWindow {
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

#[derive(Clone, Copy)]
struct LaneCtx<'a> {
    workload: Workload,
    lane_id: usize,
    total_lanes: usize,
    write_total: usize,
    copy_in_payload: &'a [u8],
}

async fn run_lane(
    conn: &mut PgConnection,
    ctx: LaneCtx<'_>,
    deadline: Instant,
    hard_deadline: Instant,
    quota: &mut LaneQuota,
    measure: bool,
) -> Result<(u64, u64), String> {
    let LaneCtx {
        workload,
        lane_id,
        total_lanes,
        write_total,
        copy_in_payload,
    } = ctx;
    let mut completed = 0_u64;
    let mut payload_bytes = 0_u64;

    match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => {
            let mut start = Instant::now();
            loop {
                if !quota.should_continue_at(start, deadline, hard_deadline, completed) {
                    break;
                }
                let value = sqlx::query_scalar::<_, i32>(SQL_READ)
                    .bind(VALUE)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|_| "查询失败".to_owned())?;
                if value != VALUE {
                    return Err("查询返回值与输入不符".to_owned());
                }
                completed += 1;
                payload_bytes += 4;
                let finished = Instant::now();
                if measure {
                    record_thread_local(duration_nanos(start, finished));
                }
                start = finished;
            }
        }
        Workload::Write => {
            let mut start = Instant::now();
            loop {
                if !quota.should_continue_at(start, deadline, hard_deadline, completed) {
                    break;
                }
                let key = write_key(lane_id, completed, total_lanes, write_total);
                let mut tx = conn.begin().await.map_err(|_| "开启事务失败".to_owned())?;
                let (bal, ver): (i64, i32) = sqlx::query_as(SQL_WRITE)
                    .bind(1_i64)
                    .bind(1_i32)
                    .bind(key)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| "更新失败".to_owned())?;
                if !latency::valid_write_result(bal, ver) {
                    return Err("更新返回异常".to_owned());
                }
                tx.commit().await.map_err(|_| "提交失败".to_owned())?;
                completed += 1;
                payload_bytes += 12;
                let finished = Instant::now();
                if measure {
                    record_thread_local(duration_nanos(start, finished));
                }
                start = finished;
            }
        }
        Workload::TlsConnect => return Err("TLS 登录使用独立建连入口".into()),
        Workload::CopyIn => {
            let expected_rows = latency::usize_to_u64(copy_in_rows());
            let mut start = Instant::now();
            loop {
                if !quota.should_continue_at(start, deadline, hard_deadline, completed) {
                    break;
                }
                let mut cin = conn
                    .copy_in_raw(SQL_COPY_IN)
                    .await
                    .map_err(|_| "启动 COPY IN 失败".to_owned())?;
                cin.send(copy_in_payload)
                    .await
                    .map_err(|_| "发送 COPY IN 失败".to_owned())?;
                let confirmed = cin
                    .finish()
                    .await
                    .map_err(|_| "完成 COPY IN 失败".to_owned())?;
                if confirmed != expected_rows {
                    return Err("COPY IN 服务端确认行数不符".to_owned());
                }
                completed += expected_rows;
                payload_bytes += latency::usize_to_u64(copy_in_payload.len());
                let finished = Instant::now();
                if measure {
                    record_thread_local(duration_nanos(start, finished));
                }
                start = finished;
            }
        }
        Workload::CopyOut => {
            let expected_rows = copy_out_rows();
            let expected_bytes = latency::expected_copy_out_bytes(expected_rows)?;
            let expected_rows = latency::usize_to_u64(expected_rows);
            let mut last_ts = Instant::now();
            loop {
                if !quota.should_continue_at(last_ts, deadline, hard_deadline, completed) {
                    break;
                }
                let mut stream = conn
                    .copy_out_raw(SQL_COPY_OUT)
                    .await
                    .map_err(|_| "启动 COPY OUT 失败".to_owned())?;
                let mut bytes = 0_u64;
                let mut frames = 0_u64;
                while let Some(chunk) = stream
                    .try_next()
                    .await
                    .map_err(|_| "读取 COPY OUT 失败".to_owned())?
                {
                    if !chunk.ends_with(b"\n") {
                        return Err("COPY OUT 行缺少换行".into());
                    }
                    bytes += latency::usize_to_u64(chunk.len());
                    frames += 1;
                    if measure {
                        let now = Instant::now();
                        let ns = duration_nanos(last_ts, now);
                        last_ts = now;
                        record_thread_local(ns);
                    }
                }
                if !measure {
                    last_ts = Instant::now();
                }
                if bytes != expected_bytes || frames != expected_rows {
                    return Err("COPY OUT 数据帧数量与请求行数不符".to_owned());
                }
                completed += frames;
                payload_bytes += bytes;
            }
        }
    }
    Ok((completed, payload_bytes))
}

async fn run_pool(config: &RunConfig, opts: PgConnectOptions) -> Result<RunWindow, String> {
    let size = u32::try_from(config.connections).map_err(|_| "连接数超出 SQLx 支持范围")?;
    let pool: PgPool = PgPoolOptions::new()
        .max_connections(size)
        .min_connections(size)
        .max_lifetime(None)
        .idle_timeout(None)
        .test_before_acquire(false)
        .connect_with(opts)
        .await
        .map_err(|_| "初始化 PgPool 失败".to_owned())?;

    // 并发借出全部连接槽位并预热各连接的语句缓存，防止后台异步建连或冷槽位 Parse 落入测量窗口。
    let mut prewarm = Vec::with_capacity(config.connections);
    for _ in 0..config.connections {
        let Ok(mut conn) = pool.acquire().await else {
            drop(prewarm);
            pool.close().await;
            return Err("sqlx-pool 预热获取连接失败".to_owned());
        };
        if let Err(err) = warm_connection_cache(&mut conn, config.workload).await {
            drop(conn);
            drop(prewarm);
            pool.close().await;
            return Err(err);
        }
        prewarm.push(conn);
    }
    drop(prewarm);

    let total_tasks = config.concurrency;
    let total_write_rows = write_rows();
    let quota = SharedQuota::from_config(config);
    let start_gate = Arc::new(Barrier::new(total_tasks + 1));
    let (end_gate, snapshot) = tokio_snapshot::channel();
    let warmup_failed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(total_tasks);
    for task_id in 0..total_tasks {
        let pool = pool.clone();
        let start_gate = Arc::clone(&start_gate);
        let end_gate = end_gate.clone();
        let warmup_failed = Arc::clone(&warmup_failed);
        let mut lane_quota = quota.lane();
        let workload = config.workload;
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;
        handles.push(tokio::spawn(async move {
            let warm_dl = Instant::now() + Duration::from_secs(warmup);
            let mut iter = 0_u64;
            let mut warmup_err: Option<String> = None;
            while Instant::now() < warm_dl {
                if let Err(err) = exec_pool_once(
                    &pool,
                    workload,
                    task_id,
                    iter,
                    total_tasks,
                    total_write_rows,
                )
                .await
                {
                    warmup_err = Some(err);
                    break;
                }
                iter += 1;
            }
            latency::write_warmup::record(iter);
            if warmup_err.is_some() {
                warmup_failed.store(true, Ordering::Release);
            }
            start_gate.wait().await;
            start_gate.wait().await;
            if let Some(err) = warmup_err {
                latency::mark_failure(&err);
                end_gate.finish().await;
                return Err(err);
            }
            if warmup_failed.load(Ordering::Acquire) {
                end_gate.finish().await;
                return Ok((0, 0));
            }
            let dl = Instant::now() + Duration::from_secs(seconds);
            let hard = Instant::now() + Duration::from_secs(max_seconds);
            let mut count = 0_u64;
            let mut start = Instant::now();
            loop {
                if !lane_quota.should_continue_at(start, dl, hard, count) {
                    break;
                }
                if let Err(err) = exec_pool_once(
                    &pool,
                    workload,
                    task_id,
                    count,
                    total_tasks,
                    total_write_rows,
                )
                .await
                {
                    latency::mark_failure(&err);
                    end_gate.finish().await;
                    return Err(err);
                }
                count += 1;
                let finished = Instant::now();
                record_thread_local(duration_nanos(start, finished));
                start = finished;
            }
            end_gate.finish().await;
            let bytes = if workload == Workload::Write {
                count * 12
            } else {
                count * 4
            };
            Ok::<(u64, u64), String>((count, bytes))
        }));
    }

    drop(end_gate);
    start_gate.wait().await;
    if warmup_failed.load(Ordering::Acquire) {
        start_gate.wait().await;
        snapshot.wait().await;
        drop(snapshot);
        for h in handles {
            let _ = h.await.map_err(|_| "task 失败".to_owned())??;
        }
        pool.close().await;
        return Err("sqlx-pool 预热阶段失败".to_owned());
    }
    latency::write_warmup::synchronize();
    let before = sample_process(&config.interface);
    let clock = MeasurementClock::start();
    start_gate.wait().await;
    snapshot.wait().await;
    let interval = clock.finish();
    let after = sample_process(&config.interface);
    drop(snapshot);

    let mut total_completed = 0_u64;
    let mut total_bytes = 0_u64;
    for h in handles {
        let (c, b) = h.await.map_err(|_| "task 失败".to_owned())??;
        total_completed += c;
        total_bytes += b;
    }
    pool.close().await;

    Ok(RunWindow {
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

async fn exec_pool_once(
    pool: &PgPool,
    workload: Workload,
    task_id: usize,
    iter: u64,
    total_tasks: usize,
    total_write_rows: usize,
) -> Result<(), String> {
    match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => {
            let mut conn = pool
                .acquire()
                .await
                .map_err(|_| "获取连接失败".to_owned())?;
            let v = sqlx::query_scalar::<_, i32>(SQL_READ)
                .bind(VALUE)
                .fetch_one(&mut *conn)
                .await
                .map_err(|_| "池查询失败".to_owned())?;
            if v != VALUE {
                return Err("返回值不符".to_owned());
            }
        }
        Workload::Write => {
            let key = write_key(task_id, iter, total_tasks, total_write_rows);
            let mut tx = pool.begin().await.map_err(|_| "开启事务失败".to_owned())?;
            let (bal, ver): (i64, i32) = sqlx::query_as(SQL_WRITE)
                .bind(1_i64)
                .bind(1_i32)
                .bind(key)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| "更新失败".to_owned())?;
            if !latency::valid_write_result(bal, ver) {
                return Err("更新返回异常".to_owned());
            }
            tx.commit().await.map_err(|_| "提交失败".to_owned())?;
        }
        _ => return Err("sqlx-pool 仅支持 read/write/tls/concurrency".to_owned()),
    }
    Ok(())
}
