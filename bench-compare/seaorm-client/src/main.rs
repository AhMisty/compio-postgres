//! sea-orm 2.0（PostgreSQL 异步 ORM，经由参数化预处理 SQL 路径）对照基准客户端。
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
    net::ToSocketAddrs,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use latency::{
    CSV_HEADER, MeasurementClock, RunConfig, RunWindow, SQL_COPY_IN, SQL_COPY_OUT, SharedQuota,
    ThreadLocalLatencyCollector, Workload, build_copy_in_payload, copy_in_rows, copy_out_rows,
    diff_process, duration_nanos, elapsed_nanos, env_string, expected_copy_out_bytes,
    record_thread_local, sample_process, tls_settings, write_key, write_rows,
};
use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend,
    SqlxPostgresConnector, Statement, TransactionTrait,
};
use tokio::sync::Barrier;

use latency::SQL_READ;
use latency::SQL_WRITE;
const VALUE: i32 = 42;

fn main() -> ExitCode {
    // 安装进程级 aws-lc-rs 默认提供方；SeaORM 底层的 sqlx（tls-rustls-aws-lc-rs）独立构造 aws-lc-rs TLS 1.3 配置（首选混合后量子组 X25519MLKEM768），
    // 并由服务端 ssl_groups 与 ssl_tls13_ciphers 统一强制后量子密钥交换与 256 位 TLS_AES_256_GCM_SHA384 对称套件。
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-seaorm", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn pg_connect_options(tls: bool) -> Result<sqlx::postgres::PgConnectOptions, String> {
    use sqlx::{
        ConnectOptions as _,
        postgres::{PgConnectOptions, PgSslMode},
    };
    let database = env_string("CPG_DATABASE", "postgres");
    let username = env_string("CPG_USER", "postgres");
    let password = std::env::var("CPG_PASSWORD").unwrap_or_default();
    if let Some(unix) = latency::unix_endpoint_from_env(tls)? {
        return Ok(PgConnectOptions::new_without_pgpass()
            .disable_statement_logging()
            .socket(&unix.socket_dir)
            .port(unix.port)
            .database(&database)
            .username(&username)
            .password(&password)
            .ssl_mode(PgSslMode::Disable));
    }
    let host = env_string("CPG_HOST", "127.0.0.1");
    let port = env_string("CPG_PORT", "5432")
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or("无效的数据库端口")?;
    let endpoint = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| "无法解析数据库端点")?
        .next()
        .ok_or("数据库端点为空")?;
    let mut pg = PgConnectOptions::new_without_pgpass()
        .disable_statement_logging()
        .host(&host)
        .hostaddr(endpoint.ip())
        .port(port)
        .database(&database)
        .username(&username)
        .password(&password);
    if tls {
        let (name, pem) = tls_settings().map_err(|_| "无法读取 TLS 配置")?;
        pg = pg
            .host(&name)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(pem);
    } else {
        pg = pg.ssl_mode(PgSslMode::Disable);
    }
    Ok(pg)
}

fn connection_options(tls: bool, connections: usize) -> Result<ConnectOptions, String> {
    let pg = pg_connect_options(tls)?;
    let size = u32::try_from(connections).map_err(|_| "连接池上限超出范围")?;
    // 占位 URL 显式包含凭据与主机，避免 sea-orm 在应用 map_sqlx_postgres_opts 前触发多余的 whoami / ~/.pgpass 探测。
    let mut options = ConnectOptions::new("postgres://u:p@127.0.0.1/d");
    options
        .max_connections(size)
        .min_connections(size)
        .max_lifetime(None)
        .idle_timeout(None)
        .test_before_acquire(false)
        .sqlx_logging(false)
        .map_sqlx_postgres_opts(move |_| pg.clone());
    Ok(options)
}

fn login(config: &RunConfig, rt: &tokio::runtime::Runtime) -> Result<latency::RunResult, String> {
    use sqlx::postgres::PgPoolOptions;
    // SeaORM 对 PostgreSQL 的公开连接句柄是池；每次直接用预构造的 PgConnectOptions 建立单连接池并包装为 DatabaseConnection，
    // 避免反复解析占位 URL 触发多余的 whoami 与 ~/.pgpass 文件系统调用。
    let pg = pg_connect_options(true)?;
    latency::measure_tls_connect(config, |phase| {
        rt.block_on(tokio_login::lanes(config.connections, phase, |lane| {
            let pg = pg.clone();
            async move {
                lane.run(async move || {
                    let start = Instant::now();
                    let pool = PgPoolOptions::new()
                        .max_connections(1)
                        .min_connections(0)
                        .max_lifetime(None)
                        .idle_timeout(None)
                        .test_before_acquire(false)
                        .connect_with(pg.clone())
                        .await
                        .map_err(|_| "SeaORM TLS 登录失败")?;
                    let db = SqlxPostgresConnector::from_sqlx_postgres_pool(pool);
                    let ns = elapsed_nanos(start);
                    db.close().await.map_err(|_| "SeaORM 连接关闭失败")?;
                    Ok(ns)
                })
                .await
            }
        }))
    })
}

struct CopyFixture {
    rows: usize,
    bytes: u64,
    payload: Vec<u8>,
}

impl CopyFixture {
    fn new(config: &RunConfig) -> Result<Option<Self>, String> {
        if !matches!(config.workload, Workload::CopyIn | Workload::CopyOut) {
            return Ok(None);
        }
        if config.client != "seaorm-sqlx-copy"
            || config.inflight != 1
            || config.connections != config.concurrency
        {
            return Err("SeaORM COPY 需要 seaorm-sqlx-copy、D=1 且每条连接一个任务".into());
        }
        if config.workload == Workload::CopyIn {
            let rows = copy_in_rows();
            let payload = build_copy_in_payload(rows);
            Ok(Some(Self {
                rows,
                bytes: latency::usize_to_u64(payload.len()),
                payload,
            }))
        } else {
            let rows = copy_out_rows();
            Ok(Some(Self {
                rows,
                bytes: expected_copy_out_bytes(rows)?,
                payload: Vec::new(),
            }))
        }
    }
}

fn run(config: &RunConfig) -> Result<(), String> {
    let expected_mode = if matches!(config.workload, Workload::CopyIn | Workload::CopyOut) {
        "seaorm-sqlx-copy"
    } else {
        "seaorm"
    };
    if config.client != expected_mode {
        return Err(format!("此工作负载需要 {expected_mode} 模式"));
    }
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.worker_threads(config.workers).enable_all();
    let collector = (config.workload != Workload::TlsConnect)
        .then(|| ThreadLocalLatencyCollector::new(config.workers));
    if let Some(stats) = &collector {
        builder
            .on_thread_start(stats.on_thread_start_hook())
            .on_thread_stop(stats.on_thread_stop_hook());
    }
    let runtime = builder
        .build()
        .map_err(|_| "创建 tokio runtime 失败".to_owned())?;
    let result = if let Some(collector) = collector {
        let window = runtime.block_on(async_main(config));
        runtime.shutdown_timeout(Duration::from_secs(10));
        window?.with_latency(collector.into_merged())
    } else {
        login(config, &runtime)?
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{CSV_HEADER}").map_err(|_| "无法写 CSV 表头")?;
    latency::write_row(config, &result, &mut out)?;
    Ok(())
}

async fn prewarm_seaorm_pool(db: &DatabaseConnection, config: &RunConfig) -> Result<(), String> {
    let raw_pool = db.get_postgres_connection_pool();
    let mut prewarm = Vec::with_capacity(config.connections);
    for _ in 0..config.connections {
        let mut conn = raw_pool
            .acquire()
            .await
            .map_err(|_| "sea-orm 预热获取连接失败".to_owned())?;
        match config.workload {
            Workload::Read | Workload::Tls | Workload::Concurrency => {
                let got = sqlx::query_scalar::<_, i32>(SQL_READ)
                    .bind(VALUE)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|_| "sea-orm 预热读语句缓存失败".to_owned())?;
                if got != VALUE {
                    return Err("sea-orm 预热查询返回值不符".to_owned());
                }
            }
            Workload::Write => {
                // 使用不存在的主键 id=0 预热每条底层连接的写语句缓存，不产生数据修改或提交计数。
                let _ = sqlx::query_as::<_, (i64, i32)>(SQL_WRITE)
                    .bind(0_i64)
                    .bind(0_i32)
                    .bind(0_i32)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|_| "sea-orm 预热写语句缓存失败".to_owned())?;
            }
            Workload::CopyIn | Workload::CopyOut | Workload::TlsConnect => {}
        }
        prewarm.push(conn);
    }
    drop(prewarm);
    Ok(())
}

async fn async_main(config: &RunConfig) -> Result<RunWindow, String> {
    let opts = connection_options(config.workload == Workload::Tls, config.connections)?;
    let copy = CopyFixture::new(config)?.map(Arc::new);
    let db = Database::connect(opts)
        .await
        .map_err(|_| "sea-orm 建连失败".to_owned())?;
    if let Err(err) = prewarm_seaorm_pool(&db, config).await {
        drop(db.close().await);
        return Err(err);
    }

    let total_tasks = config.concurrency;
    let total_write_rows = write_rows();
    let quota = SharedQuota::from_config(config);
    let start_gate = Arc::new(Barrier::new(total_tasks + 1));
    let (end_gate, snapshot) = tokio_snapshot::channel();
    let warmup_failed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(total_tasks);
    for task_id in 0..total_tasks {
        let db = db.clone();
        let mut lane_quota = quota.lane();

        let start_gate = Arc::clone(&start_gate);
        let end_gate = end_gate.clone();
        let warmup_failed = Arc::clone(&warmup_failed);
        let lane = Lane {
            workload: config.workload,
            task_id,
            total_tasks,
            total_write_rows,
            fixture: copy.clone(),
        };
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;
        handles.push(tokio::spawn(async move {
            // seaorm-sqlx-copy 与其余 COPY 客户端一致：每条 lane 在预热前租借并复用同一连接，
            // 避免每批归还连接触发 sqlx 0.9 的后台 ping 往返并污染单批计时窗口。
            let mut copy_conn = if matches!(lane.workload, Workload::CopyIn | Workload::CopyOut) {
                match db.get_postgres_connection_pool().acquire().await {
                    Ok(conn) => Some(conn),
                    Err(_) => {
                        latency::write_warmup::record(0);
                        warmup_failed.store(true, Ordering::Release);
                        start_gate.wait().await;
                        start_gate.wait().await;
                        let err = "无法租借 SeaORM 连接".to_owned();
                        latency::mark_failure(&err);
                        end_gate.finish().await;
                        return Err(err);
                    }
                }
            } else {
                None
            };
            let warm_dl = Instant::now() + Duration::from_secs(warmup);
            let mut iter = 0_u64;
            let mut warmup_err: Option<String> = None;
            while Instant::now() < warm_dl {
                if let Err(err) = exec_once(&db, copy_conn.as_deref_mut(), &lane, iter, None).await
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
                drop(copy_conn);
                latency::mark_failure(&err);
                end_gate.finish().await;
                return Err(err);
            }
            if warmup_failed.load(Ordering::Acquire) {
                drop(copy_conn);
                end_gate.finish().await;
                return Ok((0, 0));
            }
            let dl = Instant::now() + Duration::from_secs(seconds);
            let hard = Instant::now() + Duration::from_secs(max_seconds);
            let mut count = 0_u64;
            let mut bytes = 0_u64;
            let mut start = Instant::now();
            loop {
                if !lane_quota.should_continue_at(start, dl, hard, count) {
                    break;
                }
                match exec_once(&db, copy_conn.as_deref_mut(), &lane, count, Some(start)).await {
                    Ok((items, payload, next_ts)) => {
                        count += items;
                        bytes += payload;
                        start = next_ts;
                    }
                    Err(err) => {
                        drop(copy_conn);
                        latency::mark_failure(&err);
                        end_gate.finish().await;
                        return Err(err);
                    }
                }
            }
            end_gate.finish().await;
            drop(copy_conn);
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
            let _ = h.await.map_err(|_| "task 异常".to_owned())??;
        }
        drop(db.close().await);
        return Err("sea-orm 预热阶段失败".to_owned());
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
        let (c, b) = h.await.map_err(|_| "task 异常".to_owned())??;
        total_completed += c;
        total_bytes += b;
    }
    db.close().await.map_err(|_| "SeaORM 连接关闭失败")?;

    Ok(RunWindow {
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

struct Lane {
    workload: Workload,
    task_id: usize,
    total_tasks: usize,
    total_write_rows: usize,
    fixture: Option<Arc<CopyFixture>>,
}

async fn exec_once(
    db: &DatabaseConnection,
    copy_conn: Option<&mut sqlx::PgConnection>,
    lane: &Lane,
    iter: u64,
    start: Option<Instant>,
) -> Result<(u64, u64, Instant), String> {
    let workload = lane.workload;
    match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => {
            let stmt =
                Statement::from_sql_and_values(DbBackend::Postgres, SQL_READ, [VALUE.into()]);
            let row = db
                .query_one_raw(stmt)
                .await
                .map_err(|_| "sea-orm 查询失败".to_owned())?
                .ok_or("未返回行")?;
            let v: i32 = row.try_get_by_index(0).map_err(|_| "读列失败".to_owned())?;
            if v != VALUE {
                return Err("返回值不符".to_owned());
            }
        }
        Workload::Write => {
            let key = write_key(lane.task_id, iter, lane.total_tasks, lane.total_write_rows);
            let txn = db
                .begin()
                .await
                .map_err(|_| "sea-orm 开启事务失败".to_owned())?;
            let stmt = Statement::from_sql_and_values(
                DbBackend::Postgres,
                SQL_WRITE,
                [1_i64.into(), 1_i32.into(), key.into()],
            );
            let row = match txn.query_one_raw(stmt).await {
                Ok(Some(row)) => row,
                Ok(None) => {
                    drop(txn.rollback().await);
                    return Err("更新未返回行".to_owned());
                }
                Err(_) => {
                    drop(txn.rollback().await);
                    return Err("sea-orm 更新失败".to_owned());
                }
            };
            let bal: i64 = match row.try_get_by_index(0) {
                Ok(v) => v,
                Err(_) => {
                    drop(txn.rollback().await);
                    return Err("读取余额失败".to_owned());
                }
            };
            let ver: i32 = match row.try_get_by_index(1) {
                Ok(v) => v,
                Err(_) => {
                    drop(txn.rollback().await);
                    return Err("读取版本失败".to_owned());
                }
            };
            if !latency::valid_write_result(bal, ver) {
                drop(txn.rollback().await);
                return Err("更新返回值不符".to_owned());
            }
            txn.commit()
                .await
                .map_err(|_| "sea-orm 提交事务失败".to_owned())?;
        }
        Workload::CopyIn | Workload::CopyOut => {
            let fixture = lane.fixture.as_deref().ok_or("缺少 COPY 夹具")?;
            let conn = copy_conn.ok_or("缺少 SeaORM COPY 连接")?;
            if workload == Workload::CopyIn {
                let mut sink = conn
                    .copy_in_raw(SQL_COPY_IN)
                    .await
                    .map_err(|_| "启动 COPY IN 失败")?;
                sink.send(fixture.payload.as_slice())
                    .await
                    .map_err(|_| "发送 COPY IN 失败")?;
                let rows = sink.finish().await.map_err(|_| "结束 COPY IN 失败")?;
                if rows != latency::usize_to_u64(fixture.rows) {
                    return Err("COPY IN 确认行数不符".into());
                }
                let finished = Instant::now();
                if let Some(t0) = start {
                    record_thread_local(duration_nanos(t0, finished));
                }
                return Ok((latency::usize_to_u64(fixture.rows), fixture.bytes, finished));
            }
            let mut last = start;
            let mut stream = conn
                .copy_out_raw(SQL_COPY_OUT)
                .await
                .map_err(|_| "启动 COPY OUT 失败")?;
            let mut frames = 0;
            let mut bytes = 0;
            while let Some(frame) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
                let row = frame.map_err(|_| "读取 COPY OUT 失败")?;
                if row.last() != Some(&b'\n') {
                    return Err("COPY OUT 行无换行结尾".into());
                }
                if let Some(prev) = last {
                    let now = Instant::now();
                    record_thread_local(duration_nanos(prev, now));
                    last = Some(now);
                }
                frames += 1;
                bytes += latency::usize_to_u64(row.len());
            }
            if frames != latency::usize_to_u64(fixture.rows) || bytes != fixture.bytes {
                return Err("COPY OUT 行数或字节数不符".into());
            }
            return Ok((frames, bytes, last.unwrap_or_else(Instant::now)));
        }
        _ => return Err("不支持此 SeaORM 工作负载".into()),
    }
    let finished = Instant::now();
    if let Some(t0) = start {
        record_thread_local(duration_nanos(t0, finished));
    }
    Ok((
        1,
        if workload == Workload::Write { 12 } else { 4 },
        finished,
    ))
}
