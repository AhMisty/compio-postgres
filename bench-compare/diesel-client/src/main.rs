//! diesel-async（AsyncPgConnection 与 deadpool 池化）对照基准客户端。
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

use bench_common::{latency, pqc_tls, tokio_login, tokio_snapshot};

#[cfg(feature = "libpq-copy")]
mod native_copy;

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static BENCH_GLOBAL_ALLOC: latency::CountingSystemAlloc = latency::CountingSystemAlloc;

use std::{
    io::Write,
    net::{SocketAddr, ToSocketAddrs},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use diesel::prelude::*;
diesel::table! {
    cpg_bench_read (id) {
        id -> Int4,
        val -> Int4,
    }
}
use diesel_async::pooled_connection::{
    AsyncDieselConnectionManager, ManagerConfig, RecyclingMethod, deadpool::Pool,
};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use latency::{
    CSV_HEADER, MeasurementClock, RunConfig, RunWindow, SharedQuota, ThreadLocalLatencyCollector,
    Workload, diff_process, duration_nanos, elapsed_nanos, env_string, record_thread_local,
    sample_process, tls_settings, write_key, write_rows,
};
use tokio::sync::Barrier;
use tokio_postgres::{NoTls, config::ChannelBinding, tls::MakeTlsConnect};
use tokio_postgres_rustls::MakeRustlsConnect;

diesel::table! {
    cpg_bench_tx (id) {
        id -> Int4,
        bal -> Int8,
        ver -> Int4,
        note -> Text,
    }
}

const VALUE: i32 = 42;

#[diesel::dsl::auto_type]
fn update_balance(key: i32) -> _ {
    diesel::dsl::update(cpg_bench_tx::table.find(key))
        .set((
            cpg_bench_tx::bal.eq(cpg_bench_tx::bal + 1_i64),
            cpg_bench_tx::ver.eq(cpg_bench_tx::ver + 1_i32),
        ))
        .returning((cpg_bench_tx::bal, cpg_bench_tx::ver))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-diesel", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

enum Endpoint {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(latency::UnixEndpoint),
}

struct LoginConfig {
    endpoint: Endpoint,
    pg: tokio_postgres::Config,
    tls: Option<(String, MakeRustlsConnect, Arc<pqc_tls::Mlkem1024Verifier>)>,
}

impl LoginConfig {
    fn load(tls: bool) -> Result<Self, String> {
        let mut pg = tokio_postgres::Config::new();
        pg.user(env_string("CPG_USER", "postgres"))
            .password(std::env::var("CPG_PASSWORD").unwrap_or_default())
            .dbname(env_string("CPG_DATABASE", "postgres"));
        if let Some(unix) = latency::unix_endpoint_from_env(tls)? {
            #[cfg(unix)]
            {
                pg.host(&unix.socket_dir)
                    .port(unix.port)
                    .ssl_mode(tokio_postgres::config::SslMode::Disable);
                return Ok(Self {
                    endpoint: Endpoint::Unix(unix),
                    pg,
                    tls: None,
                });
            }
            #[cfg(not(unix))]
            {
                drop(unix);
                return Err("Unix 域套接字仅支持 Unix 平台".into());
            }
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
        let tls = if tls {
            let (name, pem) = tls_settings().map_err(|_| "无法读取 TLS 配置")?;
            let (config, verifier) = pqc_tls::build_pure_pqc_client_config_verified(&pem)?;
            pg.ssl_mode(tokio_postgres::config::SslMode::Require)
                .channel_binding(ChannelBinding::Require);
            Some((name, MakeRustlsConnect::new(config), verifier))
        } else {
            pg.ssl_mode(tokio_postgres::config::SslMode::Disable);
            None
        };
        Ok(Self {
            endpoint: Endpoint::Tcp(endpoint),
            pg,
            tls,
        })
    }

    async fn connect(
        &self,
    ) -> Result<
        (
            AsyncPgConnection,
            tokio::task::JoinHandle<Result<(), tokio_postgres::Error>>,
        ),
        String,
    > {
        let (client, driver) = match &self.endpoint {
            #[cfg(unix)]
            Endpoint::Unix(unix) => {
                let socket = tokio::net::UnixStream::connect(&unix.socket_path)
                    .await
                    .map_err(|_| "Unix 套接字连接失败")?;
                let (client, connection) = self
                    .pg
                    .connect_raw(socket, NoTls)
                    .await
                    .map_err(|_| "Unix 明文登录失败")?;
                (client, tokio::spawn(connection))
            }
            Endpoint::Tcp(endpoint) => {
                let socket = tokio::net::TcpStream::connect(*endpoint)
                    .await
                    .map_err(|_| "TCP 连接失败")?;
                socket
                    .set_nodelay(true)
                    .map_err(|_| "无法设置 TCP_NODELAY")?;
                if let Some((name, connector, verifier)) = &self.tls {
                    let tls = MakeTlsConnect::<tokio::net::TcpStream>::make_tls_connect(
                        &mut connector.clone(),
                        name,
                    )
                    .map_err(|_| "无法配置 TLS 服务端名称")?;
                    let (client, connection) = self
                        .pg
                        .connect_raw(socket, tls)
                        .await
                        .map_err(|_| "TLS 登录失败")?;
                    if let Err(err) = verifier.verify_handshake() {
                        drop(client);
                        drop(connection.await);
                        return Err(err);
                    }
                    (client, tokio::spawn(connection))
                } else {
                    let (client, connection) = self
                        .pg
                        .connect_raw(socket, NoTls)
                        .await
                        .map_err(|_| "明文登录失败")?;
                    (client, tokio::spawn(connection))
                }
            }
        };
        // Diesel 在此完成其必需的时区和客户端编码设置。
        match AsyncPgConnection::try_from(client).await {
            Ok(db) => Ok((db, driver)),
            Err(_) => {
                drop(driver.await);
                Err("Diesel 会话设置失败".into())
            }
        }
    }
}

fn login(config: &RunConfig, rt: &tokio::runtime::Runtime) -> Result<latency::RunResult, String> {
    let settings = Arc::new(LoginConfig::load(true)?);
    latency::measure_tls_connect(config, |phase| {
        rt.block_on(tokio_login::lanes(config.connections, phase, |lane| {
            let settings = Arc::clone(&settings);
            async move {
                lane.run(async move || {
                    let start = Instant::now();
                    let (db, driver) = settings.connect().await?;
                    let ns = elapsed_nanos(start);
                    drop(db);
                    driver
                        .await
                        .map_err(|_| "连接驱动任务退出")?
                        .map_err(|_| "连接关闭失败")?;
                    Ok(ns)
                })
                .await
            }
        }))
    })
}

fn run(config: &RunConfig) -> Result<(), String> {
    let expected_mode = if matches!(config.workload, Workload::CopyIn | Workload::CopyOut) {
        "diesel-sync-copy"
    } else {
        "diesel"
    };
    if config.client != expected_mode {
        return Err(format!("此工作负载需要 {expected_mode} 模式"));
    }
    if matches!(config.workload, Workload::CopyIn | Workload::CopyOut) {
        #[cfg(feature = "libpq-copy")]
        {
            return emit(config, native_copy::run(config)?);
        }
        #[cfg(not(feature = "libpq-copy"))]
        {
            return Err("同步 Diesel COPY 需要 libpq-copy 特性".into());
        }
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
    emit(config, result)
}

fn emit(config: &RunConfig, result: latency::RunResult) -> Result<(), String> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{CSV_HEADER}").map_err(|_| "无法写 CSV 表头")?;
    latency::write_row(config, &result, &mut out)?;
    Ok(())
}

async fn async_main(config: &RunConfig) -> Result<RunWindow, String> {
    let settings = Arc::new(LoginConfig::load(config.workload == Workload::Tls)?);
    let total_tasks = config.concurrency;
    let total_write_rows = write_rows();
    let quota = SharedQuota::from_config(config);
    let start_gate = Arc::new(Barrier::new(total_tasks + 1));
    let (end_gate, snapshot) = tokio_snapshot::channel();
    let warmup_failed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(total_tasks);
    let mut direct_drivers = Vec::new();

    let mut lanes = Vec::with_capacity(total_tasks);
    if config.workload == Workload::Concurrency {
        let mut manager_cfg = ManagerConfig::default();
        manager_cfg.recycling_method = RecyclingMethod::Fast;
        manager_cfg.custom_setup = Box::new(move |_| {
            let settings = Arc::clone(&settings);
            Box::pin(async move {
                let (db, driver) = settings
                    .connect()
                    .await
                    .map_err(ConnectionError::BadConnection)?;
                // 池拥有 Client，归还或关闭连接时由该驱动处理 Terminate。
                drop(driver);
                Ok(db)
            })
        });
        let mgr =
            AsyncDieselConnectionManager::<AsyncPgConnection>::new_with_config("", manager_cfg);
        let pool = Pool::builder(mgr)
            .max_size(config.connections)
            .build()
            .map_err(|_| "建立 diesel 连接池失败".to_owned())?;

        // 预热全部连接槽。
        let mut prewarm = Vec::with_capacity(config.connections);
        for _ in 0..config.connections {
            let conn = pool
                .get()
                .await
                .map_err(|_| "diesel 预热连接失败".to_owned())?;
            read_value(&conn).await?;
            prewarm.push(conn);
        }
        drop(prewarm);

        lanes.extend((0..total_tasks).map(|_| Lane::Pool(pool.clone())));
    } else {
        for _ in 0..config.connections {
            let (mut conn, driver) = settings.connect().await?;
            direct_drivers.push(driver);
            if config.workload == Workload::Write {
                match update_balance(0).get_result::<(i64, i32)>(&mut conn).await {
                    Ok(_) | Err(diesel::result::Error::NotFound) => {}
                    Err(_) => return Err("diesel 预热写语句缓存失败".to_owned()),
                }
                lanes.push(Lane::Write(Box::new(conn)));
            } else {
                // 在派生任务前填充连接自身的语句缓存。每个任务只保留一个未完成查询，
                // 每条物理连接上的 D 个独立任务由 diesel-async 原生流水线驱动。
                read_value(&conn).await?;
                let conn = Arc::new(conn);
                lanes.extend((0..config.inflight).map(|_| Lane::Read(Arc::clone(&conn))));
            }
        }
    }

    for (task_id, mut lane) in lanes.into_iter().enumerate() {
        let start_gate = Arc::clone(&start_gate);
        let end_gate = end_gate.clone();
        let warmup_failed = Arc::clone(&warmup_failed);
        let mut lane_quota = quota.lane();
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;
        handles.push(tokio::spawn(async move {
            let warm_dl = Instant::now() + Duration::from_secs(warmup);
            let mut iter = 0_u64;
            let mut warmup_err: Option<String> = None;
            while Instant::now() < warm_dl {
                if let Err(err) = lane
                    .execute(task_id, iter, total_tasks, total_write_rows)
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
                if let Err(err) = lane
                    .execute(task_id, count, total_tasks, total_write_rows)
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
            let bytes = if matches!(lane, Lane::Write(_)) {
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
            let _ = h.await.map_err(|_| "task 异常".to_owned())??;
        }
        return Err("diesel 预热阶段失败".to_owned());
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
    for drv in direct_drivers {
        drop(drv.await);
    }

    Ok(RunWindow {
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

async fn read_value(mut conn: &AsyncPgConnection) -> Result<(), String> {
    let val = cpg_bench_read::table
        .find(VALUE)
        .select(cpg_bench_read::val)
        .get_result::<i32>(&mut conn)
        .await
        .map_err(|_| "diesel 查询失败".to_owned())?;
    if val != VALUE {
        return Err("返回值不符".to_owned());
    }
    Ok(())
}

enum Lane {
    Read(Arc<AsyncPgConnection>),
    Write(Box<AsyncPgConnection>),
    Pool(Pool<AsyncPgConnection>),
}

impl Lane {
    async fn execute(
        &mut self,
        task_id: usize,
        iter: u64,
        total_tasks: usize,
        total_write_rows: usize,
    ) -> Result<(), String> {
        match self {
            Self::Read(conn) => read_value(conn).await,
            Self::Pool(pool) => {
                let conn = pool.get().await.map_err(|_| "获取连接失败".to_owned())?;
                read_value(&conn).await
            }
            Self::Write(conn) => {
                let key = write_key(task_id, iter, total_tasks, total_write_rows);
                conn.transaction(async move |c| {
                    let (bal, ver): (i64, i32) = update_balance(key).get_result(c).await?;
                    if !latency::valid_write_result(bal, ver) {
                        return Err(diesel::result::Error::RollbackTransaction);
                    }
                    Ok(())
                })
                .await
                .map_err(|_| "diesel 事务更新失败".to_owned())?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn driver_sql_matches_the_diesel_update_and_bind_order() {
        let query = super::update_balance(42);
        let observed = diesel::debug_query::<diesel::pg::Pg, _>(&query).to_string();
        assert_eq!(
            observed,
            format!("{} -- binds: [1, 1, 42]", super::latency::SQL_WRITE)
        );
    }
}
