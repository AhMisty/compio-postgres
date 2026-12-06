//! tokio-postgres 对照基准客户端。
//!
//! 支持以下显式对照模式（均通过 `CPG_CLIENT_MODE` 指定）：
//! - `tokio`：多线程直连流水线（单条独立 `Sync`，与 `compio` 同口径）；
//! - `tokio-tpc`：thread-per-core `LocalSet` 直连流水线（单条独立 `Sync`，与 `compio` 同口径）；
//! - `deadpool`：`deadpool-postgres` 独占借还连接池（`inflight=1`，与 `compio-pool` 同口径）；
//! - `tokio-mux`：多线程共享 `Arc<Client>` 多路复用（每连接有界 `inflight`，与 `compio-service` 同口径）；
//! - `tokio-tpc-mux`：thread-per-core `LocalSet` 共享 `Rc<Client>` 多路复用（与 `compio-service` 同架构同口径）。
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

use bench_common::{latency, local_sync, pqc_tls, tokio_login, tokio_snapshot};

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static BENCH_GLOBAL_ALLOC: latency::CountingSystemAlloc = latency::CountingSystemAlloc;

use std::{
    cell::RefCell,
    io::Write,
    net::{SocketAddr, ToSocketAddrs},
    process::ExitCode,
    rc::Rc,
    sync::{
        Arc, Barrier as ThreadBarrier,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use deadpool_postgres::{
    ChannelBinding as DeadpoolChannelBinding, Config as DeadpoolConfig, ManagerConfig, Pool,
    RecyclingMethod, Runtime as DeadpoolRuntime, SslMode as DeadpoolSslMode,
};
use futures_util::{SinkExt, TryStreamExt};
use latency::{
    CSV_HEADER, LaneQuota, Latency, MeasurementClock, RunConfig, RunResult, RunWindow, SharedQuota,
    ThreadLocalLatencyCollector, Workload, build_copy_in_payload, copy_in_rows, copy_out_rows,
    diff_process, distribute, duration_nanos, elapsed_nanos, env_string, record_thread_local,
    sample_process, tls_settings, write_key, write_rows,
};
use tokio::sync::{Barrier as AsyncBarrier, Semaphore};
use tokio_postgres::{
    Client, NoTls, Statement,
    config::{ChannelBinding, SslMode},
    tls::MakeTlsConnect,
    types::Type,
};
use tokio_postgres_rustls::MakeRustlsConnect;

use latency::SQL_READ;
use latency::SQL_WRITE;
use latency::{SQL_COPY_IN, SQL_COPY_OUT};
const VALUE: i32 = 42;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-tokio", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[derive(Clone)]
struct PgParams {
    host: String,
    port: u16,
    address: Option<SocketAddr>,
    unix: Option<latency::UnixEndpoint>,
    user: String,
    password: String,
    database: String,
}

fn pg_params(encrypted: bool) -> Result<PgParams, String> {
    let unix = latency::unix_endpoint_from_env(encrypted)?;
    let (host, port, address) = if let Some(ref endpoint) = unix {
        (endpoint.socket_dir.clone(), endpoint.port, None)
    } else {
        let host = env_string("CPG_HOST", "127.0.0.1");
        let port = env_string("CPG_PORT", "5432")
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| "CPG_PORT 无效".to_owned())?;
        let resolved = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| "无法解析数据库端点".to_owned())?
            .next()
            .ok_or_else(|| "数据库端点为空".to_owned())?;
        (host, port, Some(resolved))
    };
    let user = env_string("CPG_USER", "postgres");
    let password = std::env::var("CPG_PASSWORD").unwrap_or_default();
    let database = env_string("CPG_DATABASE", "postgres");
    Ok(PgParams {
        host,
        port,
        address,
        unix,
        user,
        password,
        database,
    })
}

fn make_tls_connector()
-> Result<(MakeRustlsConnect, String, Arc<pqc_tls::Mlkem1024Verifier>), String> {
    let (server_name, pem) = tls_settings()?;
    let (tls_config, verifier) = pqc_tls::build_pure_pqc_client_config_verified(&pem)?;
    Ok((MakeRustlsConnect::new(tls_config), server_name, verifier))
}

fn make_raw_pg_config(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    database: &str,
    encrypted: bool,
) -> tokio_postgres::Config {
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(host)
        .port(port)
        .user(user)
        .password(password)
        .dbname(database);
    if encrypted {
        cfg.ssl_mode(SslMode::Require);
        cfg.channel_binding(ChannelBinding::Require);
    } else {
        cfg.ssl_mode(SslMode::Disable);
    }
    cfg
}

struct PreparedConns {
    client: Client,
    statement: Statement,
    driver: tokio::task::JoinHandle<()>,
}

async fn connect_one(
    params: &PgParams,
    workload: Workload,
    local_spawn: bool,
) -> Result<PreparedConns, String> {
    let (client, driver) = if let Some(unix) = &params.unix {
        #[cfg(unix)]
        {
            if workload == Workload::Tls {
                return Err("Unix 域套接字不支持 TLS 工作负载".to_owned());
            }
            let stream = tokio::net::UnixStream::connect(&unix.socket_path)
                .await
                .map_err(|_| "Unix 套接字建连失败".to_owned())?;
            let pg = make_raw_pg_config(
                &unix.socket_dir,
                unix.port,
                &params.user,
                &params.password,
                &params.database,
                false,
            );
            let (client, connection) = pg
                .connect_raw(stream, NoTls)
                .await
                .map_err(|_| "PostgreSQL Unix 认证失败".to_owned())?;
            let fut = async move {
                if connection.await.is_err() {
                    latency::eprint_line(format_args!("PostgreSQL 连接驱动已异常退出"));
                }
            };
            let task = if local_spawn {
                tokio::task::spawn_local(fut)
            } else {
                tokio::spawn(fut)
            };
            (client, task)
        }
        #[cfg(not(unix))]
        {
            let _ = unix;
            return Err("Unix 域套接字仅支持 Unix 平台".to_owned());
        }
    } else {
        let address = params.address.ok_or("缺少预解析 TCP 数据库端点")?;
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|_| "TCP 建连失败".to_owned())?;
        tcp.set_nodelay(true)
            .map_err(|_| "设置 TCP_NODELAY 失败".to_owned())?;

        if workload == Workload::Tls {
            let (mut connector, server_name, verifier) = make_tls_connector()?;
            let tls = MakeTlsConnect::<tokio::net::TcpStream>::make_tls_connect(
                &mut connector,
                &server_name,
            )
            .map_err(|_| "构造 TLS 握手器失败".to_owned())?;
            let pg = make_raw_pg_config(
                &server_name,
                params.port,
                &params.user,
                &params.password,
                &params.database,
                true,
            );
            let (client, connection) = pg
                .connect_raw(tcp, tls)
                .await
                .map_err(|_| "TLS 建连失败".to_owned())?;
            if let Err(err) = verifier.verify_handshake() {
                drop(client);
                drop(connection.await);
                return Err(err);
            }
            let fut = async move {
                if connection.await.is_err() {
                    latency::eprint_line(format_args!("PostgreSQL 连接驱动已异常退出"));
                }
            };
            let task = if local_spawn {
                tokio::task::spawn_local(fut)
            } else {
                tokio::spawn(fut)
            };
            (client, task)
        } else {
            let pg = make_raw_pg_config(
                &params.host,
                params.port,
                &params.user,
                &params.password,
                &params.database,
                false,
            );
            let (client, connection) = pg
                .connect_raw(tcp, NoTls)
                .await
                .map_err(|_| "PostgreSQL 认证失败".to_owned())?;
            let fut = async move {
                if connection.await.is_err() {
                    latency::eprint_line(format_args!("PostgreSQL 连接驱动已异常退出"));
                }
            };
            let task = if local_spawn {
                tokio::task::spawn_local(fut)
            } else {
                tokio::spawn(fut)
            };
            (client, task)
        }
    };

    let statement = match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => {
            client.prepare_typed(SQL_READ, &[Type::INT4]).await
        }
        Workload::Write => {
            client
                .prepare_typed(SQL_WRITE, &[Type::INT8, Type::INT4, Type::INT4])
                .await
        }
        Workload::CopyIn => client.prepare(SQL_COPY_IN).await,
        Workload::CopyOut => client.prepare(SQL_COPY_OUT).await,
        Workload::TlsConnect => return Err("TLS 登录使用独立建连入口".into()),
    }
    .map_err(|_| "准备本轮语句失败".to_owned())?;
    Ok(PreparedConns {
        client,
        statement,
        driver,
    })
}

fn abort_before_start(
    init_failed: &AtomicBool,
    start_gate: &ThreadBarrier,
    end_gate: &ThreadBarrier,
) {
    init_failed.store(true, Ordering::Release);
    start_gate.wait();
    start_gate.wait();
    end_gate.wait();
    end_gate.wait();
}

#[derive(Clone)]
struct LoginConfig {
    address: SocketAddr,
    server_name: String,
    connector: MakeRustlsConnect,
    verifier: Arc<pqc_tls::Mlkem1024Verifier>,
    pg: tokio_postgres::Config,
}

impl LoginConfig {
    fn new() -> Result<Self, String> {
        let params = pg_params(true)?;
        let address = params.address.ok_or("缺少预解析 TCP 数据库端点")?;
        let (connector, server_name, verifier) = make_tls_connector()?;
        let pg = make_raw_pg_config(
            &server_name,
            params.port,
            &params.user,
            &params.password,
            &params.database,
            true,
        );
        Ok(Self {
            address,
            server_name,
            connector,
            verifier,
            pg,
        })
    }
    async fn cycle(&self) -> Result<u64, String> {
        let start = Instant::now();
        let tls = MakeTlsConnect::<tokio::net::TcpStream>::make_tls_connect(
            &mut self.connector.clone(),
            &self.server_name,
        )
        .map_err(|_| "配置 TLS 登录失败".to_owned())?;
        let tcp = tokio::net::TcpStream::connect(self.address)
            .await
            .map_err(|_| "TCP 建连失败".to_owned())?;
        tcp.set_nodelay(true)
            .map_err(|_| "设置 TCP_NODELAY 失败".to_owned())?;
        let (client, connection) = self
            .pg
            .connect_raw(tcp, tls)
            .await
            .map_err(|_| "TLS 登录失败".to_owned())?;
        let nanos = elapsed_nanos(start);
        let verified = self.verifier.verify_handshake();
        drop(client);
        connection
            .await
            .map_err(|_| "关闭已认证连接失败".to_owned())?;
        verified?;
        Ok(nanos)
    }
}

fn run_tls_logins(config: &RunConfig) -> Result<RunResult, String> {
    let opts = Arc::new(LoginConfig::new()?);
    let make_drive = |runtime: tokio::runtime::Runtime, lanes| {
        let opts = Arc::clone(&opts);
        move |phase| {
            runtime.block_on(tokio_login::lanes(lanes, phase, {
                let opts = Arc::clone(&opts);
                move |phase: latency::LoginPhase| {
                    let opts = Arc::clone(&opts);
                    phase.run(async move || opts.cycle().await)
                }
            }))
        }
    };
    match config.client.as_str() {
        "tokio" => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(config.workers)
                .enable_all()
                .build()
                .map_err(|_| "建立 Tokio runtime 失败".to_owned())?;
            latency::measure_tls_connect(config, make_drive(rt, config.connections))
        }
        "tokio-tpc" => latency::measure_tls_connect_workers(config, |lanes| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "建立 Tokio runtime 失败".to_owned())?;
            Ok(make_drive(rt, lanes))
        }),
        _ => Err("TLS 登录需要 Tokio 直连适配器".into()),
    }
}

fn run(config: &RunConfig) -> Result<(), String> {
    let result = match config.client.as_str() {
        _ if config.workload == Workload::TlsConnect => run_tls_logins(config)?,
        "tokio-tpc" => run_thread_per_core(config)?,
        "tokio-tpc-mux" => run_thread_per_core_mux(config)?,
        "deadpool" | "tokio-mux" => {
            let collector = ThreadLocalLatencyCollector::new(config.workers);
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(config.workers)
                .on_thread_start(collector.on_thread_start_hook())
                .on_thread_stop(collector.on_thread_stop_hook())
                .enable_all()
                .build()
                .map_err(|_| "创建 tokio runtime 失败".to_owned())?;
            let window = runtime.block_on(async_pooled_or_mux(config));
            runtime.shutdown_timeout(Duration::from_secs(10));
            window?.with_latency(collector.into_merged())
        }
        _ => {
            let collector = ThreadLocalLatencyCollector::new(config.workers);
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(config.workers)
                .on_thread_start(collector.on_thread_start_hook())
                .on_thread_stop(collector.on_thread_stop_hook())
                .enable_all()
                .build()
                .map_err(|_| "创建 tokio runtime 失败".to_owned())?;
            let window = runtime.block_on(async_direct(config));
            runtime.shutdown_timeout(Duration::from_secs(10));
            window?.with_latency(collector.into_merged())
        }
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{CSV_HEADER}").map_err(|_| "写入 CSV 表头失败".to_owned())?;
    latency::write_row(config, &result, &mut out)?;
    Ok(())
}

/// Thread-per-core 直连模式：每个 OS 线程运行独立 `current_thread` Tokio runtime 与 `LocalSet`。
fn run_thread_per_core(config: &RunConfig) -> Result<RunResult, String> {
    let params = pg_params(config.workload == Workload::Tls)?;
    let start_gate = Arc::new(ThreadBarrier::new(config.workers + 1));
    let end_gate = Arc::new(ThreadBarrier::new(config.workers + 1));
    let init_failed = Arc::new(AtomicBool::new(false));
    let copy_in_bytes = if config.workload == Workload::CopyIn {
        Bytes::from(build_copy_in_payload(copy_in_rows()))
    } else {
        Bytes::new()
    };
    let total_write_rows = write_rows();
    let quota = SharedQuota::from_config(config);

    let mut handles = Vec::with_capacity(config.workers);
    for worker_index in 0..config.workers {
        let conns = distribute(config.connections, config.workers, worker_index);
        let conn_offset: usize = (0..worker_index)
            .map(|idx| distribute(config.connections, config.workers, idx))
            .sum();
        let params = params.clone();
        let start_gate = Arc::clone(&start_gate);
        let end_gate = Arc::clone(&end_gate);
        let init_failed = Arc::clone(&init_failed);
        let quota = Arc::clone(&quota);
        let cin_data = copy_in_bytes.clone();
        let workload = config.workload;
        let inflight = config.inflight;
        let total_conns = config.connections;
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;

        handles.push(std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                abort_before_start(&init_failed, &start_gate, &end_gate);
                return Err("创建 current_thread tokio runtime 失败".to_owned());
            };
            let local = tokio::task::LocalSet::new();
            rt.block_on(local.run_until(async move {
                let mut lanes = Vec::with_capacity(conns);
                for _ in 0..conns {
                    match connect_one(&params, workload, true).await {
                        Ok(c) => lanes.push(c),
                        Err(err) => {
                            abort_before_start(&init_failed, &start_gate, &end_gate);
                            return Err(err);
                        }
                    }
                }

                let worker_latency = Rc::new(RefCell::new(Latency::new()));
                let pipelined_read = inflight > 1
                    && matches!(
                        workload,
                        Workload::Read | Workload::Tls | Workload::Concurrency
                    );
                let total_local_tasks = if pipelined_read {
                    conns * inflight
                } else {
                    conns
                };
                let local_start = Rc::new(AsyncBarrier::new(total_local_tasks + 1));
                let (local_end, snapshot) = tokio_snapshot::channel();
                let mut lane_handles = Vec::with_capacity(total_local_tasks);
                let mut drivers = Vec::with_capacity(conns);

                for (idx, prepared) in lanes.into_iter().enumerate() {
                    drivers.push(prepared.driver);
                    if pipelined_read {
                        // 为每条连接预建 D 个常驻本地任务共享 Rc<Client>，避免每条查询动态分配 FuturesUnordered 任务槽。
                        let client = Rc::new(prepared.client);
                        let statement = Rc::new(prepared.statement);
                        for _ in 0..inflight {
                            let client = Rc::clone(&client);
                            let statement = Rc::clone(&statement);
                            let lat = Rc::clone(&worker_latency);
                            let ls = Rc::clone(&local_start);
                            let le = local_end.clone();
                            let init_failed = Arc::clone(&init_failed);
                            let mut lane_quota = quota.lane();
                            lane_handles.push(tokio::task::spawn_local(async move {
                                let warm_dl = Instant::now() + Duration::from_secs(warmup);
                                let mut warmup_err = None;
                                while Instant::now() < warm_dl {
                                    match client.query_one(&*statement, &[&VALUE]).await {
                                        Ok(row) => match row.try_get::<_, i32>(0) {
                                            Ok(v) if v == VALUE => {}
                                            Ok(_) => {
                                                warmup_err = Some("返回值不符".to_owned());
                                                break;
                                            }
                                            Err(_) => {
                                                warmup_err = Some("读列失败".to_owned());
                                                break;
                                            }
                                        },
                                        Err(_) => {
                                            warmup_err = Some("查询失败".to_owned());
                                            break;
                                        }
                                    }
                                }
                                if warmup_err.is_some() {
                                    init_failed.store(true, Ordering::Release);
                                }
                                ls.wait().await;
                                ls.wait().await;
                                if init_failed.load(Ordering::Acquire) {
                                    le.finish().await;
                                    return match warmup_err {
                                        Some(err) => Err(err),
                                        None => Ok((0, 0)),
                                    };
                                }
                                let dl = Instant::now() + Duration::from_secs(seconds);
                                let hard = Instant::now() + Duration::from_secs(max_seconds);
                                let mut completed = 0_u64;
                                let mut start = Instant::now();
                                loop {
                                    if !lane_quota.should_continue_at(start, dl, hard, completed) {
                                        break;
                                    }
                                    let Ok(row) = client.query_one(&*statement, &[&VALUE]).await
                                    else {
                                        let err = "查询失败".to_owned();
                                        latency::mark_failure(&err);
                                        le.finish().await;
                                        return Err(err);
                                    };
                                    let v: i32 = match row.try_get(0) {
                                        Ok(v) => v,
                                        Err(_) => {
                                            let err = "读列失败".to_owned();
                                            latency::mark_failure(&err);
                                            le.finish().await;
                                            return Err(err);
                                        }
                                    };
                                    if v != VALUE {
                                        let err = "返回值不符".to_owned();
                                        latency::mark_failure(&err);
                                        le.finish().await;
                                        return Err(err);
                                    }
                                    completed += 1;
                                    let finished = Instant::now();
                                    lat.borrow_mut().record(duration_nanos(start, finished));
                                    start = finished;
                                }
                                le.finish().await;
                                Ok((completed, completed * 4))
                            }));
                        }
                        continue;
                    }
                    let mut client = prepared.client;
                    let statement = prepared.statement;
                    let lat = Rc::clone(&worker_latency);
                    let ls = Rc::clone(&local_start);
                    let le = local_end.clone();
                    let init_failed = Arc::clone(&init_failed);
                    let lane_quota = quota.lane();
                    let cin = cin_data.clone();
                    let lane_id = conn_offset + idx;

                    lane_handles.push(tokio::task::spawn_local(async move {
                        let warm_dl = Instant::now() + Duration::from_secs(warmup);
                        let lane = DirectLaneCtx {
                            workload,
                            lane_id,
                            total_lanes: total_conns,
                            write_total: total_write_rows,
                            cin_data: &cin,
                            deadline: warm_dl,
                            hard_deadline: warm_dl,
                            measure: false,
                        };
                        let warmup_err = run_direct_lane(
                            &mut client,
                            &statement,
                            lane,
                            LaneQuota::warmup(),
                            |_| {},
                        )
                        .await
                        .inspect(|(count, _)| latency::write_warmup::record(*count))
                        .err();
                        if warmup_err.is_some() {
                            init_failed.store(true, Ordering::Release);
                        }
                        ls.wait().await;
                        ls.wait().await;
                        if init_failed.load(Ordering::Acquire) {
                            le.finish().await;
                            return match warmup_err {
                                Some(err) => Err(err),
                                None => Ok((0, 0)),
                            };
                        }
                        let dl = Instant::now() + Duration::from_secs(seconds);
                        let hard = Instant::now() + Duration::from_secs(max_seconds);
                        let res = run_direct_lane(
                            &mut client,
                            &statement,
                            DirectLaneCtx {
                                deadline: dl,
                                hard_deadline: hard,
                                measure: true,
                                ..lane
                            },
                            lane_quota,
                            |ns| lat.borrow_mut().record(ns),
                        )
                        .await
                        .inspect_err(latency::mark_failure);
                        le.finish().await;
                        res
                    }));
                }

                // 最后到达预热屏障的 lane 也要等协调线程打开全局计时窗。
                local_start.wait().await;
                start_gate.wait();
                start_gate.wait();
                local_start.wait().await;
                drop(local_end);
                snapshot.wait().await;
                end_gate.wait();
                end_gate.wait();
                drop(snapshot);

                let mut total_completed = 0_u64;
                let mut total_bytes = 0_u64;
                for h in lane_handles {
                    let (c, b) = h.await.map_err(|_| "lane 异常".to_owned())??;
                    total_completed += c;
                    total_bytes += b;
                }
                for d in drivers {
                    drop(d.await);
                }
                let latency = Rc::try_unwrap(worker_latency)
                    .map_err(|_| "worker 直方图仍有未释放引用".to_owned())?
                    .into_inner();
                Ok::<(u64, u64, Latency), String>((total_completed, total_bytes, latency))
            }))
        }));
    }

    start_gate.wait();
    if !init_failed.load(Ordering::Acquire) {
        latency::write_warmup::synchronize();
    }
    let before = sample_process(&config.interface);
    let clock = MeasurementClock::start();
    start_gate.wait();
    end_gate.wait();
    let interval = clock.finish();
    let after = sample_process(&config.interface);
    end_gate.wait();

    let mut total_completed = 0_u64;
    let mut total_bytes = 0_u64;
    let mut merged = Latency::new();
    for handle in handles {
        let (c, b, l) = handle
            .join()
            .map_err(|_| "worker 线程异常退出".to_owned())??;
        total_completed += c;
        total_bytes += b;
        merged.merge(l);
    }

    Ok(RunResult {
        latency: merged,
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

/// Thread-per-core 多路复用模式（`tokio-tpc-mux`）：与 `compio-service` 同架构、同有界在途深度。
fn run_thread_per_core_mux(config: &RunConfig) -> Result<RunResult, String> {
    if config.workload != Workload::Concurrency {
        return Err("tokio-tpc-mux 仅支持 concurrency 负载".to_owned());
    }
    let params = pg_params(false)?;
    let start_gate = Arc::new(ThreadBarrier::new(config.workers + 1));
    let end_gate = Arc::new(ThreadBarrier::new(config.workers + 1));
    let init_failed = Arc::new(AtomicBool::new(false));
    let quota = SharedQuota::from_config(config);

    let mut handles = Vec::with_capacity(config.workers);
    for worker_index in 0..config.workers {
        let conns = distribute(config.connections, config.workers, worker_index);
        let tasks = distribute(config.concurrency, config.workers, worker_index);
        let params = params.clone();
        let start_gate = Arc::clone(&start_gate);
        let end_gate = Arc::clone(&end_gate);
        let init_failed = Arc::clone(&init_failed);
        let quota = Arc::clone(&quota);
        let workload = config.workload;
        let inflight = config.inflight;
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;

        handles.push(std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                abort_before_start(&init_failed, &start_gate, &end_gate);
                return Err("创建 current_thread tokio runtime 失败".to_owned());
            };
            let local = tokio::task::LocalSet::new();
            rt.block_on(local.run_until(async move {
                if conns == 0 {
                    abort_before_start(&init_failed, &start_gate, &end_gate);
                    return Err("worker 连接数必须大于零".to_owned());
                }
                let mut shared_conns = Vec::with_capacity(conns);
                let mut drivers = Vec::with_capacity(conns);
                for _ in 0..conns {
                    match connect_one(&params, workload, true).await {
                        Ok(p) => {
                            drivers.push(p.driver);
                            shared_conns.push((
                                Rc::new(p.client),
                                Rc::new(p.statement),
                                local_sync::LocalPermitPool::new(inflight),
                            ));
                        }
                        Err(err) => {
                            abort_before_start(&init_failed, &start_gate, &end_gate);
                            return Err(err);
                        }
                    }
                }

                let worker_latency = Rc::new(RefCell::new(Latency::new()));
                let local_start = Rc::new(AsyncBarrier::new(tasks + 1));
                let (local_end, snapshot) = tokio_snapshot::channel();
                let mut task_handles = Vec::with_capacity(tasks);

                for local_id in 0..tasks {
                    let Some(slot) = shared_conns.get(local_id % conns) else {
                        abort_before_start(&init_failed, &start_gate, &end_gate);
                        return Err("缺少复用连接槽位".to_owned());
                    };
                    let (client, stmt, sem) =
                        (Rc::clone(&slot.0), Rc::clone(&slot.1), Rc::clone(&slot.2));
                    let lat = Rc::clone(&worker_latency);
                    let ls = Rc::clone(&local_start);
                    let le = local_end.clone();
                    let init_failed = Arc::clone(&init_failed);
                    let mut lane_quota = quota.lane();

                    task_handles.push(tokio::task::spawn_local(async move {
                        let warm_dl = Instant::now() + Duration::from_secs(warmup);
                        let mut warmup_err: Option<String> = None;
                        while Instant::now() < warm_dl {
                            let _permit = sem.acquire().await;
                            match client.query_one(&*stmt, &[&VALUE]).await {
                                Ok(row) => match row.try_get::<_, i32>(0) {
                                    Ok(VALUE) => {}
                                    Ok(_) => {
                                        warmup_err = Some("返回值不符".to_owned());
                                        break;
                                    }
                                    Err(_) => {
                                        warmup_err = Some("读列失败".to_owned());
                                        break;
                                    }
                                },
                                Err(_) => {
                                    warmup_err = Some("查询失败".to_owned());
                                    break;
                                }
                            }
                        }
                        if warmup_err.is_some() {
                            init_failed.store(true, Ordering::Release);
                        }
                        ls.wait().await;
                        ls.wait().await;
                        if init_failed.load(Ordering::Acquire) {
                            le.finish().await;
                            return match warmup_err {
                                Some(err) => Err(err),
                                None => Ok(0_u64),
                            };
                        }
                        let dl = Instant::now() + Duration::from_secs(seconds);
                        let hard = Instant::now() + Duration::from_secs(max_seconds);
                        let outcome = async {
                            let mut count = 0_u64;
                            let mut t0 = Instant::now();
                            loop {
                                if !lane_quota.should_continue_at(t0, dl, hard, count) {
                                    break;
                                }
                                let _permit = sem.acquire().await;
                                let row = client
                                    .query_one(&*stmt, &[&VALUE])
                                    .await
                                    .map_err(|_| "查询失败".to_owned())?;
                                let v: i32 = row.try_get(0).map_err(|_| "读列失败".to_owned())?;
                                if v != VALUE {
                                    return Err("返回值不符".to_owned());
                                }
                                drop(_permit);
                                count += 1;
                                let finished = Instant::now();
                                lat.borrow_mut().record(duration_nanos(t0, finished));
                                t0 = finished;
                            }
                            Ok::<u64, String>(count)
                        }
                        .await
                        .inspect_err(latency::mark_failure);
                        le.finish().await;
                        outcome
                    }));
                }

                // 最后到达预热屏障的 lane 也要等协调线程打开全局计时窗。
                local_start.wait().await;
                start_gate.wait();
                start_gate.wait();
                local_start.wait().await;
                drop(local_end);
                snapshot.wait().await;
                end_gate.wait();
                end_gate.wait();
                drop(snapshot);

                let mut total_completed = 0_u64;
                for h in task_handles {
                    total_completed += h.await.map_err(|_| "task 异常".to_owned())??;
                }
                drop(shared_conns);
                for d in drivers {
                    drop(d.await);
                }
                let latency = Rc::try_unwrap(worker_latency)
                    .map_err(|_| "worker 直方图仍有未释放引用".to_owned())?
                    .into_inner();
                Ok::<(u64, u64, Latency), String>((total_completed, total_completed * 4, latency))
            }))
        }));
    }

    start_gate.wait();
    let before = sample_process(&config.interface);
    let clock = MeasurementClock::start();
    start_gate.wait();
    end_gate.wait();
    let interval = clock.finish();
    let after = sample_process(&config.interface);
    end_gate.wait();

    let mut total_completed = 0_u64;
    let mut total_bytes = 0_u64;
    let mut merged = Latency::new();
    for handle in handles {
        let (c, b, l) = handle
            .join()
            .map_err(|_| "worker 线程异常退出".to_owned())??;
        total_completed += c;
        total_bytes += b;
        merged.merge(l);
    }

    Ok(RunResult {
        latency: merged,
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

async fn async_direct(config: &RunConfig) -> Result<RunWindow, String> {
    let params = pg_params(config.workload == Workload::Tls)?;
    let mut lane_conns = Vec::with_capacity(config.connections);
    let mut driver_tasks = Vec::with_capacity(config.connections);
    for _ in 0..config.connections {
        let prepared = connect_one(&params, config.workload, false).await?;
        driver_tasks.push(prepared.driver);
        lane_conns.push((prepared.client, prepared.statement));
    }

    let copy_in_bytes = if config.workload == Workload::CopyIn {
        Bytes::from(build_copy_in_payload(copy_in_rows()))
    } else {
        Bytes::new()
    };
    let total_write_rows = write_rows();
    let quota = SharedQuota::from_config(config);
    let pipelined_read = config.inflight > 1
        && matches!(
            config.workload,
            Workload::Read | Workload::Tls | Workload::Concurrency
        );
    let total_spawned = if pipelined_read {
        config.connections * config.inflight
    } else {
        config.connections
    };

    let start_gate = Arc::new(AsyncBarrier::new(total_spawned + 1));
    let (end_gate, snapshot) = tokio_snapshot::channel();
    let init_failed = Arc::new(AtomicBool::new(false));
    let mut lane_handles = Vec::with_capacity(total_spawned);
    for (idx, (mut client, statement)) in lane_conns.into_iter().enumerate() {
        let workload = config.workload;
        let inflight = config.inflight;
        let total_conns = config.connections;
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;

        if pipelined_read {
            // 每条连接预建 D 个常驻任务共享 Arc<Client>，避免每条查询在 FuturesUnordered 中反复堆分配任务。
            let client = Arc::new(client);
            let statement = Arc::new(statement);
            for _ in 0..inflight {
                let client = Arc::clone(&client);
                let statement = Arc::clone(&statement);
                let start_gate = Arc::clone(&start_gate);
                let end_gate = end_gate.clone();
                let init_failed = Arc::clone(&init_failed);
                let mut lane_quota = quota.lane();
                lane_handles.push(tokio::spawn(async move {
                    let warm_dl = Instant::now() + Duration::from_secs(warmup);
                    let mut warmup_err = None;
                    while Instant::now() < warm_dl {
                        match client.query_one(&*statement, &[&VALUE]).await {
                            Ok(row) => match row.try_get::<_, i32>(0) {
                                Ok(v) if v == VALUE => {}
                                Ok(_) => {
                                    warmup_err = Some("返回值不符".to_owned());
                                    break;
                                }
                                Err(_) => {
                                    warmup_err = Some("读列失败".to_owned());
                                    break;
                                }
                            },
                            Err(_) => {
                                warmup_err = Some("查询失败".to_owned());
                                break;
                            }
                        }
                    }
                    if warmup_err.is_some() {
                        init_failed.store(true, Ordering::Release);
                    }
                    start_gate.wait().await;
                    start_gate.wait().await;
                    if init_failed.load(Ordering::Acquire) {
                        end_gate.finish().await;
                        return match warmup_err {
                            Some(err) => Err(err),
                            None => Ok((0, 0)),
                        };
                    }
                    let dl = Instant::now() + Duration::from_secs(seconds);
                    let hard = Instant::now() + Duration::from_secs(max_seconds);
                    let mut completed = 0_u64;
                    let mut start = Instant::now();
                    loop {
                        if !lane_quota.should_continue_at(start, dl, hard, completed) {
                            break;
                        }
                        let Ok(row) = client.query_one(&*statement, &[&VALUE]).await else {
                            let err = "查询失败".to_owned();
                            latency::mark_failure(&err);
                            end_gate.finish().await;
                            return Err(err);
                        };
                        let v: i32 = match row.try_get(0) {
                            Ok(v) => v,
                            Err(_) => {
                                let err = "读列失败".to_owned();
                                latency::mark_failure(&err);
                                end_gate.finish().await;
                                return Err(err);
                            }
                        };
                        if v != VALUE {
                            let err = "返回值不符".to_owned();
                            latency::mark_failure(&err);
                            end_gate.finish().await;
                            return Err(err);
                        }
                        completed += 1;
                        let finished = Instant::now();
                        record_thread_local(duration_nanos(start, finished));
                        start = finished;
                    }
                    end_gate.finish().await;
                    Ok((completed, completed * 4))
                }));
            }
            continue;
        }

        let cin_data = copy_in_bytes.clone();
        let start_gate = Arc::clone(&start_gate);
        let end_gate = end_gate.clone();
        let init_failed = Arc::clone(&init_failed);
        let lane_quota = quota.lane();

        lane_handles.push(tokio::spawn(async move {
            let warm_dl = Instant::now() + Duration::from_secs(warmup);
            let lane = DirectLaneCtx {
                workload,
                lane_id: idx,
                total_lanes: total_conns,
                write_total: total_write_rows,
                cin_data: &cin_data,
                deadline: warm_dl,
                hard_deadline: warm_dl,
                measure: false,
            };
            let warmup_err =
                run_direct_lane(&mut client, &statement, lane, LaneQuota::warmup(), |_| {})
                    .await
                    .inspect(|(count, _)| latency::write_warmup::record(*count))
                    .err();
            if warmup_err.is_some() {
                init_failed.store(true, Ordering::Release);
            }

            start_gate.wait().await;
            start_gate.wait().await;
            if init_failed.load(Ordering::Acquire) {
                end_gate.finish().await;
                return match warmup_err {
                    Some(err) => Err(err),
                    None => Ok((0, 0)),
                };
            }
            let dl = Instant::now() + Duration::from_secs(seconds);
            let hard = Instant::now() + Duration::from_secs(max_seconds);
            let res = run_direct_lane(
                &mut client,
                &statement,
                DirectLaneCtx {
                    deadline: dl,
                    hard_deadline: hard,
                    measure: true,
                    ..lane
                },
                lane_quota,
                record_thread_local,
            )
            .await
            .inspect_err(latency::mark_failure);
            end_gate.finish().await;
            res
        }));
    }

    drop(end_gate);
    start_gate.wait().await;
    if !init_failed.load(Ordering::Acquire) {
        latency::write_warmup::synchronize();
    }
    let before = sample_process(&config.interface);
    let clock = MeasurementClock::start();
    start_gate.wait().await;
    snapshot.wait().await;
    let interval = clock.finish();
    let after = sample_process(&config.interface);
    drop(snapshot);

    let mut total_completed = 0_u64;
    let mut total_bytes = 0_u64;
    for handle in lane_handles {
        let (c, b) = handle.await.map_err(|_| "lane 异常".to_owned())??;
        total_completed += c;
        total_bytes += b;
    }
    for drv in driver_tasks {
        drop(drv.await);
    }

    Ok(RunWindow {
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

async fn async_pooled_or_mux(config: &RunConfig) -> Result<RunWindow, String> {
    let params = pg_params(config.workload == Workload::Tls)?;
    if config.client == "tokio-mux" {
        return run_tokio_mux(config, &params).await;
    }
    run_deadpool(config, &params).await
}

/// 多线程共享 `Arc<Client>` 多路复用模式（`tokio-mux`）：每连接通过信号量精确限制 `inflight` 在途深度。
async fn run_tokio_mux(config: &RunConfig, params: &PgParams) -> Result<RunWindow, String> {
    if config.workload != Workload::Concurrency {
        return Err("tokio-mux 仅支持 concurrency 负载".to_owned());
    }
    let mut shared_conns = Vec::with_capacity(config.connections);
    let mut driver_tasks = Vec::with_capacity(config.connections);
    for _ in 0..config.connections {
        let p = connect_one(params, config.workload, false).await?;
        driver_tasks.push(p.driver);
        shared_conns.push((
            Arc::new(p.client),
            Arc::new(p.statement),
            Arc::new(Semaphore::new(config.inflight)),
        ));
    }

    let total_tasks = config.concurrency;
    let quota = SharedQuota::from_config(config);
    let start_gate = Arc::new(AsyncBarrier::new(total_tasks + 1));
    let (end_gate, snapshot) = tokio_snapshot::channel();
    let init_failed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(total_tasks);
    for task_id in 0..total_tasks {
        let slot = shared_conns
            .get(task_id % config.connections)
            .ok_or_else(|| "缺少复用连接槽位".to_owned())?;
        let (client, stmt, sem) = (
            Arc::clone(&slot.0),
            Arc::clone(&slot.1),
            Arc::clone(&slot.2),
        );
        let start_gate = Arc::clone(&start_gate);
        let end_gate = end_gate.clone();
        let init_failed = Arc::clone(&init_failed);
        let mut lane_quota = quota.lane();
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;

        handles.push(tokio::spawn(async move {
            let warm_dl = Instant::now() + Duration::from_secs(warmup);
            let mut warmup_err: Option<String> = None;
            while Instant::now() < warm_dl {
                let Ok(_permit) = sem.acquire().await else {
                    warmup_err = Some("信号量已关闭".to_owned());
                    break;
                };
                match client.query_one(&*stmt, &[&VALUE]).await {
                    Ok(row) => match row.try_get::<_, i32>(0) {
                        Ok(VALUE) => {}
                        Ok(_) => {
                            warmup_err = Some("返回值不符".to_owned());
                            break;
                        }
                        Err(_) => {
                            warmup_err = Some("读列失败".to_owned());
                            break;
                        }
                    },
                    Err(_) => {
                        warmup_err = Some("查询失败".to_owned());
                        break;
                    }
                }
            }
            if warmup_err.is_some() {
                init_failed.store(true, Ordering::Release);
            }
            start_gate.wait().await;
            start_gate.wait().await;
            if init_failed.load(Ordering::Acquire) {
                if let Some(err) = warmup_err {
                    latency::mark_failure(&err);
                    end_gate.finish().await;
                    return Err(err);
                }
                end_gate.finish().await;
                return Ok((0, 0));
            }
            let dl = Instant::now() + Duration::from_secs(seconds);
            let hard = Instant::now() + Duration::from_secs(max_seconds);
            let outcome = async {
                let mut count = 0_u64;
                let mut start = Instant::now();
                loop {
                    if !lane_quota.should_continue_at(start, dl, hard, count) {
                        break;
                    }
                    let permit = sem.acquire().await.map_err(|_| "信号量已关闭".to_owned())?;
                    let row = client
                        .query_one(&*stmt, &[&VALUE])
                        .await
                        .map_err(|_| "查询失败".to_owned())?;
                    let v: i32 = row.try_get(0).map_err(|_| "读列失败".to_owned())?;
                    if v != VALUE {
                        return Err("返回值不符".to_owned());
                    }
                    drop(permit);
                    count += 1;
                    let finished = Instant::now();
                    record_thread_local(duration_nanos(start, finished));
                    start = finished;
                }
                Ok::<(u64, u64), String>((count, count * 4))
            }
            .await
            .inspect_err(latency::mark_failure);
            end_gate.finish().await;
            outcome
        }));
    }

    drop(end_gate);
    start_gate.wait().await;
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
    drop(shared_conns);
    for drv in driver_tasks {
        drop(drv.await);
    }

    Ok(RunWindow {
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

#[derive(Clone, Copy)]
struct DirectLaneCtx<'a> {
    workload: Workload,
    lane_id: usize,
    total_lanes: usize,
    write_total: usize,
    cin_data: &'a Bytes,
    deadline: Instant,
    hard_deadline: Instant,
    measure: bool,
}

async fn run_direct_lane<R: FnMut(u64)>(
    client: &mut Client,
    stmt: &Statement,
    ctx: DirectLaneCtx<'_>,
    mut quota: LaneQuota,
    mut record: R,
) -> Result<(u64, u64), String> {
    let DirectLaneCtx {
        workload,
        lane_id,
        total_lanes,
        write_total,
        cin_data,
        deadline,
        hard_deadline,
        measure,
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
                let row = client
                    .query_one(stmt, &[&VALUE])
                    .await
                    .map_err(|_| "查询失败".to_owned())?;
                let v: i32 = row.try_get(0).map_err(|_| "读列失败".to_owned())?;
                if v != VALUE {
                    return Err("返回值不符".to_owned());
                }
                completed += 1;
                payload_bytes += 4;
                let finished = Instant::now();
                if measure {
                    record(duration_nanos(start, finished));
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
                let tx = client
                    .transaction()
                    .await
                    .map_err(|_| "开启事务失败".to_owned())?;
                let row = tx
                    .query_one(stmt, &[&1_i64, &1_i32, &key])
                    .await
                    .map_err(|_| "UPDATE 失败".to_owned())?;
                let bal: i64 = row.try_get(0).map_err(|_| "读 bal 失败".to_owned())?;
                let ver: i32 = row.try_get(1).map_err(|_| "读 ver 失败".to_owned())?;
                if !latency::valid_write_result(bal, ver) {
                    return Err("更新返回异常".to_owned());
                }
                tx.commit().await.map_err(|_| "COMMIT 失败".to_owned())?;
                completed += 1;
                payload_bytes += 12;
                let finished = Instant::now();
                if measure {
                    record(duration_nanos(start, finished));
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
                let sink = client
                    .copy_in(stmt)
                    .await
                    .map_err(|_| "启动 COPY IN 失败".to_owned())?;
                tokio::pin!(sink);
                sink.send(cin_data.clone())
                    .await
                    .map_err(|_| "发送 COPY IN 失败".to_owned())?;
                let confirmed = sink
                    .as_mut()
                    .finish()
                    .await
                    .map_err(|_| "结束 COPY IN 失败".to_owned())?;
                if confirmed != expected_rows {
                    return Err("COPY IN 服务端确认行数不符".to_owned());
                }
                completed += expected_rows;
                payload_bytes += latency::usize_to_u64(cin_data.len());
                let finished = Instant::now();
                if measure {
                    record(duration_nanos(start, finished));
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
                let stream = client
                    .copy_out(stmt)
                    .await
                    .map_err(|_| "启动 COPY OUT 失败".to_owned())?;
                tokio::pin!(stream);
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
                        record(ns);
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

async fn run_deadpool(config: &RunConfig, params: &PgParams) -> Result<RunWindow, String> {
    let mut cfg = DeadpoolConfig::new();
    cfg.host = Some(params.host.clone());
    cfg.port = Some(params.port);
    cfg.user = Some(params.user.clone());
    cfg.password = Some(params.password.clone());
    cfg.dbname = Some(params.database.clone());
    cfg.manager = Some(ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    });
    cfg.pool = Some(deadpool_postgres::PoolConfig::new(config.connections));

    let (pool, tls_verifier): (Pool, Option<Arc<pqc_tls::Mlkem1024Verifier>>) =
        if config.workload == Workload::Tls {
            let (connector, server_name, verifier) = make_tls_connector()?;
            let endpoint = params.address.ok_or("缺少预解析 TCP 数据库端点")?;
            cfg.host = Some(server_name);
            cfg.hostaddr = Some(endpoint.ip());
            cfg.ssl_mode = Some(DeadpoolSslMode::Require);
            cfg.channel_binding = Some(DeadpoolChannelBinding::Require);
            let created = cfg
                .create_pool(Some(DeadpoolRuntime::Tokio1), connector)
                .map_err(|_| "创建 deadpool TLS 连接池失败".to_owned())?;
            (created, Some(verifier))
        } else {
            if let Some(address) = params.address {
                cfg.hostaddr = Some(address.ip());
            }
            cfg.ssl_mode = Some(DeadpoolSslMode::Disable);
            let created = cfg
                .create_pool(Some(DeadpoolRuntime::Tokio1), NoTls)
                .map_err(|_| "创建 deadpool 连接池失败".to_owned())?;
            (created, None)
        };

    // 预热全部 pool 槽位与语句缓存，并在 TLS 负载下逐条核验 MLKEM1024 握手。
    let mut prewarm = Vec::with_capacity(config.connections);
    for _ in 0..config.connections {
        let obj = pool
            .get()
            .await
            .map_err(|_| "deadpool 预热获取连接失败".to_owned())?;
        if let Some(verifier) = &tls_verifier {
            verifier.verify_handshake()?;
        }
        if config.workload == Workload::Write {
            obj.prepare_typed_cached(SQL_WRITE, &[Type::INT8, Type::INT4, Type::INT4])
                .await
                .map_err(|_| "预热写语句失败".to_owned())?;
        } else {
            obj.prepare_typed_cached(SQL_READ, &[Type::INT4])
                .await
                .map_err(|_| "预热读语句失败".to_owned())?;
        }
        prewarm.push(obj);
    }
    drop(prewarm);

    let total_tasks = config.concurrency;
    let total_write_rows = write_rows();
    let quota = SharedQuota::from_config(config);
    let start_gate = Arc::new(AsyncBarrier::new(total_tasks + 1));
    let (end_gate, snapshot) = tokio_snapshot::channel();
    let init_failed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(total_tasks);
    for task_id in 0..total_tasks {
        let pool = pool.clone();
        let start_gate = Arc::clone(&start_gate);
        let end_gate = end_gate.clone();
        let init_failed = Arc::clone(&init_failed);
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
                if let Err(err) = exec_deadpool_once(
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
                init_failed.store(true, Ordering::Release);
            }
            start_gate.wait().await;
            start_gate.wait().await;
            if init_failed.load(Ordering::Acquire) {
                if let Some(err) = warmup_err {
                    latency::mark_failure(&err);
                    end_gate.finish().await;
                    return Err(err);
                }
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
                if let Err(err) = exec_deadpool_once(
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
    if !init_failed.load(Ordering::Acquire) {
        latency::write_warmup::synchronize();
    }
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
    pool.close();

    Ok(RunWindow {
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

async fn exec_deadpool_once(
    pool: &Pool,
    workload: Workload,
    task_id: usize,
    iter: u64,
    total_tasks: usize,
    total_write_rows: usize,
) -> Result<(), String> {
    let mut obj = pool.get().await.map_err(|_| "获取连接失败".to_owned())?;
    match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => {
            let stmt = obj
                .prepare_typed_cached(SQL_READ, &[Type::INT4])
                .await
                .map_err(|_| "准备读语句失败".to_owned())?;
            let row = obj
                .query_one(&stmt, &[&VALUE])
                .await
                .map_err(|_| "查询失败".to_owned())?;
            let v: i32 = row.try_get(0).map_err(|_| "读列失败".to_owned())?;
            if v != VALUE {
                return Err("返回值不符".to_owned());
            }
        }
        Workload::Write => {
            let key = write_key(task_id, iter, total_tasks, total_write_rows);
            let stmt = obj
                .prepare_typed_cached(SQL_WRITE, &[Type::INT8, Type::INT4, Type::INT4])
                .await
                .map_err(|_| "准备写语句失败".to_owned())?;
            let tx = obj
                .transaction()
                .await
                .map_err(|_| "开启事务失败".to_owned())?;
            let row = tx
                .query_one(&stmt, &[&1_i64, &1_i32, &key])
                .await
                .map_err(|_| "更新失败".to_owned())?;
            let bal: i64 = row.try_get(0).map_err(|_| "读 bal 失败".to_owned())?;
            let ver: i32 = row.try_get(1).map_err(|_| "读 ver 失败".to_owned())?;
            if !latency::valid_write_result(bal, ver) {
                return Err("更新返回异常".to_owned());
            }
            tx.commit().await.map_err(|_| "提交失败".to_owned())?;
        }
        _ => return Err("deadpool 模式仅支持 read/write/tls/concurrency".to_owned()),
    }
    Ok(())
}
