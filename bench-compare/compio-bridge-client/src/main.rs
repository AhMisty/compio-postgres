//! `compio` 业务协程通过有界异步通道桥接后台 `tokio-postgres` 运行时的对照基准客户端（`compio-bridge`）。
//!
//! 用于量化在 `compio`（`io_uring`）工作线程模型中引入第二套 `tokio` Reactor 运行时与跨线程通道唤醒的真实吞吐、尾延迟、内存与系统调用成本。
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

use bench_common::{latency, local_sync, pqc_tls};

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static BENCH_GLOBAL_ALLOC: latency::CountingSystemAlloc = latency::CountingSystemAlloc;

use std::{
    cell::{Cell, RefCell},
    io::Write,
    net::{SocketAddr, ToSocketAddrs},
    pin::pin,
    process::ExitCode,
    rc::Rc,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{
    future::{Either, select},
    stream::{FuturesUnordered, StreamExt},
};
use latency::{
    CSV_HEADER, Latency, MeasurementClock, RunConfig, RunResult, SharedQuota, Workload,
    diff_process, distribute, duration_nanos, elapsed_nanos, env_string, sample_process,
    tls_settings, write_key, write_rows,
};
use local_sync::{CountdownGuard, LocalCountdown, LocalGate};
use tokio::sync::{mpsc, oneshot};
use tokio_postgres::{
    Client, NoTls, Statement,
    config::{ChannelBinding, SslMode},
    tls::MakeTlsConnect,
    types::Type,
};
use tokio_postgres_rustls::MakeRustlsConnect;

use latency::{SQL_READ, SQL_WRITE};

const VALUE: i32 = 42;

enum BridgeReq {
    Read,
    Write(i32),
}

type BridgeTx = mpsc::Sender<(BridgeReq, oneshot::Sender<Result<(), String>>)>;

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

struct PreparedBridgeConn {
    client: Client,
    statement: Statement,
    driver: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct LoginConfig {
    address: SocketAddr,
    server_name: String,
    connector: MakeRustlsConnect,
    verifier: Arc<pqc_tls::Mlkem1024Verifier>,
    pg: tokio_postgres::Config,
}

#[derive(Clone, Copy)]
struct TimingWindow {
    warmup_seconds: u64,
    seconds: u64,
    max_seconds: u64,
}

#[derive(Clone, Copy)]
struct WorkerSpec {
    tasks: usize,
    task_offset: usize,
    total_tasks: usize,
    workload: Workload,
    write_total: usize,
    timing: TimingWindow,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-compio-bridge", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn build_compio_runtime() -> Result<compio::runtime::Runtime, String> {
    #[cfg(target_os = "linux")]
    {
        let mut proactor = compio::driver::ProactorBuilder::new();
        proactor.single_issuer(true);
        proactor.coop_taskrun(true);
        proactor.taskrun_flag(true);
        proactor.defer_taskrun(true);
        proactor.thread_pool_limit(4);
        if let Ok(rt) = compio::runtime::Runtime::builder()
            .with_proactor(proactor)
            .build()
        {
            return Ok(rt);
        }
    }
    let mut fallback = compio::driver::ProactorBuilder::new();
    fallback.thread_pool_limit(4);
    compio::runtime::Runtime::builder()
        .with_proactor(fallback)
        .build()
        .map_err(|_| "创建 compio runtime 失败".to_owned())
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

    async fn cycle(&self, auth_tx: oneshot::Sender<Result<(), String>>) -> Result<(), String> {
        let res = async {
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
            self.pg
                .connect_raw(tcp, tls)
                .await
                .map_err(|_| "TLS 登录失败".to_owned())
        }
        .await;
        match res {
            Ok((client, connection)) => {
                // 认证就绪即刻通知前台 compio 任务停表，与所有驱动的 authenticated_connection 采样口径严格一致；
                // 握手核验与连接关闭在计时样本之外完成后再放行下一轮建连，维持每通道严格 1 条活跃连接。
                drop(auth_tx.send(Ok(())));
                let verified = self.verifier.verify_handshake();
                drop(client);
                connection
                    .await
                    .map_err(|_| "关闭已认证连接失败".to_owned())?;
                verified
            }
            Err(err) => {
                drop(auth_tx.send(Err(err)));
                Ok(())
            }
        }
    }
}

fn run_tls_logins(config: &RunConfig) -> Result<RunResult, String> {
    let login_cfg = Arc::new(LoginConfig::new()?);
    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.workers)
        .enable_all()
        .build()
        .map_err(|_| "建立后台 Tokio runtime 失败".to_owned())?;
    let tokio_handle = tokio_rt.handle().clone();

    let result = latency::measure_tls_connect_workers(config, |lanes| {
        let compio_rt = build_compio_runtime()?;
        let handle = tokio_handle.clone();
        let template = Arc::clone(&login_cfg);
        let mut tasks = Vec::with_capacity(lanes);
        Ok(move |phase: latency::LoginPhase| {
            compio_rt.block_on(async {
                for _ in 0..lanes {
                    let handle = handle.clone();
                    let template = Arc::clone(&template);
                    let phase = phase.clone();
                    tasks.push(compio::runtime::spawn(async move {
                        phase
                            .run(async || {
                                let started = Instant::now();
                                let (auth_tx, auth_rx) = oneshot::channel();
                                let (close_tx, close_rx) = oneshot::channel();
                                let cfg = Arc::clone(&template);
                                drop(handle.spawn(async move {
                                    drop(close_tx.send(cfg.cycle(auth_tx).await));
                                }));
                                auth_rx
                                    .await
                                    .map_err(|_| "后台 Tokio 登录任务中断".to_owned())??;
                                let nanos = elapsed_nanos(started);
                                close_rx
                                    .await
                                    .map_err(|_| "后台 Tokio 关闭任务中断".to_owned())??;
                                Ok(nanos)
                            })
                            .await
                    }));
                }
                let mut failure = None;
                while let Some(task) = tasks.pop() {
                    if let Err(err) = task
                        .await
                        .map_err(|_| "登录任务异常退出".to_owned())
                        .and_then(|out| out)
                    {
                        failure.get_or_insert(err);
                    }
                }
                failure.map_or(Ok(()), Err)
            })
        })
    });
    tokio_rt.shutdown_timeout(Duration::from_secs(5));
    result
}

async fn connect_one(params: &PgParams, workload: Workload) -> Result<PreparedBridgeConn, String> {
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
            let task = tokio::spawn(async move {
                if connection.await.is_err() {
                    latency::eprint_line(format_args!("桥接连接驱动异常退出"));
                }
            });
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
            let task = tokio::spawn(async move {
                if connection.await.is_err() {
                    latency::eprint_line(format_args!("桥接连接驱动异常退出"));
                }
            });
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
            let task = tokio::spawn(async move {
                if connection.await.is_err() {
                    latency::eprint_line(format_args!("桥接连接驱动异常退出"));
                }
            });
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
        Workload::CopyIn | Workload::CopyOut | Workload::TlsConnect => {
            return Err("compio-bridge 当前路径不支持该工作负载".to_owned());
        }
    }
    .map_err(|_| "准备桥接语句失败".to_owned())?;

    Ok(PreparedBridgeConn {
        client,
        statement,
        driver,
    })
}

async fn exec_read(client: &Client, stmt: &Statement) -> Result<(), String> {
    let row = client
        .query_one(stmt, &[&VALUE])
        .await
        .map_err(|_| "桥接点查失败".to_owned())?;
    let val: i32 = row.try_get(0).map_err(|_| "解码点查列失败".to_owned())?;
    if val == VALUE {
        Ok(())
    } else {
        Err("桥接点查返回值不符".to_owned())
    }
}

async fn exec_write(client: &mut Client, stmt: &Statement, key: i32) -> Result<(), String> {
    let tx = client
        .transaction()
        .await
        .map_err(|_| "桥接开启事务失败".to_owned())?;
    let row = tx
        .query_one(stmt, &[&1_i64, &1_i32, &key])
        .await
        .map_err(|_| "桥接更新失败".to_owned())?;
    let bal: i64 = row.try_get(0).map_err(|_| "读取余额失败".to_owned())?;
    let ver: i32 = row.try_get(1).map_err(|_| "读取版本失败".to_owned())?;
    if !latency::valid_write_result(bal, ver) {
        drop(tx.rollback().await);
        return Err("桥接更新返回值异常".to_owned());
    }
    tx.commit().await.map_err(|_| "桥接提交事务失败".to_owned())
}

async fn run_pipelined_req<'a>(
    client: &'a Client,
    statement: &'a Statement,
    req: BridgeReq,
    reply: oneshot::Sender<Result<(), String>>,
) {
    let res = match req {
        BridgeReq::Read => exec_read(client, statement).await,
        BridgeReq::Write(_) => Err("写事务不支持多在途并发".to_owned()),
    };
    drop(reply.send(res));
}

async fn run_bridge_actor(
    conn: PreparedBridgeConn,
    mut rx: mpsc::Receiver<(BridgeReq, oneshot::Sender<Result<(), String>>)>,
    max_inflight: usize,
) {
    let PreparedBridgeConn {
        mut client,
        statement,
        driver,
    } = conn;

    if max_inflight <= 1 {
        while let Some((req, reply)) = rx.recv().await {
            let res = match req {
                BridgeReq::Read => exec_read(&client, &statement).await,
                BridgeReq::Write(key) => exec_write(&mut client, &statement, key).await,
            };
            drop(reply.send(res));
        }
    } else {
        let mut pending = FuturesUnordered::new();
        let mut rx_closed = false;
        while !rx_closed || !pending.is_empty() {
            while !rx_closed && pending.len() < max_inflight {
                match rx.try_recv() {
                    Ok((req, reply)) => {
                        pending.push(run_pipelined_req(&client, &statement, req, reply));
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        rx_closed = true;
                        break;
                    }
                }
            }
            if pending.is_empty() {
                if rx_closed {
                    break;
                }
                match rx.recv().await {
                    Some((req, reply)) => {
                        pending.push(run_pipelined_req(&client, &statement, req, reply));
                    }
                    None => break,
                }
            } else if !rx_closed && pending.len() < max_inflight {
                let recv_fut = pin!(rx.recv());
                let next_fut = pin!(pending.next());
                match select(recv_fut, next_fut).await {
                    Either::Left((Some((req, reply)), _)) => {
                        pending.push(run_pipelined_req(&client, &statement, req, reply));
                    }
                    Either::Left((None, _)) => {
                        rx_closed = true;
                    }
                    Either::Right(_) => {}
                }
            } else {
                let _ = pending.next().await;
            }
        }
    }

    drop(statement);
    drop(client);
    drop(driver.await);
}

fn abort_before_start(init_failed: &AtomicBool, start_gate: &Barrier, end_gate: &Barrier) {
    init_failed.store(true, Ordering::Release);
    start_gate.wait();
    start_gate.wait();
    end_gate.wait();
    end_gate.wait();
}

fn run_connected(config: &RunConfig) -> Result<RunResult, String> {
    let encrypted = config.workload == Workload::Tls;
    let params = pg_params(encrypted)?;
    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.workers)
        .enable_all()
        .build()
        .map_err(|_| "创建后台 Tokio runtime 失败".to_owned())?;

    let chan_cap = config.inflight.max(64).saturating_mul(2);
    let mut all_senders: Vec<BridgeTx> = Vec::with_capacity(config.connections);
    let mut actor_handles = Vec::with_capacity(config.connections);
    let connect_res: Result<(), String> = tokio_rt.block_on(async {
        for _ in 0..config.connections {
            let prepared = connect_one(&params, config.workload).await?;
            let (tx, rx) = mpsc::channel(chan_cap);
            actor_handles.push(tokio::spawn(run_bridge_actor(
                prepared,
                rx,
                config.inflight,
            )));
            all_senders.push(tx);
        }
        Ok(())
    });
    if let Err(err) = connect_res {
        drop(all_senders);
        tokio_rt.block_on(async {
            for h in actor_handles {
                drop(h.await);
            }
        });
        tokio_rt.shutdown_timeout(Duration::from_secs(5));
        return Err(err);
    }

    let start_gate = Arc::new(Barrier::new(config.workers + 1));
    let end_gate = Arc::new(Barrier::new(config.workers + 1));
    let init_failed = Arc::new(AtomicBool::new(false));
    let quota = SharedQuota::from_config(config);
    let write_total = write_rows();
    let mut worker_handles = Vec::with_capacity(config.workers);
    let mut conn_cursor = 0_usize;

    for worker_index in 0..config.workers {
        let worker_conns = distribute(config.connections, config.workers, worker_index);
        let tasks = distribute(config.concurrency, config.workers, worker_index);
        let task_offset: usize = (0..worker_index)
            .map(|idx| distribute(config.concurrency, config.workers, idx))
            .sum();
        let worker_senders = all_senders
            .get(conn_cursor..conn_cursor + worker_conns)
            .ok_or_else(|| "桥接连接分片越界".to_owned())?
            .to_vec();
        conn_cursor += worker_conns;

        let start_gate = Arc::clone(&start_gate);
        let end_gate = Arc::clone(&end_gate);
        let init_failed = Arc::clone(&init_failed);
        let quota = Arc::clone(&quota);
        let spec = WorkerSpec {
            tasks,
            task_offset,
            total_tasks: config.concurrency,
            workload: config.workload,
            write_total,
            timing: TimingWindow {
                warmup_seconds: config.warmup_seconds,
                seconds: config.seconds,
                max_seconds: config.max_seconds,
            },
        };

        worker_handles.push(std::thread::spawn(move || {
            let runtime = match build_compio_runtime() {
                Ok(rt) => rt,
                Err(err) => {
                    abort_before_start(&init_failed, &start_gate, &end_gate);
                    return Err(err);
                }
            };
            runtime.block_on(worker_main(
                worker_senders,
                spec,
                &quota,
                &init_failed,
                &start_gate,
                &end_gate,
            ))
        }));
    }
    // 主线程提前释放持有的 Sender 副本，以便各 worker 退出后通道自动关闭。
    drop(all_senders);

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
    // 放行 Compio worker 线程与后台 Tokio actor 优雅退出（sample_process 已采集完所有存活线程）。
    end_gate.wait();

    let mut total_completed = 0_u64;
    let mut total_bytes = 0_u64;
    let mut merged = Latency::new();
    let mut first_err: Option<String> = None;
    for handle in worker_handles {
        match handle.join() {
            Ok(Ok((c, b, l))) => {
                total_completed += c;
                total_bytes += b;
                merged.merge(l);
            }
            Ok(Err(err)) if first_err.is_none() => first_err = Some(err),
            Err(_) if first_err.is_none() => first_err = Some("worker 线程异常退出".to_owned()),
            _ => {}
        }
    }

    tokio_rt.block_on(async {
        for h in actor_handles {
            drop(h.await);
        }
    });
    tokio_rt.shutdown_timeout(Duration::from_secs(5));

    if let Some(err) = first_err {
        return Err(err);
    }

    Ok(RunResult {
        latency: merged,
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
}

async fn worker_main(
    senders: Vec<BridgeTx>,
    spec: WorkerSpec,
    quota: &Arc<SharedQuota>,
    init_failed: &AtomicBool,
    start_gate: &Barrier,
    end_gate: &Barrier,
) -> Result<(u64, u64, Latency), String> {
    if senders.is_empty() {
        abort_before_start(init_failed, start_gate, end_gate);
        return Err("worker 未分配桥接连接".to_owned());
    }
    let worker_latency = Rc::new(RefCell::new(Latency::new()));
    let warmup_err_cell = Rc::new(RefCell::new(None::<String>));
    let go_gate = LocalGate::new(spec.tasks);
    let ready_cd = LocalCountdown::new(spec.tasks);
    let done_cd = LocalCountdown::new(spec.tasks);
    let local_abort = Rc::new(Cell::new(false));
    let deadlines = Rc::new(Cell::new((Instant::now(), Instant::now())));

    let warmup_deadline = Instant::now() + Duration::from_secs(spec.timing.warmup_seconds);
    let mut task_handles = Vec::with_capacity(spec.tasks);
    for local_idx in 0..spec.tasks {
        let Some(tx) = senders.get(local_idx % senders.len()).cloned() else {
            abort_before_start(init_failed, start_gate, end_gate);
            return Err("缺少桥接发送端".to_owned());
        };
        let lat = Rc::clone(&worker_latency);
        let warm_err = Rc::clone(&warmup_err_cell);
        let gate = go_gate.clone();
        let ready = ready_cd.clone();
        let done = done_cd.clone();
        let abort = Rc::clone(&local_abort);
        let dl = Rc::clone(&deadlines);
        let mut lane_quota = quota.lane();
        let lane_id = spec.task_offset + local_idx;

        task_handles.push(compio::runtime::spawn(async move {
            let mut ready_guard = CountdownGuard::new(ready);
            let mut done_guard = CountdownGuard::new(done);

            let send_once = async |req: BridgeReq| -> Result<(), String> {
                let (reply_tx, reply_rx) = oneshot::channel();
                tx.send((req, reply_tx))
                    .await
                    .map_err(|_| "后台 Tokio 桥接通道已关闭".to_owned())?;
                reply_rx
                    .await
                    .map_err(|_| "后台 Tokio 桥接应答丢失".to_owned())?
            };

            let mut iter = 0_u64;
            while Instant::now() < warmup_deadline {
                let req = if spec.workload == Workload::Write {
                    BridgeReq::Write(write_key(lane_id, iter, spec.total_tasks, spec.write_total))
                } else {
                    BridgeReq::Read
                };
                if let Err(err) = send_once(req).await {
                    let mut slot = warm_err.borrow_mut();
                    if slot.is_none() {
                        *slot = Some(err);
                    }
                    break;
                }
                iter += 1;
            }

            latency::write_warmup::record(iter);

            ready_guard.arrive_now();
            gate.wait().await;
            if abort.get() {
                done_guard.arrive_now();
                return Ok::<u64, String>(0);
            }

            let (deadline, hard_deadline) = dl.get();
            let mut count = 0_u64;
            let mut res = Ok(());
            let mut t0 = Instant::now();
            loop {
                if !lane_quota.should_continue_at(t0, deadline, hard_deadline, count) {
                    break;
                }
                let req = if spec.workload == Workload::Write {
                    BridgeReq::Write(write_key(
                        lane_id,
                        count,
                        spec.total_tasks,
                        spec.write_total,
                    ))
                } else {
                    BridgeReq::Read
                };
                if let Err(err) = send_once(req).await {
                    latency::mark_failure(&err);
                    res = Err(err);
                    break;
                }
                count += 1;
                let finished = Instant::now();
                lat.borrow_mut().record(duration_nanos(t0, finished));
                t0 = finished;
            }
            done_guard.arrive_now();
            res.map(|()| count)
        }));
    }
    drop(senders);

    ready_cd.wait().await;
    let warmup_err = warmup_err_cell.borrow_mut().take();
    if warmup_err.is_some() {
        init_failed.store(true, Ordering::Release);
    }

    start_gate.wait();
    start_gate.wait();
    if init_failed.load(Ordering::Acquire) {
        local_abort.set(true);
        go_gate.open();
        end_gate.wait();
        end_gate.wait();
        for h in task_handles {
            drop(h.await);
        }
        return match warmup_err {
            Some(err) => Err(err),
            None => Ok((0, 0, Latency::new())),
        };
    }

    let now = Instant::now();
    deadlines.set((
        now + Duration::from_secs(spec.timing.seconds),
        now + Duration::from_secs(spec.timing.max_seconds),
    ));
    go_gate.open();
    done_cd.wait().await;

    end_gate.wait();
    end_gate.wait();

    let mut total = 0_u64;
    let mut first_err: Option<String> = None;
    for h in task_handles {
        match h.await {
            Ok(Ok(c)) => total += c,
            Ok(Err(err)) if first_err.is_none() => first_err = Some(err),
            Err(_) if first_err.is_none() => first_err = Some("测量任务 panic".to_owned()),
            _ => {}
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    let bytes_per_op = if spec.workload == Workload::Write {
        12
    } else {
        4
    };
    let latency = Rc::try_unwrap(worker_latency)
        .map_err(|_| "worker 直方图仍有未释放引用".to_owned())?
        .into_inner();
    Ok((total, total * bytes_per_op, latency))
}

fn run(config: &RunConfig) -> Result<(), String> {
    let result = if config.workload == Workload::TlsConnect {
        run_tls_logins(config)?
    } else {
        run_connected(config)?
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{CSV_HEADER}").map_err(|_| "写入 CSV 表头失败".to_owned())?;
    latency::write_row(config, &result, &mut out)
}
