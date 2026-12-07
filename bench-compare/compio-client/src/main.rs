//! compio-postgres 对照基准客户端。
//!
//! 支持以下显式对照模式（均通过 `CPG_CLIENT_MODE` 指定）：
//! - `compio`：完成式 TCP/Unix/TLS 直连，单条独立 `Sync`（`SyncMode::PerStatement`）；
//! - `compio-multishot`：请求 Linux `io_uring` 多发射接收（明文与 TLS 均支持），允许驱动回退，单条独立 `Sync`；
//! - `compio-ring`：经提交环与完成环流式驱动各成员（`BatchRing::drive_streaming`）；
//! - `compio-group`：显式组级共享单 `Sync` 持续流式批流水线（`SyncMode::GroupStream`，与 `pgx-group` / `pgx-batch` / `zero-compio-group` 同口径）；
//! - `compio-tx-pipeline`：显式单往返流水线事务（`PreparedTransaction`，仅用于独立 `tx_pipeline` 阶段，与 `zero-compio-tx-pipeline` 同口径）；
//! - `compio-pool`：`LocalPool` 独占借还连接池（`inflight=1`，与 `compio-pool-crate`/`zero-compio-pool`/`deadpool`/`sqlx-pool`/`pgxpool` 同口径）；
//! - `compio-pool-crate`：第三方 `compio-pool` crate 包装 `compio_postgres::Connection` 的独占借还连接池（Unix）；
//! - `compio-service`：`LocalPool` + `BatchDispatcher` 批派发器，按提交到结果交付计时。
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

use bench_common::{latency, local_sync};

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static BENCH_GLOBAL_ALLOC: latency::CountingSystemAlloc = latency::CountingSystemAlloc;

use std::{
    cell::{Cell, RefCell},
    io::Write,
    net::{SocketAddr, ToSocketAddrs},
    num::NonZeroUsize,
    process::ExitCode,
    rc::Rc,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use local_sync::{CountdownGuard, LocalCountdown, LocalGate};

use compio_postgres::{
    AuthenticationPolicy, Connection, ConnectionOptions, CopyInLimits, CopyOutLimits, Error,
    ExecutionScheduling, Executor, PipelineControl, PipelineMemberEvent, PipelineOptions,
    PipelineSupply, PreparedStatement, PreparedStatementStorage, PreparedTransaction,
    ResultFormats, ReuseState, SyncMode, TcpConfig, TcpConnection, TcpOptions, TlsConfig,
    TlsConnectConfig, TlsConnection, TlsOptions, WireLimits, WireTransport,
    service::{
        BatchDeliverer, BatchDispatcher, BatchOperation, BatchRing, BatchRingLimits,
        DispatchLimits, LocalPool, PoolEntry, PoolReuse, PrewarmFailure, SessionHygiene,
    },
    types::{Oid, Parameter},
};
#[cfg(unix)]
use compio_postgres::{
    TcpTransport, TlsTransport, UnixConfig, UnixConnection, UnixOptions, UnixTransport,
};
use latency::{
    CSV_HEADER, LaneQuota, Latency, MeasurementClock, RunConfig, RunResult, SharedQuota, Workload,
    build_copy_in_payload, copy_in_rows, copy_out_rows, diff_process, distribute, duration_nanos,
    elapsed_nanos, env_string, sample_process, tls_settings, write_key, write_rows,
};

use latency::SQL_READ;
use latency::SQL_WRITE;
use latency::{SQL_COPY_IN, SQL_COPY_OUT};
const VALUE: i32 = 42;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientMode {
    DirectPerStatement,
    DirectGroup,
    DirectRing,
    TxPipeline,
    Pool,
    CompioPoolCrate,
    Service,
}

#[derive(Clone)]
struct BenchEnv {
    address: Option<SocketAddr>,
    unix: Option<latency::UnixEndpoint>,
    user: String,
    database: String,
    password: String,
    limits: WireLimits,
    scheduling: ExecutionScheduling,
    mode: ClientMode,
    inflight: usize,
    max_conns_per_worker: usize,
    receive_multi: bool,
    tls_server_name: Option<String>,
    tls_ca_pem: Option<Vec<u8>>,
}

enum DirectPlan {
    Read(PreparedStatement),
    Write(PreparedStatement),
    TxPipeline(Box<PreparedTransaction>, PreparedStatement),
    CopyIn(PreparedStatement),
    CopyOut(PreparedStatement),
}

#[derive(Clone, Copy)]
struct WorkerSync<'a> {
    quota: &'a Arc<SharedQuota>,
    init_failed: &'a AtomicBool,
    start_gate: &'a Barrier,
    end_gate: &'a Barrier,
}

#[derive(Clone, Copy)]
struct TimingWindow {
    warmup_seconds: u64,
    seconds: u64,
    max_seconds: u64,
}

#[derive(Clone, Copy)]
struct DirectWorkerSpec {
    conn_offset: usize,
    total_conns: usize,
    workload: Workload,
    sync_mode: SyncMode,
    use_ring: bool,
    inflight: usize,
    write_total: usize,
    copy_in_n: usize,
    timing: TimingWindow,
}

struct DirectLaneCtx<'a> {
    sync_mode: SyncMode,
    use_ring: bool,
    inflight: usize,
    lane_id: usize,
    total_lanes: usize,
    write_total: usize,
    copy_in_payload: &'a [u8],
    deadline: Instant,
    hard_deadline: Instant,
    latency: Option<&'a RefCell<Latency>>,
    starts: &'a [Cell<Instant>],
}

#[derive(Clone, Copy)]
struct TaskWorkerSpec {
    connections: usize,
    tasks: usize,
    task_offset: usize,
    total_tasks: usize,
    workload: Workload,
    inflight: usize,
    write_total: usize,
    timing: TimingWindow,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-compio", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
fn multishot_pool_spec(workload: Workload) -> (u16, usize) {
    // COPY OUT 流式大块导出选用 128 × 32 KiB（4 MiB/worker）兼顾低 CQE 频次与紧凑常驻内存；
    // 其余负载采用 512 × 8 KiB（4 MiB/worker）：512 槽消除高并发微突发小包下的 ENOBUFS 重武装，
    // 8 KiB 页对齐块完整容纳 D=64 明文与 TLS 合并批原地处理。
    if workload == Workload::CopyOut {
        (128, 32 * 1024)
    } else {
        (512, 8 * 1024)
    }
}

fn build_worker_runtime(
    workload: Workload,
    worker_conns: usize,
    receive_multi: bool,
) -> Result<compio::runtime::Runtime, String> {
    #[cfg(target_os = "linux")]
    {
        let _ = worker_conns;
        let (pool_entries, pool_buf_len) = multishot_pool_spec(workload);
        let mut proactor = compio::driver::ProactorBuilder::new();
        proactor.single_issuer(true);
        proactor.coop_taskrun(true);
        proactor.taskrun_flag(true);
        proactor.defer_taskrun(true);
        proactor.thread_pool_limit(4);
        if receive_multi && let Some(size) = std::num::NonZeroU16::new(pool_entries) {
            proactor.buffer_pool_size(size);
            proactor.buffer_pool_buffer_len(pool_buf_len);
        }
        if let Ok(rt) = compio::runtime::Runtime::builder()
            .with_proactor(proactor)
            .build()
        {
            return Ok(rt);
        }
        let mut linux_fallback = compio::driver::ProactorBuilder::new();
        linux_fallback.thread_pool_limit(4);
        if receive_multi && let Some(size) = std::num::NonZeroU16::new(pool_entries) {
            linux_fallback.buffer_pool_size(size);
            linux_fallback.buffer_pool_buffer_len(pool_buf_len);
        }
        if let Ok(rt) = compio::runtime::Runtime::builder()
            .with_proactor(linux_fallback)
            .build()
        {
            return Ok(rt);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (workload, worker_conns, receive_multi);
    let mut fallback = compio::driver::ProactorBuilder::new();
    fallback.thread_pool_limit(4);
    compio::runtime::Runtime::builder()
        .with_proactor(fallback)
        .build()
        .map_err(|_| "创建 compio runtime 失败".to_owned())
}

fn wire_limits_for(workload: Workload) -> WireLimits {
    match workload {
        Workload::CopyOut => WireLimits {
            receive_capacity: 256 * 1024,
            max_frame_len: 1024 * 1024,
            max_request_len: 256 * 1024,
            ..WireLimits::standard()
        },
        Workload::CopyIn => WireLimits {
            receive_capacity: 128 * 1024,
            max_frame_len: 1024 * 1024,
            max_request_len: 256 * 1024,
            ..WireLimits::standard()
        },
        _ => WireLimits::standard(),
    }
}

fn load_env(config: &RunConfig) -> Result<BenchEnv, String> {
    let encrypted = matches!(config.workload, Workload::Tls | Workload::TlsConnect);
    let unix = latency::unix_endpoint_from_env(encrypted)?;
    let address = if unix.is_some() {
        None
    } else {
        let host = env_string("CPG_HOST", "127.0.0.1");
        let port = env_string("CPG_PORT", "5432")
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| "CPG_PORT 无效".to_owned())?;
        let resolved = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| "解析数据库端点失败".to_owned())?
            .next()
            .ok_or("数据库端点没有可用地址")?;
        Some(resolved)
    };
    let user = env_string("CPG_USER", "postgres");
    let database = env_string("CPG_DATABASE", "postgres");
    let password = std::env::var("CPG_PASSWORD").unwrap_or_default();
    let limits = wire_limits_for(config.workload);
    let mode = match config.client.as_str() {
        "compio" | "compio-multishot" => ClientMode::DirectPerStatement,
        "compio-group" => ClientMode::DirectGroup,
        "compio-ring" => ClientMode::DirectRing,
        "compio-tx-pipeline" => ClientMode::TxPipeline,
        "compio-pool" => ClientMode::Pool,
        "compio-pool-crate" => ClientMode::CompioPoolCrate,
        "compio-service" => ClientMode::Service,
        other => return Err(format!("未知 compio 客户端模式：{other}")),
    };
    let receive_multi = config.client == "compio-multishot";
    if !receive_multi
        && std::env::var("CPG_RECEIVE_MULTI").is_ok_and(|v| {
            v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("on")
        })
    {
        return Err("多发射接收须显式选择 compio-multishot".into());
    }
    let (tls_server_name, tls_ca_pem) =
        if matches!(config.workload, Workload::Tls | Workload::TlsConnect) {
            let (name, pem) = tls_settings()?;
            (Some(name), Some(pem))
        } else {
            (None, None)
        };
    let max_conns_per_worker = distribute(config.connections, config.workers, 0);
    let scheduling = scheduling_for(config.workload, config.inflight, max_conns_per_worker);
    Ok(BenchEnv {
        address,
        unix,
        user,
        database,
        password,
        limits,
        scheduling,
        mode,
        inflight: config.inflight,
        max_conns_per_worker,
        receive_multi,
        tls_server_name,
        tls_ca_pem,
    })
}

/// 按当前 worker 实际承载的连接数选择执行调度策略。
fn scheduling_for(workload: Workload, inflight: usize, worker_conns: usize) -> ExecutionScheduling {
    // 单连接独占 worker 或非流式导出单在途请求（D=1，每次往返自然让出事件循环）采用无中断执行；
    // 多连接共享同一 worker 的高深度流水线与连续流式 COPY OUT 统一采用 64 单位（64 KiB）时间片，
    // 确保单批已就绪帧完整排空并借真实网络挂起补满额度，消除高频 NOP 自让出开销并防止同核饥饿。
    if (inflight == 1 && workload != Workload::CopyOut) || worker_conns <= 1 {
        ExecutionScheduling::Uninterrupted
    } else {
        ConnectionOptions::internet_service().scheduling
    }
}

fn make_conn_options(limits: WireLimits, scheduling: ExecutionScheduling) -> ConnectionOptions {
    let mut opts = ConnectionOptions::internet_service();
    opts.wire_limits = limits;
    opts.scheduling = scheduling;
    opts
}

fn make_network_tcp_options(inflight: usize, max_conns_per_worker: usize) -> TcpOptions {
    // 多连接共享 worker 的高深度流水线选用高吞吐预设以启用跨收包合批；
    // 单连接独占 worker 的跨网流水线及单在途、写事务、登录与 COPY 采用低延迟预设，消除收包边界暂存滞留。
    if inflight > 1 && max_conns_per_worker > 1 {
        TcpOptions::high_throughput()
    } else {
        TcpOptions::low_latency()
    }
}

fn make_plain_config(env: &BenchEnv) -> Result<TcpConfig, String> {
    let address = env.address.ok_or("缺少 TCP 数据库地址")?;
    let tcp = make_network_tcp_options(env.inflight, env.max_conns_per_worker);
    let tcp = if env.receive_multi {
        tcp.with_receive_mode(compio_postgres::ReceiveMode::PreferMultishot)
    } else {
        tcp
    };
    Ok(TcpConfig::new(
        address,
        env.user.clone(),
        env.database.clone(),
        AuthenticationPolicy::scram_sha256(env.password.clone()),
        tcp,
        make_conn_options(env.limits, env.scheduling),
    ))
}

async fn connect_plain(env: &BenchEnv) -> Result<TcpConnection, String> {
    Connection::connect_tcp(make_plain_config(env)?)
        .await
        .map_err(|_| "明文建连失败".to_owned())
}

#[cfg(unix)]
fn make_unix_config(env: &BenchEnv) -> Result<UnixConfig, String> {
    let unix_ep = env.unix.as_ref().ok_or("缺少 Unix 套接字路径")?;
    // 同机 AF_UNIX IPC 往返低于单条查询服务端执行耗时，高深度流水线统一采用高吞吐预设（CoalesceBuffered），
    // 防止单连接排空瞬态把合并窗口退化为逐条 SKB 乒乓唤醒。
    let unix_opts = if env.inflight > 1 {
        UnixOptions::high_throughput()
    } else {
        UnixOptions::low_latency()
    };
    let unix_opts = if env.receive_multi {
        unix_opts.with_receive_mode(compio_postgres::ReceiveMode::PreferMultishot)
    } else {
        unix_opts
    };
    Ok(UnixConfig::new(
        unix_ep.socket_path.clone(),
        env.user.clone(),
        env.database.clone(),
        AuthenticationPolicy::scram_sha256(env.password.clone()),
        unix_opts,
        make_conn_options(env.limits, env.scheduling),
    ))
}

#[cfg(unix)]
async fn connect_unix(env: &BenchEnv) -> Result<UnixConnection, String> {
    Connection::connect_unix(make_unix_config(env)?)
        .await
        .map_err(|_| "Unix 套接字建连失败".to_owned())
}

fn make_tls_config(env: &BenchEnv) -> Result<TlsConnectConfig, String> {
    let options = TlsOptions::standard();
    let address = env.address.ok_or("缺少 TCP 数据库地址")?;
    let server_name = env.tls_server_name.as_deref().ok_or("缺少 TLS 服务端名")?;
    let ca_pem = env.tls_ca_pem.as_deref().ok_or("缺少 TLS CA 证书")?;
    let tls = TlsConfig::from_ca_pem(server_name, ca_pem, options)
        .map_err(|_| "构造 TLS 配置失败".to_owned())?;
    let tcp = make_network_tcp_options(env.inflight, env.max_conns_per_worker);
    let tcp = if env.receive_multi {
        tcp.with_receive_mode(compio_postgres::ReceiveMode::PreferMultishot)
    } else {
        tcp
    };
    Ok(TlsConnectConfig::new(
        address,
        env.user.clone(),
        env.database.clone(),
        AuthenticationPolicy::scram_sha256_plus(env.password.clone()),
        tls,
        tcp,
        make_conn_options(env.limits, env.scheduling),
    ))
}

async fn connect_tls(env: &BenchEnv) -> Result<TlsConnection, String> {
    let conn = Connection::connect_tls(make_tls_config(env)?)
        .await
        .map_err(|_| "TLS 建连失败".to_owned())?;
    let pure_pqc = conn
        .tls_info()
        .is_some_and(|info| info.key_exchange_group == compio_postgres::NamedGroup::MLKEM1024);
    if !pure_pqc {
        drop(conn.close().await);
        return Err("未协商纯后量子 TLS 1.3 (MLKEM1024)".into());
    }
    Ok(conn)
}

async fn prepare_for<T: WireTransport>(
    conn: &mut Connection<T>,
    workload: Workload,
) -> Result<PreparedStatement, String> {
    let (sql, types): (&str, &[Oid]) = match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => (SQL_READ, &[Oid::INT4]),
        Workload::Write => (SQL_WRITE, &[Oid::INT8, Oid::INT4, Oid::INT4]),
        _ => return Err("当前负载未使用查询预备语句".into()),
    };
    conn.prepare_with(
        sql,
        types,
        PreparedStatementStorage::Named,
        ResultFormats::BINARY,
    )
    .await
    .map_err(|_| "准备查询失败".to_owned())
}

async fn prepare_direct<T: WireTransport>(
    conn: &mut Connection<T>,
    workload: Workload,
    mode: ClientMode,
) -> Result<DirectPlan, String> {
    if mode == ClientMode::TxPipeline {
        if workload != Workload::Write {
            return Err("compio-tx-pipeline 仅支持写事务负载".into());
        }
        let stmt = prepare_for(conn, Workload::Write).await?;
        let tx = conn
            .prepare_transaction()
            .await
            .map_err(|_| "准备单往返流水线事务模板失败".to_owned())?;
        return Ok(DirectPlan::TxPipeline(Box::new(tx), stmt));
    }
    match workload {
        Workload::CopyIn => conn
            .prepare_with(
                SQL_COPY_IN,
                &[],
                PreparedStatementStorage::Named,
                ResultFormats::TEXT,
            )
            .await
            .map(DirectPlan::CopyIn)
            .map_err(|_| "准备 COPY IN 语句失败".to_owned()),
        Workload::CopyOut => conn
            .prepare_with(
                SQL_COPY_OUT,
                &[],
                PreparedStatementStorage::Named,
                ResultFormats::TEXT,
            )
            .await
            .map(DirectPlan::CopyOut)
            .map_err(|_| "准备 COPY OUT 语句失败".to_owned()),
        Workload::Write => prepare_for(conn, workload).await.map(DirectPlan::Write),
        Workload::Read | Workload::Tls | Workload::Concurrency => {
            prepare_for(conn, workload).await.map(DirectPlan::Read)
        }
        Workload::TlsConnect => Err("TLS 登录使用独立建连入口".into()),
    }
}

async fn finish_login<T: WireTransport>(
    connection: Connection<T>,
    start: Instant,
) -> Result<u64, String> {
    let nanos = elapsed_nanos(start);
    let pure_pqc = connection
        .tls_info()
        .is_some_and(|info| info.key_exchange_group == compio_postgres::NamedGroup::MLKEM1024);
    connection
        .close()
        .await
        .map_err(|_| "关闭已认证连接失败".to_owned())?;
    if !pure_pqc {
        return Err("未协商纯后量子 TLS 1.3 (MLKEM1024)".into());
    }
    Ok(nanos)
}

async fn login_cycle(cfg: &TlsConnectConfig) -> Result<u64, String> {
    let start = Instant::now();
    let connection = Connection::connect_tls(cfg)
        .await
        .map_err(|_| "TLS 登录失败".to_owned())?;
    finish_login(connection, start).await
}

fn run_tls_logins(config: &RunConfig) -> Result<RunResult, String> {
    if config.client != "compio" {
        return Err("TLS 登录需要直连传输".into());
    }
    let env = load_env(config)?;
    let cfg = make_tls_config(&env)?;
    latency::measure_tls_connect_workers(config, |lanes| {
        let runtime = build_worker_runtime(Workload::TlsConnect, lanes, false)?;
        let template = Rc::new(cfg.clone());
        let mut tasks = Vec::with_capacity(lanes);
        Ok(move |phase: latency::LoginPhase| {
            runtime.block_on(async {
                for _ in 0..lanes {
                    let template = Rc::clone(&template);
                    let phase = phase.clone();
                    tasks.push(compio::runtime::spawn(async move {
                        phase.run(async || login_cycle(&template).await).await
                    }));
                }
                let mut failure = None;
                while let Some(task) = tasks.pop() {
                    if let Err(error) = task
                        .await
                        .map_err(|_| "登录任务异常退出".to_owned())
                        .and_then(|out| out)
                    {
                        failure.get_or_insert(error);
                    }
                }
                failure.map_or(Ok(()), Err)
            })
        })
    })
}

fn run_connected(config: &RunConfig) -> Result<RunResult, String> {
    let env = load_env(config)?;
    if matches!(env.mode, ClientMode::Pool | ClientMode::CompioPoolCrate) && config.inflight != 1 {
        return Err(format!(
            "独占连接池模式仅支持 inflight=1，当前：{}",
            config.inflight
        ));
    }
    if env.mode == ClientMode::TxPipeline
        && (config.workload != Workload::Write || config.inflight != 1)
    {
        return Err("compio-tx-pipeline 仅支持 write 负载且 inflight=1".to_owned());
    }
    if env.mode == ClientMode::DirectRing && config.inflight <= 1 {
        return Err(format!(
            "compio-ring 仅支持流水线模式 inflight>1，当前：{}",
            config.inflight
        ));
    }
    let start_gate = Arc::new(Barrier::new(config.workers + 1));
    let end_gate = Arc::new(Barrier::new(config.workers + 1));
    let init_failed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(config.workers);

    let total_conns = config.connections;
    let total_tasks = config.concurrency;
    let quota = SharedQuota::from_config(config);
    let write_total = write_rows();
    let copy_in_n = copy_in_rows();

    for worker_index in 0..config.workers {
        let conns = distribute(total_conns, config.workers, worker_index);
        let tasks = distribute(total_tasks, config.workers, worker_index);
        let conn_offset: usize = (0..worker_index)
            .map(|idx| distribute(total_conns, config.workers, idx))
            .sum();
        let task_offset: usize = (0..worker_index)
            .map(|idx| distribute(total_tasks, config.workers, idx))
            .sum();
        let mut env = env.clone();
        env.max_conns_per_worker = conns;
        env.scheduling = scheduling_for(config.workload, config.inflight, conns);
        let start_gate = Arc::clone(&start_gate);
        let end_gate = Arc::clone(&end_gate);
        let init_failed = Arc::clone(&init_failed);
        let quota = Arc::clone(&quota);
        let workload = config.workload;
        let inflight = config.inflight;
        let seconds = config.seconds;
        let warmup = config.warmup_seconds;
        let max_seconds = config.max_seconds;

        let handle = std::thread::spawn(move || {
            let runtime = match build_worker_runtime(workload, conns, env.receive_multi) {
                Ok(rt) => rt,
                Err(err) => {
                    abort_before_start(&init_failed, &start_gate, &end_gate);
                    return Err(err);
                }
            };
            let timing = TimingWindow {
                warmup_seconds: warmup,
                seconds,
                max_seconds,
            };
            let sync = WorkerSync {
                quota: &quota,
                init_failed: &init_failed,
                start_gate: &start_gate,
                end_gate: &end_gate,
            };
            let task_spec = TaskWorkerSpec {
                connections: conns,
                tasks,
                task_offset,
                total_tasks,
                workload,
                inflight,
                write_total,
                timing,
            };
            runtime.block_on(async {
                if env.tls_server_name.is_some() {
                    match env.mode {
                        ClientMode::Pool => {
                            worker_pool(
                                move || {
                                    let e = env.clone();
                                    async move {
                                        let mut c = connect_tls(&e).await?;
                                        let s = prepare_for(&mut c, workload).await?;
                                        Ok(PoolEntry::new(c, s))
                                    }
                                },
                                task_spec,
                                sync,
                            )
                            .await
                        }
                        ClientMode::CompioPoolCrate => {
                            #[cfg(unix)]
                            {
                                Box::pin(worker_external_pool::<TlsTransport>(env, task_spec, sync))
                                    .await
                            }
                            #[cfg(not(unix))]
                            {
                                abort_before_start(&init_failed, &start_gate, &end_gate);
                                Err("compio-pool-crate 模式仅支持 Unix 平台".to_owned())
                            }
                        }
                        ClientMode::Service => {
                            worker_service(
                                move || {
                                    let e = env.clone();
                                    async move {
                                        let mut c = connect_tls(&e).await?;
                                        let s = prepare_for(&mut c, workload).await?;
                                        Ok(PoolEntry::new(c, s))
                                    }
                                },
                                task_spec,
                                sync,
                            )
                            .await
                        }
                        ClientMode::DirectPerStatement
                        | ClientMode::DirectGroup
                        | ClientMode::DirectRing
                        | ClientMode::TxPipeline => {
                            let sync_mode = if env.mode == ClientMode::DirectGroup {
                                SyncMode::GroupStream
                            } else {
                                SyncMode::PerStatement
                            };
                            let use_ring = env.mode == ClientMode::DirectRing;
                            let mut clients = Vec::with_capacity(conns);
                            for _ in 0..conns {
                                let mut c = match connect_tls(&env).await {
                                    Ok(c) => c,
                                    Err(err) => {
                                        abort_before_start(&init_failed, &start_gate, &end_gate);
                                        return Err(err);
                                    }
                                };
                                let s = match prepare_direct(&mut c, workload, env.mode).await {
                                    Ok(s) => s,
                                    Err(err) => {
                                        drop(c.close().await);
                                        abort_before_start(&init_failed, &start_gate, &end_gate);
                                        return Err(err);
                                    }
                                };
                                clients.push((c, s));
                            }
                            worker_direct(
                                clients,
                                DirectWorkerSpec {
                                    conn_offset,
                                    total_conns,
                                    workload,
                                    sync_mode,
                                    use_ring,
                                    inflight,
                                    write_total,
                                    copy_in_n,
                                    timing,
                                },
                                sync,
                            )
                            .await
                        }
                    }
                } else if env.unix.is_some() {
                    #[cfg(unix)]
                    {
                        match env.mode {
                            ClientMode::Pool => {
                                worker_pool(
                                    move || {
                                        let e = env.clone();
                                        async move {
                                            let mut c = connect_unix(&e).await?;
                                            let s = prepare_for(&mut c, workload).await?;
                                            Ok(PoolEntry::new(c, s))
                                        }
                                    },
                                    task_spec,
                                    sync,
                                )
                                .await
                            }
                            ClientMode::CompioPoolCrate => {
                                Box::pin(worker_external_pool::<UnixTransport>(
                                    env, task_spec, sync,
                                ))
                                .await
                            }
                            ClientMode::Service => {
                                worker_service(
                                    move || {
                                        let e = env.clone();
                                        async move {
                                            let mut c = connect_unix(&e).await?;
                                            let s = prepare_for(&mut c, workload).await?;
                                            Ok(PoolEntry::new(c, s))
                                        }
                                    },
                                    task_spec,
                                    sync,
                                )
                                .await
                            }
                            ClientMode::DirectPerStatement
                            | ClientMode::DirectGroup
                            | ClientMode::DirectRing
                            | ClientMode::TxPipeline => {
                                let sync_mode = if env.mode == ClientMode::DirectGroup {
                                    SyncMode::GroupStream
                                } else {
                                    SyncMode::PerStatement
                                };
                                let use_ring = env.mode == ClientMode::DirectRing;
                                let mut clients = Vec::with_capacity(conns);
                                for _ in 0..conns {
                                    let mut c = match connect_unix(&env).await {
                                        Ok(c) => c,
                                        Err(err) => {
                                            abort_before_start(
                                                &init_failed,
                                                &start_gate,
                                                &end_gate,
                                            );
                                            return Err(err);
                                        }
                                    };
                                    let s = match prepare_direct(&mut c, workload, env.mode).await {
                                        Ok(s) => s,
                                        Err(err) => {
                                            drop(c.close().await);
                                            abort_before_start(
                                                &init_failed,
                                                &start_gate,
                                                &end_gate,
                                            );
                                            return Err(err);
                                        }
                                    };
                                    clients.push((c, s));
                                }
                                worker_direct(
                                    clients,
                                    DirectWorkerSpec {
                                        conn_offset,
                                        total_conns,
                                        workload,
                                        sync_mode,
                                        use_ring,
                                        inflight,
                                        write_total,
                                        copy_in_n,
                                        timing,
                                    },
                                    sync,
                                )
                                .await
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        abort_before_start(&init_failed, &start_gate, &end_gate);
                        Err("Unix 域套接字仅支持 Unix 平台".to_owned())
                    }
                } else {
                    match env.mode {
                        ClientMode::Pool => {
                            worker_pool(
                                move || {
                                    let e = env.clone();
                                    async move {
                                        let mut c = connect_plain(&e).await?;
                                        let s = prepare_for(&mut c, workload).await?;
                                        Ok(PoolEntry::new(c, s))
                                    }
                                },
                                task_spec,
                                sync,
                            )
                            .await
                        }
                        ClientMode::CompioPoolCrate => {
                            #[cfg(unix)]
                            {
                                Box::pin(worker_external_pool::<TcpTransport>(env, task_spec, sync))
                                    .await
                            }
                            #[cfg(not(unix))]
                            {
                                abort_before_start(&init_failed, &start_gate, &end_gate);
                                Err("compio-pool-crate 模式仅支持 Unix 平台".to_owned())
                            }
                        }
                        ClientMode::Service => {
                            worker_service(
                                move || {
                                    let e = env.clone();
                                    async move {
                                        let mut c = connect_plain(&e).await?;
                                        let s = prepare_for(&mut c, workload).await?;
                                        Ok(PoolEntry::new(c, s))
                                    }
                                },
                                task_spec,
                                sync,
                            )
                            .await
                        }
                        ClientMode::DirectPerStatement
                        | ClientMode::DirectGroup
                        | ClientMode::DirectRing
                        | ClientMode::TxPipeline => {
                            let sync_mode = if env.mode == ClientMode::DirectGroup {
                                SyncMode::GroupStream
                            } else {
                                SyncMode::PerStatement
                            };
                            let use_ring = env.mode == ClientMode::DirectRing;
                            let mut clients = Vec::with_capacity(conns);
                            for _ in 0..conns {
                                let mut c = match connect_plain(&env).await {
                                    Ok(c) => c,
                                    Err(err) => {
                                        abort_before_start(&init_failed, &start_gate, &end_gate);
                                        return Err(err);
                                    }
                                };
                                let s = match prepare_direct(&mut c, workload, env.mode).await {
                                    Ok(s) => s,
                                    Err(err) => {
                                        drop(c.close().await);
                                        abort_before_start(&init_failed, &start_gate, &end_gate);
                                        return Err(err);
                                    }
                                };
                                clients.push((c, s));
                            }
                            worker_direct(
                                clients,
                                DirectWorkerSpec {
                                    conn_offset,
                                    total_conns,
                                    workload,
                                    sync_mode,
                                    use_ring,
                                    inflight,
                                    write_total,
                                    copy_in_n,
                                    timing,
                                },
                                sync,
                            )
                            .await
                        }
                    }
                }
            })
        });
        handles.push(handle);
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
    // 放行各 worker 线程退出，确保 sample_process 遍历 /proc/self/task/*/status 时全员存活。
    end_gate.wait();

    let mut total_completed = 0_u64;
    let mut total_bytes = 0_u64;
    let mut merged = Latency::new();
    for handle in handles {
        let (completed, bytes, latency) = handle
            .join()
            .map_err(|_| "worker 线程异常退出".to_owned())??;
        total_completed += completed;
        total_bytes += bytes;
        merged.merge(latency);
    }

    Ok(RunResult {
        latency: merged,
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    })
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
    latency::write_row(config, &result, &mut out)?;
    Ok(())
}

/// 任一 worker 在初始化阶段失败时，通知其余线程并穿过全部屏障以避免进程死锁。
fn abort_before_start(init_failed: &AtomicBool, start_gate: &Barrier, end_gate: &Barrier) {
    init_failed.store(true, Ordering::Release);
    start_gate.wait();
    start_gate.wait();
    end_gate.wait();
    end_gate.wait();
}

async fn worker_direct<T: WireTransport + 'static>(
    clients: Vec<(Connection<T>, DirectPlan)>,
    spec: DirectWorkerSpec,
    sync: WorkerSync<'_>,
) -> Result<(u64, u64, Latency), String> {
    let copy_in_payload = Rc::new(if spec.workload == Workload::CopyIn {
        build_copy_in_payload(spec.copy_in_n)
    } else {
        Vec::new()
    });
    let lane_count = clients.len();

    // 在 start_gate 之前为本 worker 预分配共享直方图（与 tokio-tpc 线程局部直方图对齐，保持 L1/L2 缓存常驻）与每连接预派生协程。
    let worker_latency = Rc::new(RefCell::new(Latency::new()));
    let warmup_err_cell = Rc::new(RefCell::new(None::<String>));
    let go_gate = LocalGate::new(lane_count);
    let ready_cd = LocalCountdown::new(lane_count);
    let done_cd = LocalCountdown::new(lane_count);
    let local_abort = Rc::new(Cell::new(false));
    let deadlines = Rc::new(Cell::new((Instant::now(), Instant::now())));

    let warmup_deadline = Instant::now() + Duration::from_secs(spec.timing.warmup_seconds);
    let mut lane_handles = Vec::with_capacity(lane_count);
    let is_pipelined_read = matches!(
        spec.workload,
        Workload::Read | Workload::Tls | Workload::Concurrency
    ) && spec.inflight > 1;
    let ring_len = if is_pipelined_read {
        spec.inflight.saturating_mul(2).next_power_of_two().max(2)
    } else {
        0
    };

    for (idx, (mut conn, set)) in clients.into_iter().enumerate() {
        let cin = Rc::clone(&copy_in_payload);
        let lat = Rc::clone(&worker_latency);
        let warm_err = Rc::clone(&warmup_err_cell);
        let gate = go_gate.clone();
        let ready = ready_cd.clone();
        let done = done_cd.clone();
        let abort = Rc::clone(&local_abort);
        let dl = Rc::clone(&deadlines);
        let lane_quota = sync.quota.lane();
        let lane_id = spec.conn_offset + idx;

        lane_handles.push(compio::runtime::spawn(async move {
            let mut ready_guard = CountdownGuard::new(ready);
            let mut done_guard = CountdownGuard::new(done);

            let mut prealloc_ring: Option<BatchRing<i32, (), !>> =
                if is_pipelined_read && spec.use_ring {
                    let init_ring = (|| -> Result<BatchRing<i32, (), !>, String> {
                        let ring_cap = NonZeroUsize::new(ring_len).ok_or("ring_len 无效")?;
                        let limits = BatchRingLimits::streaming(ring_cap, ring_cap)
                            .map_err(|_| "构造 BatchRing 限额失败".to_owned())?;
                        BatchRing::try_new(limits).map_err(|_| "初始化 BatchRing 失败".to_owned())
                    })();
                    match init_ring {
                        Ok(r) => Some(r),
                        Err(err) => {
                            {
                                let mut slot = warm_err.borrow_mut();
                                if slot.is_none() {
                                    *slot = Some(err);
                                }
                            }
                            ready_guard.arrive_now();
                            gate.wait().await;
                            done_guard.arrive_now();
                            return (conn, Ok((0_u64, 0_u64)));
                        }
                    }
                } else {
                    None
                };
            let starts: Vec<Cell<Instant>> = if is_pipelined_read {
                (0..ring_len).map(|_| Cell::new(Instant::now())).collect()
            } else {
                Vec::new()
            };

            let warm_ctx = DirectLaneCtx {
                sync_mode: spec.sync_mode,
                use_ring: spec.use_ring,
                inflight: spec.inflight,
                lane_id,
                total_lanes: spec.total_conns,
                write_total: spec.write_total,
                copy_in_payload: &cin,
                deadline: warmup_deadline,
                hard_deadline: warmup_deadline,
                latency: None,
                starts: &[],
            };
            if let Err(err) = run_direct_lane(
                &mut conn,
                &set,
                &warm_ctx,
                LaneQuota::warmup(),
                prealloc_ring.as_mut(),
            )
            .await
            .inspect(|(count, _)| latency::write_warmup::record(*count))
            {
                let mut slot = warm_err.borrow_mut();
                if slot.is_none() {
                    *slot = Some(err);
                }
            }

            ready_guard.arrive_now();
            gate.wait().await;
            if abort.get() {
                done_guard.arrive_now();
                return (conn, Ok((0_u64, 0_u64)));
            }

            let (deadline, hard_deadline) = dl.get();
            let measure_ctx = DirectLaneCtx {
                sync_mode: spec.sync_mode,
                use_ring: spec.use_ring,
                inflight: spec.inflight,
                lane_id,
                total_lanes: spec.total_conns,
                write_total: spec.write_total,
                copy_in_payload: &cin,
                deadline,
                hard_deadline,
                latency: Some(&lat),
                starts: &starts,
            };
            let res = run_direct_lane(
                &mut conn,
                &set,
                &measure_ctx,
                lane_quota,
                prealloc_ring.as_mut(),
            )
            .await
            .inspect_err(latency::mark_failure);
            done_guard.arrive_now();
            (conn, res)
        }));
    }

    ready_cd.wait().await;
    let warmup_err = warmup_err_cell.borrow_mut().take();
    if warmup_err.is_some() {
        sync.init_failed.store(true, Ordering::Release);
    }

    sync.start_gate.wait();
    sync.start_gate.wait();
    if sync.init_failed.load(Ordering::Acquire) {
        local_abort.set(true);
        go_gate.open();
        sync.end_gate.wait();
        sync.end_gate.wait();
        for h in lane_handles {
            if let Ok((c, _)) = h.await {
                drop(c.close().await);
            }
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

    // 全部测量任务刚完成即刻穿过 end_gate，把句柄汇合与连接关闭放在测量窗口之外。
    sync.end_gate.wait();
    sync.end_gate.wait();

    let mut total = 0_u64;
    let mut total_bytes = 0_u64;
    let mut first_err: Option<String> = None;
    let mut finished_clients = Vec::with_capacity(lane_handles.len());
    for h in lane_handles {
        let (c, res) = h.await.map_err(|_| "测量任务 panic".to_owned())?;
        finished_clients.push(c);
        match res {
            Ok((count, bytes)) => {
                total += count;
                total_bytes += bytes;
            }
            Err(err) if first_err.is_none() => first_err = Some(err),
            Err(_) => {}
        }
    }
    for c in finished_clients {
        drop(c.close().await);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    let latency = Rc::try_unwrap(worker_latency)
        .map_err(|_| "worker 直方图仍有未释放引用".to_owned())?
        .into_inner();
    Ok((total, total_bytes, latency))
}

async fn run_direct_lane<T: WireTransport>(
    conn: &mut Connection<T>,
    plan: &DirectPlan,
    ctx: &DirectLaneCtx<'_>,
    mut quota: LaneQuota,
    prealloc_ring: Option<&mut BatchRing<i32, (), !>>,
) -> Result<(u64, u64), String> {
    let mut completed = 0_u64;
    let mut payload_bytes = 0_u64;
    let latency = ctx.latency;

    match plan {
        DirectPlan::Read(statement) if ctx.inflight == 1 => {
            let mut now = Instant::now();
            loop {
                if !quota.should_continue_at(now, ctx.deadline, ctx.hard_deadline, completed) {
                    break;
                }
                let value: i32 = conn
                    .query_one(statement, &[Parameter::from(VALUE)])
                    .await
                    .map_err(|_| "单值点查失败".to_owned())?;
                if value != VALUE {
                    return Err("查询返回值与输入不符".to_owned());
                }
                completed += 1;
                payload_bytes += 4;
                let finished = Instant::now();
                if let Some(lat) = latency {
                    lat.borrow_mut().record(duration_nanos(now, finished));
                }
                now = finished;
            }
        }
        DirectPlan::Read(statement) if ctx.use_ring => {
            let depth = NonZeroUsize::new(ctx.inflight).ok_or("inflight 必须大于零")?;
            let ring = prealloc_ring.ok_or("缺少预分配 BatchRing")?;
            let ring_mask = ctx.starts.len().saturating_sub(1);
            let ring_mask_u64 = latency::usize_to_u64(ring_mask);
            let inflight_u64 = latency::usize_to_u64(ctx.inflight);
            let options = PipelineOptions::per_statement(depth, conn.options().scheduling);
            let measure = latency.is_some();
            let mut admitted = 0_u64;
            let mut allowed = true;
            while admitted < inflight_u64 {
                let now = if measure || (admitted & latency::PIPELINE_DEADLINE_MASK) == 0 {
                    Some(Instant::now())
                } else {
                    None
                };
                if allowed
                    && (admitted & latency::PIPELINE_DEADLINE_MASK) == 0
                    && let Some(ts) = now
                {
                    allowed =
                        quota.should_continue_at(ts, ctx.deadline, ctx.hard_deadline, admitted);
                }
                if !allowed {
                    break;
                }
                if measure
                    && let (Some(ts), Some(slot)) = (
                        now,
                        ctx.starts
                            .get(usize::try_from(admitted & ring_mask_u64).unwrap_or(0)),
                    )
                {
                    slot.set(ts);
                }
                ring.try_push(admitted, VALUE)
                    .map_err(|_| "BatchRing 初始入队失败".to_owned())?;
                admitted = admitted.wrapping_add(1);
            }
            let current_val = Cell::new(None::<i32>);
            let mut stmt_ref = statement;
            ring.drive_streaming(
                conn,
                &mut stmt_ref,
                options,
                |stmt, &value, stage| stage.push(stmt, &[Parameter::from(value)]),
                |_stmt, _index, row| {
                    current_val.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |_stmt, _index, event| match event {
                    PipelineMemberEvent::Completed(_) => {
                        if current_val.take() == Some(VALUE) {
                            Ok(Ok(()))
                        } else {
                            Err(Error::InvalidInput("查询返回值与输入不符"))
                        }
                    }
                    PipelineMemberEvent::DatabaseError(err) => Err(Error::Database(err)),
                    PipelineMemberEvent::Skipped => Err(Error::InvalidInput("流水线成员被跳过")),
                },
                |submitter, cq| {
                    let Ok(()) = cq.result;
                    completed += 1;
                    payload_bytes += 4;
                    let now = if let Some(lat) = latency {
                        let ts = Instant::now();
                        if let Some(slot) = ctx
                            .starts
                            .get(usize::try_from(cq.user_data & ring_mask_u64).unwrap_or(0))
                        {
                            lat.borrow_mut().record(duration_nanos(slot.get(), ts));
                        }
                        Some(ts)
                    } else {
                        None
                    };
                    if allowed && (admitted & latency::PIPELINE_DEADLINE_MASK) == 0 {
                        let check_ts = now.unwrap_or_else(Instant::now);
                        allowed = quota.should_continue_at(
                            check_ts,
                            ctx.deadline,
                            ctx.hard_deadline,
                            admitted,
                        );
                    }
                    if allowed && submitter.try_push(admitted, VALUE).is_ok() {
                        if let (Some(ts), Some(slot)) = (
                            now,
                            ctx.starts
                                .get(usize::try_from(admitted & ring_mask_u64).unwrap_or(0)),
                        ) {
                            slot.set(ts);
                        }
                        admitted = admitted.wrapping_add(1);
                    }
                    PipelineControl::Continue
                },
            )
            .await
            .map_err(|_| "BatchRing 流式双环执行失败".to_owned())?;
        }
        DirectPlan::Read(statement) => {
            let depth = NonZeroUsize::new(ctx.inflight).ok_or("inflight 必须大于零")?;
            let depth_u64 = latency::usize_to_u64(depth.get());
            let ring_mask = ctx.starts.len().saturating_sub(1);
            let ring_mask_u64 = latency::usize_to_u64(ring_mask);
            let scheduling = conn.options().scheduling;
            let options = match ctx.sync_mode {
                SyncMode::PerStatement => PipelineOptions::per_statement(depth, scheduling),
                SyncMode::Group => PipelineOptions::group(depth, scheduling),
                SyncMode::GroupStream => PipelineOptions::group_stream(depth, scheduling),
            };
            let measure = latency.is_some();
            let per_stmt = ctx.sync_mode == SyncMode::PerStatement;
            let mut admitted = 0_u64;
            let mut allowed = true;
            let current_val = Cell::new(None::<i32>);
            let reuse_ts = Cell::new(None::<Instant>);
            let mut pipeline_fut = std::pin::pin!(conn.pipeline_window(
                options,
                |stage| {
                    // 组同步模式仅在整组边界（admitted % depth == 0）检查配额，保证每次发出完整 D 条组并与 pgx-group / zero-compio-group 时钟开销严格一致。
                    let check_quota = if per_stmt {
                        (admitted & latency::PIPELINE_DEADLINE_MASK) == 0
                    } else {
                        admitted.is_multiple_of(depth_u64)
                    };
                    let now = if let Some(ts) = reuse_ts.take() {
                        Some(ts)
                    } else if measure || check_quota {
                        Some(Instant::now())
                    } else {
                        None
                    };
                    if allowed
                        && check_quota
                        && let Some(ts) = now
                    {
                        allowed =
                            quota.should_continue_at(ts, ctx.deadline, ctx.hard_deadline, admitted);
                    }
                    if !allowed {
                        reuse_ts.set(None);
                        return Ok(PipelineSupply::Exhausted);
                    }
                    if measure
                        && let (Some(ts), Some(slot)) = (
                            now,
                            ctx.starts
                                .get(usize::try_from(admitted & ring_mask_u64).unwrap_or(0)),
                        )
                    {
                        slot.set(ts);
                    }
                    admitted = admitted.wrapping_add(1);
                    stage.push(statement, &[Parameter::from(VALUE)])
                },
                |_index, row| {
                    reuse_ts.set(None);
                    let val: i32 = row.get(0)?;
                    current_val.set(Some(val));
                    Ok(PipelineControl::Continue)
                },
                |index, event| {
                    reuse_ts.set(None);
                    match event {
                        PipelineMemberEvent::Completed(_) => {
                            if current_val.take() != Some(VALUE) {
                                return Err(Error::InvalidInput("查询返回值与输入不符"));
                            }
                            completed += 1;
                            payload_bytes += 4;
                            if let Some(lat) = latency
                                && let Some(slot) = ctx.starts.get(index & ring_mask)
                            {
                                let ts = Instant::now();
                                lat.borrow_mut().record(duration_nanos(slot.get(), ts));
                                if per_stmt {
                                    reuse_ts.set(Some(ts));
                                }
                            }
                        }
                        PipelineMemberEvent::DatabaseError(err) => {
                            return Err(Error::Database(err));
                        }
                        PipelineMemberEvent::Skipped => {
                            return Err(Error::InvalidInput("流水线成员被跳过"));
                        }
                    }
                    Ok(PipelineControl::Continue)
                },
            ));
            // 同步轮次内仅单槽复用刚完成成员的时间戳；一旦退出接纳进入异步 I/O 挂起等待，立即清除缓存时间戳。
            std::future::poll_fn(|cx| {
                let res = pipeline_fut.as_mut().poll(cx);
                if res.is_pending() {
                    reuse_ts.set(None);
                }
                res
            })
            .await
            .map_err(|_| "流水线批查询失败".to_owned())?;
        }
        DirectPlan::Write(stmt) => {
            let mut now = Instant::now();
            loop {
                if !quota.should_continue_at(now, ctx.deadline, ctx.hard_deadline, completed) {
                    break;
                }
                let key = write_key(ctx.lane_id, completed, ctx.total_lanes, ctx.write_total);
                exec_write_tx(conn, stmt, key).await?;
                completed += 1;
                payload_bytes += 12;
                let finished = Instant::now();
                if let Some(lat) = latency {
                    lat.borrow_mut().record(duration_nanos(now, finished));
                }
                now = finished;
            }
        }
        DirectPlan::TxPipeline(tx_plan, stmt) => {
            let mut now = Instant::now();
            loop {
                if !quota.should_continue_at(now, ctx.deadline, ctx.hard_deadline, completed) {
                    break;
                }
                let key = write_key(ctx.lane_id, completed, ctx.total_lanes, ctx.write_total);
                exec_write_tx_pipeline(conn, tx_plan, stmt, key).await?;
                completed += 1;
                payload_bytes += 12;
                let finished = Instant::now();
                if let Some(lat) = latency {
                    lat.borrow_mut().record(duration_nanos(now, finished));
                }
                now = finished;
            }
        }
        DirectPlan::CopyIn(stmt) => {
            let expected_rows = latency::usize_to_u64(copy_in_rows());
            let copy_limits = CopyInLimits::standard();
            let mut now = Instant::now();
            loop {
                if !quota.should_continue_at(now, ctx.deadline, ctx.hard_deadline, completed) {
                    break;
                }
                let input = conn
                    .copy_in_prepared(stmt, copy_limits)
                    .await
                    .map_err(|_| "启动 COPY IN 失败".to_owned())?;
                let confirmed = input
                    .send_and_finish(ctx.copy_in_payload)
                    .await
                    .map_err(|_| "完成 COPY IN 失败".to_owned())?;
                if confirmed.rows != expected_rows {
                    return Err("COPY IN 服务端确认行数不符".to_owned());
                }
                completed += expected_rows;
                payload_bytes += latency::usize_to_u64(ctx.copy_in_payload.len());
                let finished = Instant::now();
                if let Some(lat) = latency {
                    lat.borrow_mut().record(duration_nanos(now, finished));
                }
                now = finished;
            }
        }
        DirectPlan::CopyOut(stmt) => {
            let expected_rows = copy_out_rows();
            let expected_bytes = latency::expected_copy_out_bytes(expected_rows)?;
            let copy_limits = CopyOutLimits {
                max_total_bytes: usize::try_from(expected_bytes)
                    .unwrap_or(usize::MAX)
                    .max(CopyOutLimits::standard().max_total_bytes),
                ..CopyOutLimits::standard()
            };
            let expected_rows = latency::usize_to_u64(expected_rows);
            let measure = latency.is_some();
            let mut now = Instant::now();
            loop {
                if !quota.should_continue_at(now, ctx.deadline, ctx.hard_deadline, completed) {
                    break;
                }
                let mut last_ts = measure.then_some(now);
                let output = conn
                    .copy_out_prepared(stmt, copy_limits)
                    .await
                    .map_err(|_| "启动 COPY OUT 失败".to_owned())?;
                let mut bytes = 0_u64;
                let mut frames = 0_u64;
                let _done = output
                    .for_each_chunk(|chunk| {
                        if !chunk.ends_with(b"\n") {
                            return Err(Error::InvalidInput("COPY OUT 行缺少换行"));
                        }
                        bytes += latency::usize_to_u64(chunk.len());
                        frames += 1;
                        if let (Some(lat), Some(prev)) = (latency, last_ts.as_mut()) {
                            let ts = Instant::now();
                            lat.borrow_mut().record(duration_nanos(*prev, ts));
                            *prev = ts;
                        }
                        Ok(())
                    })
                    .await
                    .map_err(|_| "读取 COPY OUT 失败".to_owned())?;
                if bytes != expected_bytes || frames != expected_rows {
                    return Err("COPY OUT 数据帧数量与请求行数不符".to_owned());
                }
                completed += frames;
                payload_bytes += bytes;
                now = last_ts.unwrap_or_else(Instant::now);
            }
        }
    }

    Ok((completed, payload_bytes))
}

async fn exec_write_tx<T: WireTransport>(
    conn: &mut Connection<T>,
    stmt: &PreparedStatement,
    key: i32,
) -> Result<(), String> {
    let mut tx = conn.begin().await.map_err(|_| "开启事务失败".to_owned())?;
    let mut row_out: Option<(i64, i32)> = None;
    let params = [
        Parameter::from(1_i64),
        Parameter::from(1_i32),
        Parameter::from(key),
    ];
    if tx
        .query_for_each(stmt, &params, |row| {
            let bal: i64 = row.get(0)?;
            let ver: i32 = row.get(1)?;
            row_out = Some((bal, ver));
            Ok(())
        })
        .await
        .is_err()
    {
        drop(tx.rollback().await);
        return Err("事务更新失败".to_owned());
    }
    let Some((bal, ver)) = row_out else {
        drop(tx.rollback().await);
        return Err("事务更新未返回行".to_owned());
    };
    if !latency::valid_write_result(bal, ver) {
        drop(tx.rollback().await);
        return Err("更新返回值异常".to_owned());
    }
    tx.commit().await.map_err(|_| "提交事务失败".to_owned())?;
    Ok(())
}

async fn exec_write_tx_pipeline<T: WireTransport>(
    conn: &mut Connection<T>,
    tx_plan: &PreparedTransaction,
    stmt: &PreparedStatement,
    key: i32,
) -> Result<(), String> {
    let mut row_out: Option<(i64, i32)> = None;
    let params = [
        Parameter::from(1_i64),
        Parameter::from(1_i32),
        Parameter::from(key),
    ];
    conn.query_transaction_for_each(tx_plan, stmt, &params, |row| {
        let bal: i64 = row.get(0)?;
        let ver: i32 = row.get(1)?;
        row_out = Some((bal, ver));
        Ok(())
    })
    .await
    .map_err(|_| "单往返流水线事务执行失败".to_owned())?;
    let Some((bal, ver)) = row_out else {
        return Err("单往返流水线事务未返回行".to_owned());
    };
    if !latency::valid_write_result(bal, ver) {
        return Err("单往返流水线事务返回值异常".to_owned());
    }
    Ok(())
}

#[cfg(unix)]
trait PoolableTransport: WireTransport + Sized + 'static {
    async fn connect_transport(env: &BenchEnv) -> Result<Connection<Self>, String>;
}

#[cfg(unix)]
impl PoolableTransport for TcpTransport {
    async fn connect_transport(env: &BenchEnv) -> Result<Connection<Self>, String> {
        connect_plain(env).await
    }
}

#[cfg(unix)]
impl PoolableTransport for UnixTransport {
    async fn connect_transport(env: &BenchEnv) -> Result<Connection<Self>, String> {
        connect_unix(env).await
    }
}

#[cfg(unix)]
impl PoolableTransport for TlsTransport {
    async fn connect_transport(env: &BenchEnv) -> Result<Connection<Self>, String> {
        connect_tls(env).await
    }
}

#[cfg(unix)]
struct ExternalPoolManager<T> {
    env: BenchEnv,
    workload: Workload,
    _marker: std::marker::PhantomData<fn() -> T>,
}

#[cfg(unix)]
impl<T: PoolableTransport> compio_pool::ManageConnection for ExternalPoolManager<T> {
    type Connection = Option<(Connection<T>, PreparedStatement)>;
    type Error = std::io::Error;

    async fn connect(&self) -> std::io::Result<Self::Connection> {
        let mut conn = T::connect_transport(&self.env)
            .await
            .map_err(std::io::Error::other)?;
        let stmt = prepare_for(&mut conn, self.workload)
            .await
            .map_err(std::io::Error::other)?;
        Ok(Some((conn, stmt)))
    }

    async fn is_valid(&self, conn: &mut Self::Connection) -> std::io::Result<()> {
        if conn
            .as_ref()
            .is_some_and(|(c, _)| c.reuse_state() == ReuseState::ProtocolIdle)
        {
            Ok(())
        } else {
            Err(std::io::Error::other("连接状态不可复用"))
        }
    }

    fn has_broken(&self, conn: &mut Self::Connection) -> bool {
        !conn
            .as_ref()
            .is_some_and(|(c, _)| c.reuse_state() == ReuseState::ProtocolIdle)
    }
}

/// 第三方 `compio-pool` crate 连接池对照模式（禁用借出探活与超期回收，预先 `warm` 建满热连接）。
#[cfg(unix)]
async fn worker_external_pool<T: PoolableTransport>(
    env: BenchEnv,
    spec: TaskWorkerSpec,
    sync: WorkerSync<'_>,
) -> Result<(u64, u64, Latency), String> {
    let Ok(max_size) = u32::try_from(spec.connections) else {
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("compio-pool 容量超出范围".to_owned());
    };
    if max_size == 0 {
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("连接池容量必须大于零".to_owned());
    }
    let pool = compio_pool::Pool::builder()
        .max_size(max_size)
        .min_idle(max_size)
        .test_on_check_out(false)
        .idle_timeout(None)
        .max_lifetime(None)
        .connection_timeout(Duration::from_secs(spec.timing.max_seconds.max(600)))
        .build(ExternalPoolManager::<T> {
            env,
            workload: spec.workload,
            _marker: std::marker::PhantomData,
        });
    let local = pool.local();
    if local.warm().await.is_err() {
        pool.close();
        local.clear();
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("预热 compio-pool 失败".to_owned());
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
        let local_pool = local.clone();
        let lat = Rc::clone(&worker_latency);
        let warm_err = Rc::clone(&warmup_err_cell);
        let gate = go_gate.clone();
        let ready = ready_cd.clone();
        let done = done_cd.clone();
        let abort = Rc::clone(&local_abort);
        let dl = Rc::clone(&deadlines);
        let mut lane_quota = sync.quota.lane();
        let lane_id = spec.task_offset + local_idx;
        task_handles.push(compio::runtime::spawn(async move {
            let mut ready_guard = CountdownGuard::new(ready);
            let mut done_guard = CountdownGuard::new(done);

            let mut iter = 0_u64;
            while Instant::now() < warmup_deadline {
                if let Err(err) = exec_external_pool_once(
                    &local_pool,
                    spec.workload,
                    lane_id,
                    iter,
                    spec.total_tasks,
                    spec.write_total,
                )
                .await
                {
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
                if let Err(err) = exec_external_pool_once(
                    &local_pool,
                    spec.workload,
                    lane_id,
                    count,
                    spec.total_tasks,
                    spec.write_total,
                )
                .await
                {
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

    ready_cd.wait().await;
    let warmup_err = warmup_err_cell.borrow_mut().take();
    if warmup_err.is_some() {
        sync.init_failed.store(true, Ordering::Release);
    }

    sync.start_gate.wait();
    sync.start_gate.wait();
    if sync.init_failed.load(Ordering::Acquire) {
        local_abort.set(true);
        go_gate.open();
        sync.end_gate.wait();
        sync.end_gate.wait();
        for h in task_handles {
            drop(h.await);
        }
        close_external_pool(&pool, &local).await;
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

    sync.end_gate.wait();
    sync.end_gate.wait();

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
    close_external_pool(&pool, &local).await;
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

#[cfg(unix)]
async fn close_external_pool<T: PoolableTransport>(
    pool: &compio_pool::Pool<ExternalPoolManager<T>>,
    local: &compio_pool::LocalPool<ExternalPoolManager<T>>,
) {
    while local.state().idle_connections > 0 {
        let Ok(mut guard) = local.get().await else {
            break;
        };
        if let Some((conn, _)) = guard.take() {
            drop(conn.close().await);
        }
    }
    pool.close();
    local.clear();
}

#[cfg(unix)]
async fn exec_external_pool_once<T: PoolableTransport>(
    local: &compio_pool::LocalPool<ExternalPoolManager<T>>,
    workload: Workload,
    lane_id: usize,
    iter: u64,
    total_tasks: usize,
    write_total: usize,
) -> Result<(), String> {
    let mut guard = local
        .get()
        .await
        .map_err(|_| "compio-pool 获取连接失败".to_owned())?;
    let Some((conn, stmt)) = guard.as_mut() else {
        return Err("compio-pool 连接槽位为空".to_owned());
    };
    let res = match workload {
        Workload::Write => {
            let key = write_key(lane_id, iter, total_tasks, write_total);
            exec_write_tx(conn, stmt, key).await
        }
        _ => match conn.query_one::<i32>(stmt, &[Parameter::from(VALUE)]).await {
            Ok(v) if v == VALUE => Ok(()),
            Ok(_) => Err("返回值不符".to_owned()),
            Err(_) => Err("池点查失败".to_owned()),
        },
    };
    let need_retire = res.is_err() && conn.reuse_state() != ReuseState::ProtocolIdle;
    if need_retire && let Some((broken, _)) = guard.take() {
        drop(broken.close().await);
    }
    res
}

/// 独占借还连接池模式（`compio-pool`，每连接 `inflight=1`，与 `deadpool`/`sqlx-pool`/`pgxpool` 对等）。
async fn worker_pool<T, F, Fut>(
    connect: F,
    spec: TaskWorkerSpec,
    sync: WorkerSync<'_>,
) -> Result<(u64, u64, Latency), String>
where
    T: WireTransport + 'static,
    F: Fn() -> Fut,
    Fut: Future<Output = Result<PoolEntry<T, PreparedStatement>, String>>,
{
    let Some(cap) = NonZeroUsize::new(spec.connections) else {
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("连接池容量必须大于零".to_owned());
    };
    let max_waiters = spec
        .tasks
        .saturating_add(16)
        .max(spec.connections.saturating_mul(16));
    let Ok(pool) = LocalPool::try_new(cap, max_waiters, PoolReuse::VerifyOnRelease) else {
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("初始化 LocalPool 失败".to_owned());
    };
    if pool
        .prewarm(|| {
            let fut = connect();
            async move { fut.await.map_err(PrewarmFailure::Uncertain) }
        })
        .await
        .is_err()
    {
        drop(pool.close().await);
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("预热 LocalPool 失败".to_owned());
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
    for local in 0..spec.tasks {
        let pool = pool.clone();
        let lat = Rc::clone(&worker_latency);
        let warm_err = Rc::clone(&warmup_err_cell);
        let gate = go_gate.clone();
        let ready = ready_cd.clone();
        let done = done_cd.clone();
        let abort = Rc::clone(&local_abort);
        let dl = Rc::clone(&deadlines);
        let mut lane_quota = sync.quota.lane();
        let lane_id = spec.task_offset + local;
        task_handles.push(compio::runtime::spawn(async move {
            let mut ready_guard = CountdownGuard::new(ready);
            let mut done_guard = CountdownGuard::new(done);

            let mut iter = 0_u64;
            while Instant::now() < warmup_deadline {
                if let Err(err) = exec_pool_once(
                    &pool,
                    spec.workload,
                    lane_id,
                    iter,
                    spec.total_tasks,
                    spec.write_total,
                )
                .await
                {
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
                if let Err(err) = exec_pool_once(
                    &pool,
                    spec.workload,
                    lane_id,
                    count,
                    spec.total_tasks,
                    spec.write_total,
                )
                .await
                {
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

    ready_cd.wait().await;
    let warmup_err = warmup_err_cell.borrow_mut().take();
    if warmup_err.is_some() {
        sync.init_failed.store(true, Ordering::Release);
    }

    sync.start_gate.wait();
    sync.start_gate.wait();
    if sync.init_failed.load(Ordering::Acquire) {
        local_abort.set(true);
        go_gate.open();
        sync.end_gate.wait();
        sync.end_gate.wait();
        for h in task_handles {
            drop(h.await);
        }
        drop(pool.close().await);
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

    sync.end_gate.wait();
    sync.end_gate.wait();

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
    drop(pool.close().await);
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

async fn exec_pool_once<T: WireTransport + 'static>(
    pool: &LocalPool<T, PreparedStatement>,
    workload: Workload,
    lane_id: usize,
    iter: u64,
    total_tasks: usize,
    write_total: usize,
) -> Result<(), String> {
    let mut lease = pool
        .acquire()
        .await
        .map_err(|_| "获取连接失败".to_owned())?;
    let res = match workload {
        Workload::Write => {
            let key = write_key(lane_id, iter, total_tasks, write_total);
            let (conn, stmt) = lease.connection_and_state();
            exec_write_tx(conn, stmt, key).await
        }
        _ => {
            let (conn, statement) = lease.connection_and_state();
            match conn
                .query_one::<i32>(statement, &[Parameter::from(VALUE)])
                .await
            {
                Ok(v) if v == VALUE => Ok(()),
                Ok(_) => Err("返回值不符".to_owned()),
                Err(_) => Err("池点查失败".to_owned()),
            }
        }
    };
    // PoolReuse::VerifyOnRelease 在归还内部已校验 reuse_state() == ProtocolIdle，无需在外层重复检查。
    let hygiene = if res.is_ok() {
        SessionHygiene::Verified
    } else {
        SessionHygiene::Quarantine
    };
    let _ = lease.release(hygiene);
    res
}

#[derive(Debug, Clone, Copy)]
struct BatchReadOp {
    inflight: usize,
    max_conns_per_worker: usize,
}

impl<T: WireTransport> BatchOperation<T, PreparedStatement> for BatchReadOp {
    type Request = i32;
    type Response = ();
    type Error = String;

    fn request_bytes(&self, _request: &Self::Request) -> usize {
        // 真实计入每条 int4 点查请求的排队字节预算，不绕过背压检查。
        size_of::<i32>()
    }

    async fn execute_batch(
        &self,
        connection: &mut Connection<T>,
        state: &mut PreparedStatement,
        deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
    ) -> SessionHygiene {
        if deliverer.max_batch_size().get() == 1 || self.inflight <= 1 {
            let stmt = &*state;
            let mut idx = 0_usize;
            while let Some(v) = deliverer.try_pull() {
                let outcome = match connection
                    .query_one::<i32>(stmt, &[Parameter::from(v)])
                    .await
                {
                    Ok(got) if got == VALUE => Ok(()),
                    Ok(_) => Err("返回值不符".to_owned()),
                    Err(_) => Err("读取单条派发结果失败".to_owned()),
                };
                let failed = outcome.is_err();
                deliverer.deliver(idx, outcome);
                idx += 1;
                if failed && connection.reuse_state() != ReuseState::ProtocolIdle {
                    deliverer.fail_remaining(|| "连接异常中断".to_owned());
                    return SessionHygiene::Quarantine;
                }
            }
            return if connection.reuse_state() == ReuseState::ProtocolIdle {
                SessionHygiene::Verified
            } else {
                SessionHygiene::Quarantine
            };
        }

        let Some(depth) =
            NonZeroUsize::new(self.inflight.min(deliverer.max_batch_size().get()).max(1))
        else {
            deliverer.fail_remaining(|| "无效批深度".to_owned());
            return SessionHygiene::Quarantine;
        };
        let scheduling = scheduling_for(
            Workload::Concurrency,
            depth.get(),
            self.max_conns_per_worker,
        );
        let opts = PipelineOptions::per_statement(depth, scheduling);
        let stmt = &*state;
        let current_val = Cell::new(None::<i32>);

        let res = connection
            .pipeline_window(
                opts,
                |stage| match deliverer.try_pull() {
                    Some(v) => stage.push(stmt, &[Parameter::from(v)]),
                    None => Ok(PipelineSupply::Pending),
                },
                |_index, row| {
                    current_val.set(Some(row.get::<i32>(0)?));
                    Ok(PipelineControl::Continue)
                },
                |index, event| {
                    match event {
                        PipelineMemberEvent::Completed(_) => {
                            let out = if current_val.take() == Some(VALUE) {
                                Ok(())
                            } else {
                                Err("返回值不符".to_owned())
                            };
                            deliverer.deliver(index, out);
                        }
                        PipelineMemberEvent::DatabaseError(_) => {
                            deliverer.deliver(index, Err("数据库拒绝流水线成员".to_owned()));
                        }
                        PipelineMemberEvent::Skipped => {
                            deliverer.deliver(index, Err("流水线成员被跳过".to_owned()));
                        }
                    }
                    Ok(PipelineControl::Continue)
                },
            )
            .await;

        if res.is_err() {
            deliverer.fail_remaining(|| "读取流水线结果失败".to_owned());
        }
        if res.is_ok() && connection.reuse_state() == ReuseState::ProtocolIdle {
            SessionHygiene::Verified
        } else {
            SessionHygiene::Quarantine
        }
    }
}

#[derive(Debug, Clone)]
struct BatchWriteOp;

impl<T: WireTransport> BatchOperation<T, PreparedStatement> for BatchWriteOp {
    type Request = i32;
    type Response = ();
    type Error = String;

    fn request_bytes(&self, _request: &Self::Request) -> usize {
        size_of::<i32>() * 2
    }

    async fn execute_batch(
        &self,
        connection: &mut Connection<T>,
        state: &mut PreparedStatement,
        deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
    ) -> SessionHygiene {
        let stmt = &*state;
        let mut idx = 0_usize;
        while let Some(key) = deliverer.try_pull() {
            let outcome = exec_write_tx(connection, stmt, key).await;
            let failed = outcome.is_err();
            deliverer.deliver(idx, outcome);
            idx += 1;
            if failed && connection.reuse_state() != ReuseState::ProtocolIdle {
                deliverer.fail_remaining(|| "连接异常中断".to_owned());
                return SessionHygiene::Quarantine;
            }
        }
        if connection.reuse_state() == ReuseState::ProtocolIdle {
            SessionHygiene::Verified
        } else {
            SessionHygiene::Quarantine
        }
    }
}

/// 批式多路复用派发器模式（`compio-service`，与 `tokio-mux`/`tokio-tpc-mux`/`pgx-mux` 对等）。
async fn worker_service<T, F, Fut>(
    connect: F,
    spec: TaskWorkerSpec,
    sync: WorkerSync<'_>,
) -> Result<(u64, u64, Latency), String>
where
    T: WireTransport + 'static,
    F: Fn() -> Fut,
    Fut: Future<Output = Result<PoolEntry<T, PreparedStatement>, String>>,
{
    let Some(cap) = NonZeroUsize::new(spec.connections) else {
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("服务连接数必须大于零".to_owned());
    };
    let max_waiters = spec
        .tasks
        .saturating_add(16)
        .max(spec.connections.saturating_mul(16));
    let Ok(pool) = LocalPool::try_new(cap, max_waiters, PoolReuse::VerifyOnRelease) else {
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("初始化 LocalPool 失败".to_owned());
    };
    if pool
        .prewarm(|| {
            let fut = connect();
            async move { fut.await.map_err(PrewarmFailure::Uncertain) }
        })
        .await
        .is_err()
    {
        drop(pool.close().await);
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("预热 LocalPool 失败".to_owned());
    }

    let max_batch = NonZeroUsize::new(spec.inflight.max(1)).unwrap_or(NonZeroUsize::MIN);
    let queue_items = NonZeroUsize::new(
        spec.tasks
            .max(spec.connections.saturating_mul(max_batch.get()))
            .saturating_add(spec.connections),
    )
    .unwrap_or(NonZeroUsize::MIN);
    let bytes_per_req = if spec.workload == Workload::Write {
        8
    } else {
        4
    };
    let queue_bytes = NonZeroUsize::new(queue_items.get().saturating_mul(bytes_per_req).max(1024))
        .unwrap_or(NonZeroUsize::MIN);
    let limits = match DispatchLimits::pipelined(cap, max_batch, queue_items, queue_bytes) {
        Ok(l) => l,
        Err(error) => {
            drop(pool.close().await);
            abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
            return Err(format!("构造派发限额失败：{error}"));
        }
    };

    if spec.workload == Workload::Write {
        let dispatcher = match BatchDispatcher::try_new(pool.clone(), BatchWriteOp, limits) {
            Ok(d) => d,
            Err(error) => {
                drop(pool.close().await);
                abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
                return Err(format!("初始化 Write BatchDispatcher 失败：{error}"));
            }
        };
        let res = run_service_tasks(&dispatcher, spec, sync).await;
        drop(dispatcher.close());
        drop(pool.close().await);
        return res;
    }

    let dispatcher = match BatchDispatcher::try_new(
        pool.clone(),
        BatchReadOp {
            inflight: max_batch.get(),
            max_conns_per_worker: spec.connections,
        },
        limits,
    ) {
        Ok(d) => d,
        Err(error) => {
            drop(pool.close().await);
            abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
            return Err(format!("初始化 Read BatchDispatcher 失败：{error}"));
        }
    };
    let res = run_service_tasks(&dispatcher, spec, sync).await;
    drop(dispatcher.close());
    drop(pool.close().await);
    res
}

async fn run_service_tasks<T, O>(
    dispatcher: &BatchDispatcher<T, PreparedStatement, LocalPool<T, PreparedStatement>, O>,
    spec: TaskWorkerSpec,
    sync: WorkerSync<'_>,
) -> Result<(u64, u64, Latency), String>
where
    T: WireTransport + 'static,
    O: BatchOperation<T, PreparedStatement, Request = i32, Response = (), Error = String>,
{
    let worker_latency = Rc::new(RefCell::new(Latency::new()));
    let warmup_err_cell = Rc::new(RefCell::new(None::<String>));
    let go_gate = LocalGate::new(spec.tasks);
    let ready_cd = LocalCountdown::new(spec.tasks);
    let done_cd = LocalCountdown::new(spec.tasks);
    let local_abort = Rc::new(Cell::new(false));
    let deadlines = Rc::new(Cell::new((Instant::now(), Instant::now())));

    let warmup_deadline = Instant::now() + Duration::from_secs(spec.timing.warmup_seconds);
    let mut task_handles = Vec::with_capacity(spec.tasks);
    for local in 0..spec.tasks {
        let d = dispatcher.clone();
        let lat = Rc::clone(&worker_latency);
        let warm_err = Rc::clone(&warmup_err_cell);
        let gate = go_gate.clone();
        let ready = ready_cd.clone();
        let done = done_cd.clone();
        let abort = Rc::clone(&local_abort);
        let dl = Rc::clone(&deadlines);
        let mut lane_quota = sync.quota.lane();
        let lane_id = spec.task_offset + local;
        task_handles.push(compio::runtime::spawn(async move {
            let mut ready_guard = CountdownGuard::new(ready);
            let mut done_guard = CountdownGuard::new(done);

            let execute = async |request| {
                d.submit(request)
                    .await
                    .map_err(|err| format!("派发请求执行失败：{err}"))
            };
            let mut iter = 0_u64;
            while Instant::now() < warmup_deadline {
                let req = if spec.workload == Workload::Write {
                    write_key(lane_id, iter, spec.total_tasks, spec.write_total)
                } else {
                    VALUE
                };
                if let Err(error) = execute(req).await {
                    let mut slot = warm_err.borrow_mut();
                    if slot.is_none() {
                        *slot = Some(error);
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
                    write_key(lane_id, count, spec.total_tasks, spec.write_total)
                } else {
                    VALUE
                };
                if let Err(e) = execute(req).await {
                    latency::mark_failure(&e);
                    res = Err(e);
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

    ready_cd.wait().await;
    let warmup_err = warmup_err_cell.borrow_mut().take();
    if warmup_err.is_some() {
        sync.init_failed.store(true, Ordering::Release);
    }

    sync.start_gate.wait();
    sync.start_gate.wait();
    if sync.init_failed.load(Ordering::Acquire) {
        local_abort.set(true);
        go_gate.open();
        sync.end_gate.wait();
        sync.end_gate.wait();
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

    sync.end_gate.wait();
    sync.end_gate.wait();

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
