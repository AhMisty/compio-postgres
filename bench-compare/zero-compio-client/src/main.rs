//! `zero-postgres`（`compio` 后端）对照基准客户端。
//!
//! 因上游 `zero-postgres` 在编译期启用 `compio-tls` 后会对所有 TCP 连接无条件发送 `SSLRequest`，
//! 构建脚本分别编译纯明文二进制 `compare-zero-compio`（不启用 `compio-tls`，TCP 明文零 `SSLRequest`）
//! 与 TLS 二进制 `compare-zero-compio-tls`（启用 `tls` 特性），确保明文与加密轨道协议语义同构。
//!
//! 支持以下显式对照模式（均通过 `CPG_CLIENT_MODE` 指定）：
//! - `zero-compio`：直连 `zero_postgres::compio::Conn`，逐语句独立 `Sync`（`D=1` 与 `D>1` 滑动窗口流水线、标准 3 往返写事务与 PQC TLS 登录）；
//! - `zero-compio-group`：显式组级共享单 `Sync` 批流水线（每批 `D` 条查询仅发送一次 `Sync`，与 `compio-group`/`pgx-group`/`pgx-batch` 同口径）；
//! - `zero-compio-pool`：`zero_postgres::compio::Pool` 本地连接池（`D=1`，预先建满空闲连接）；
//! - `zero-compio-tx-pipeline`：基于 `Conn::pipeline` 的单往返流水线写事务（仅用于独立 `tx_pipeline` 阶段，与 `compio-tx-pipeline` 同口径）。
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

#[cfg(feature = "tls")]
use bench_common::pqc_tls;
use bench_common::{latency, local_sync};

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static BENCH_GLOBAL_ALLOC: latency::CountingSystemAlloc = latency::CountingSystemAlloc;

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io::Write,
    net::ToSocketAddrs,
    process::ExitCode,
    rc::Rc,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(feature = "tls")]
use latency::tls_settings;
use latency::{
    CSV_HEADER, LaneQuota, Latency, MeasurementClock, RunConfig, RunResult, SharedQuota, Workload,
    diff_process, distribute, duration_nanos, elapsed_nanos, env_string, sample_process, write_key,
    write_rows,
};
use local_sync::{CountdownGuard, LocalCountdown, LocalGate};
#[cfg(feature = "tls")]
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        Resumption, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
#[cfg(feature = "tls")]
use zero_postgres::TlsMode;
use zero_postgres::{
    ClientTimeout, Opts, PreparedStatement, Ticket,
    compio::{Conn, Pool},
    protocol::types::oid,
};

use latency::{SQL_READ, SQL_WRITE};

const VALUE: i32 = 42;

/// `zero-postgres` 将 `Opts::host` 同时用于 TCP 拨号与 TLS 证书校验。
/// 本包装器委托标准 `WebPkiServerVerifier` 按 `CPG_TLS_SERVER_NAME` 执行完整信任链与主机名校验，
/// 允许 `Opts::host` 直接填写数据库 IP 地址而无需修改宿主机 `/etc/hosts`。
#[cfg(feature = "tls")]
#[derive(Debug)]
struct PinnedServerNameVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected_name: ServerName<'static>,
}

#[cfg(feature = "tls")]
impl ServerCertVerifier for PinnedServerNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.expected_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(feature = "tls")]
fn build_pinned_pqc_client_config(
    ca_pem: &[u8],
    server_name: &str,
) -> Result<(ClientConfig, Arc<pqc_tls::Mlkem1024Verifier>), String> {
    let expected_name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| "无效的 TLS 服务端主机名".to_owned())?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|_| "解析 CA 证书失败".to_owned())?;
        roots.add(cert).map_err(|_| "加载 CA 证书失败".to_owned())?;
    }
    if roots.is_empty() {
        return Err("CA 证书文件为空".to_owned());
    }
    let provider = pqc_tls::pqc_kem_provider();
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .map_err(|_| "构造 WebPKI 证书验证器失败".to_owned())?;
    let verifier = Arc::new(PinnedServerNameVerifier {
        inner,
        expected_name,
    });
    let handshake_verifier = pqc_tls::Mlkem1024Verifier::new();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "配置纯后量子 TLS 1.3 失败".to_owned())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    cfg.key_log = Arc::<pqc_tls::Mlkem1024Verifier>::clone(&handshake_verifier);
    Ok((cfg, handshake_verifier))
}

#[derive(Clone, Default)]
struct TlsVerifier {
    #[cfg(feature = "tls")]
    inner: Option<Arc<pqc_tls::Mlkem1024Verifier>>,
    #[cfg(not(feature = "tls"))]
    required: bool,
}

impl TlsVerifier {
    fn verify_one(&self) -> Result<(), String> {
        #[cfg(feature = "tls")]
        if let Some(verifier) = &self.inner {
            verifier.verify_handshake()?;
        }
        #[cfg(not(feature = "tls"))]
        if self.required {
            return Err("TLS 负载请运行启用 tls 特性的 compare-zero-compio-tls".to_owned());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ZeroMode {
    PerStatement,
    Group,
    Pool,
    TxPipeline,
}

enum PreparedPlan {
    Read(PreparedStatement),
    Write(PreparedStatement),
    TxPipeline {
        begin: PreparedStatement,
        write: PreparedStatement,
        commit: PreparedStatement,
    },
}

#[derive(Clone, Copy)]
struct TimingWindow {
    warmup_seconds: u64,
    seconds: u64,
    max_seconds: u64,
}

#[derive(Clone, Copy)]
struct WorkerSync<'a> {
    quota: &'a Arc<SharedQuota>,
    init_failed: &'a AtomicBool,
    start_gate: &'a Barrier,
    end_gate: &'a Barrier,
}

#[derive(Clone, Copy)]
struct DirectSpec {
    conn_offset: usize,
    total_conns: usize,
    mode: ZeroMode,
    inflight: usize,
    write_total: usize,
    timing: TimingWindow,
}

#[derive(Clone, Copy)]
struct PoolSpec {
    connections: usize,
    tasks: usize,
    task_offset: usize,
    total_tasks: usize,
    workload: Workload,
    write_total: usize,
    timing: TimingWindow,
}

struct LaneCtx<'a> {
    mode: ZeroMode,
    inflight: usize,
    lane_id: usize,
    total_lanes: usize,
    write_total: usize,
    deadline: Instant,
    hard_deadline: Instant,
    latency: Option<&'a mut Latency>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-zero-compio", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn build_worker_runtime(thread_limit: usize) -> Result<compio::runtime::Runtime, String> {
    let limit = thread_limit.max(4);
    #[cfg(target_os = "linux")]
    {
        let mut proactor = compio::driver::ProactorBuilder::new();
        proactor.single_issuer(true);
        proactor.coop_taskrun(true);
        proactor.taskrun_flag(true);
        proactor.defer_taskrun(true);
        proactor.thread_pool_limit(limit);
        if let Ok(rt) = compio::runtime::Runtime::builder()
            .with_proactor(proactor)
            .build()
        {
            return Ok(rt);
        }
    }
    let mut fallback = compio::driver::ProactorBuilder::new();
    fallback.thread_pool_limit(limit);
    compio::runtime::Runtime::builder()
        .with_proactor(fallback)
        .build()
        .map_err(|_| "创建 compio runtime 失败".to_owned())
}

fn parse_mode(raw: &str) -> Result<ZeroMode, String> {
    match raw {
        "zero-compio" => Ok(ZeroMode::PerStatement),
        "zero-compio-group" => Ok(ZeroMode::Group),
        "zero-compio-pool" => Ok(ZeroMode::Pool),
        "zero-compio-tx-pipeline" => Ok(ZeroMode::TxPipeline),
        other => Err(format!("未知 zero-postgres 客户端模式：{other}")),
    }
}

fn load_opts(config: &RunConfig) -> Result<(Opts, TlsVerifier), String> {
    let encrypted = matches!(config.workload, Workload::Tls | Workload::TlsConnect);
    let unix = latency::unix_endpoint_from_env(encrypted)?;
    let user = env_string("CPG_USER", "postgres");
    let database = env_string("CPG_DATABASE", "postgres");
    let password = std::env::var("CPG_PASSWORD").unwrap_or_default();

    // 禁用默认 5 秒客户端定时器与回环自动升级 Unix 套接字，确保零额外定时器开销且严格走指定传输层。
    let mut opts = Opts {
        user,
        database: Some(database),
        password: Some(password),
        upgrade_to_unix_socket: false,
        client_timeout: ClientTimeout {
            connect: None,
            query: None,
            ..ClientTimeout::default()
        },
        ..Opts::default()
    };

    if let Some(endpoint) = unix {
        opts.socket = Some(endpoint.socket_path.to_string_lossy().into_owned());
        opts.port = endpoint.port;
        #[cfg(feature = "tls")]
        {
            opts.tls_mode = TlsMode::Insecure;
        }
        return Ok((opts, TlsVerifier::default()));
    }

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
    opts.host = resolved.ip().to_string();
    opts.port = resolved.port();

    #[cfg(feature = "tls")]
    {
        if !encrypted {
            return Err(
                "明文 TCP 负载请运行未启用 compio-tls 的 compare-zero-compio，避免发送 SSLRequest"
                    .to_owned(),
            );
        }
        let (server_name, ca_pem) = tls_settings()?;
        let (tls_cfg, verifier) = build_pinned_pqc_client_config(&ca_pem, &server_name)?;
        opts.tls_mode = TlsMode::Hardened;
        opts.tls_config = Some(Arc::new(tls_cfg));
        Ok((
            opts,
            TlsVerifier {
                inner: Some(verifier),
            },
        ))
    }
    #[cfg(not(feature = "tls"))]
    {
        if encrypted {
            return Err("TLS 负载请运行启用 tls 特性的 compare-zero-compio-tls".to_owned());
        }
        Ok((opts, TlsVerifier::default()))
    }
}

async fn login_cycle(opts: &Opts, tls_verifier: &TlsVerifier) -> Result<u64, String> {
    let start = Instant::now();
    let conn = Conn::new(opts.clone())
        .await
        .map_err(|_| "zero-compio TLS 登录失败".to_owned())?;
    let nanos = elapsed_nanos(start);
    let verified = tls_verifier.verify_one();
    conn.close()
        .await
        .map_err(|_| "关闭 zero-compio 连接失败".to_owned())?;
    verified?;
    Ok(nanos)
}

fn run_tls_logins(config: &RunConfig) -> Result<RunResult, String> {
    if config.client != "zero-compio" {
        return Err("TLS 登录仅支持 zero-compio 直连模式".to_owned());
    }
    let (opts, tls_verifier) = load_opts(config)?;
    let opts = Arc::new(opts);
    latency::measure_tls_connect_workers(config, |lanes| {
        let runtime = build_worker_runtime(lanes)?;
        let template = Arc::clone(&opts);
        let verifier = tls_verifier.clone();
        let mut tasks = Vec::with_capacity(lanes);
        Ok(move |phase: latency::LoginPhase| {
            runtime.block_on(async {
                for _ in 0..lanes {
                    let template = Arc::clone(&template);
                    let verifier = verifier.clone();
                    let phase = phase.clone();
                    tasks.push(compio::runtime::spawn(async move {
                        phase
                            .run(async || login_cycle(&template, &verifier).await)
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
    })
}

async fn prepare_direct(
    conn: &mut Conn,
    workload: Workload,
    mode: ZeroMode,
) -> Result<PreparedPlan, String> {
    if mode == ZeroMode::TxPipeline {
        if workload != Workload::Write {
            return Err("zero-compio-tx-pipeline 仅支持写事务负载".to_owned());
        }
        let begin = conn
            .prepare("BEGIN")
            .await
            .map_err(|_| "预备 BEGIN 失败".to_owned())?;
        let write = conn
            .prepare_typed(SQL_WRITE, &[oid::INT8, oid::INT4, oid::INT4])
            .await
            .map_err(|_| "预备写更新语句失败".to_owned())?;
        let commit = conn
            .prepare("COMMIT")
            .await
            .map_err(|_| "预备 COMMIT 失败".to_owned())?;
        return Ok(PreparedPlan::TxPipeline {
            begin,
            write,
            commit,
        });
    }
    match workload {
        Workload::Read | Workload::Tls | Workload::Concurrency => conn
            .prepare_typed(SQL_READ, &[oid::INT4])
            .await
            .map(PreparedPlan::Read)
            .map_err(|_| "预备点查语句失败".to_owned()),
        Workload::Write => conn
            .prepare_typed(SQL_WRITE, &[oid::INT8, oid::INT4, oid::INT4])
            .await
            .map(PreparedPlan::Write)
            .map_err(|_| "预备写更新语句失败".to_owned()),
        Workload::CopyIn | Workload::CopyOut | Workload::TlsConnect => {
            Err("当前工作负载不支持 zero-compio 预备语句路径".to_owned())
        }
    }
}

fn abort_before_start(init_failed: &AtomicBool, start_gate: &Barrier, end_gate: &Barrier) {
    init_failed.store(true, Ordering::Release);
    start_gate.wait();
    start_gate.wait();
    end_gate.wait();
    end_gate.wait();
}

fn run_connected(config: &RunConfig) -> Result<RunResult, String> {
    let mode = parse_mode(&config.client)?;
    if mode == ZeroMode::Pool && config.inflight != 1 {
        return Err("zero-compio-pool 仅支持 inflight=1".to_owned());
    }
    if mode == ZeroMode::Group && (config.workload != Workload::Read || config.inflight <= 1) {
        return Err("zero-compio-group 仅支持 read 负载且 inflight>1".to_owned());
    }
    if mode == ZeroMode::TxPipeline && (config.workload != Workload::Write || config.inflight != 1)
    {
        return Err("zero-compio-tx-pipeline 仅支持 write 负载且 inflight=1".to_owned());
    }

    let (base_opts, tls_verifier) = load_opts(config)?;
    let start_gate = Arc::new(Barrier::new(config.workers + 1));
    let end_gate = Arc::new(Barrier::new(config.workers + 1));
    let init_failed = Arc::new(AtomicBool::new(false));
    let quota = SharedQuota::from_config(config);
    let write_total = write_rows();
    let total_conns = config.connections;
    let total_tasks = config.concurrency;
    let mut handles = Vec::with_capacity(config.workers);

    for worker_index in 0..config.workers {
        let conns = distribute(total_conns, config.workers, worker_index);
        let tasks = distribute(total_tasks, config.workers, worker_index);
        let conn_offset: usize = (0..worker_index)
            .map(|idx| distribute(total_conns, config.workers, idx))
            .sum();
        let task_offset: usize = (0..worker_index)
            .map(|idx| distribute(total_tasks, config.workers, idx))
            .sum();
        let opts = base_opts.clone();
        let tls_verifier = tls_verifier.clone();
        let start_gate = Arc::clone(&start_gate);
        let end_gate = Arc::clone(&end_gate);
        let init_failed = Arc::clone(&init_failed);
        let quota = Arc::clone(&quota);
        let workload = config.workload;
        let inflight = config.inflight;
        let timing = TimingWindow {
            warmup_seconds: config.warmup_seconds,
            seconds: config.seconds,
            max_seconds: config.max_seconds,
        };

        handles.push(std::thread::spawn(move || {
            let runtime = match build_worker_runtime(conns) {
                Ok(rt) => rt,
                Err(err) => {
                    abort_before_start(&init_failed, &start_gate, &end_gate);
                    return Err(err);
                }
            };
            let sync = WorkerSync {
                quota: &quota,
                init_failed: &init_failed,
                start_gate: &start_gate,
                end_gate: &end_gate,
            };
            runtime.block_on(async {
                if mode == ZeroMode::Pool {
                    worker_pool(
                        opts,
                        tls_verifier,
                        PoolSpec {
                            connections: conns,
                            tasks,
                            task_offset,
                            total_tasks,
                            workload,
                            write_total,
                            timing,
                        },
                        sync,
                    )
                    .await
                } else {
                    let mut clients = Vec::with_capacity(conns);
                    for _ in 0..conns {
                        let Ok(mut c) = Conn::new(opts.clone()).await else {
                            abort_before_start(&init_failed, &start_gate, &end_gate);
                            return Err("zero-compio 建连失败".to_owned());
                        };
                        if let Err(err) = tls_verifier.verify_one() {
                            drop(c.close().await);
                            abort_before_start(&init_failed, &start_gate, &end_gate);
                            return Err(err);
                        }
                        let plan = match prepare_direct(&mut c, workload, mode).await {
                            Ok(plan) => plan,
                            Err(err) => {
                                drop(c.close().await);
                                abort_before_start(&init_failed, &start_gate, &end_gate);
                                return Err(err);
                            }
                        };
                        clients.push((c, plan));
                    }
                    worker_direct(
                        clients,
                        DirectSpec {
                            conn_offset,
                            total_conns,
                            mode,
                            inflight,
                            write_total,
                            timing,
                        },
                        sync,
                    )
                    .await
                }
            })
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
    latency::write_row(config, &result, &mut out)
}

async fn worker_direct(
    clients: Vec<(Conn, PreparedPlan)>,
    spec: DirectSpec,
    sync: WorkerSync<'_>,
) -> Result<(u64, u64, Latency), String> {
    let lane_count = clients.len();
    let warmup_err_cell = Rc::new(RefCell::new(None::<String>));
    let go_gate = LocalGate::new(lane_count);
    let ready_cd = LocalCountdown::new(lane_count);
    let done_cd = LocalCountdown::new(lane_count);
    let local_abort = Rc::new(Cell::new(false));
    let deadlines = Rc::new(Cell::new((Instant::now(), Instant::now())));

    let warmup_deadline = Instant::now() + Duration::from_secs(spec.timing.warmup_seconds);
    let mut lane_handles = Vec::with_capacity(lane_count);

    for (idx, (mut conn, plan)) in clients.into_iter().enumerate() {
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
            let mut lane_latency = Latency::new();

            let mut warm_ctx = LaneCtx {
                mode: spec.mode,
                inflight: spec.inflight,
                lane_id,
                total_lanes: spec.total_conns,
                write_total: spec.write_total,
                deadline: warmup_deadline,
                hard_deadline: warmup_deadline,
                latency: None,
            };
            if let Err(err) = run_direct_lane(&mut conn, &plan, &mut warm_ctx, LaneQuota::warmup())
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
                return (conn, lane_latency, Ok((0_u64, 0_u64)));
            }

            let (deadline, hard_deadline) = dl.get();
            let mut measure_ctx = LaneCtx {
                mode: spec.mode,
                inflight: spec.inflight,
                lane_id,
                total_lanes: spec.total_conns,
                write_total: spec.write_total,
                deadline,
                hard_deadline,
                latency: Some(&mut lane_latency),
            };
            let res = run_direct_lane(&mut conn, &plan, &mut measure_ctx, lane_quota)
                .await
                .inspect_err(latency::mark_failure);
            done_guard.arrive_now();
            (conn, lane_latency, res)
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
            if let Ok((c, _, _)) = h.await {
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

    sync.end_gate.wait();
    sync.end_gate.wait();

    let mut total = 0_u64;
    let mut total_bytes = 0_u64;
    let mut merged = Latency::new();
    let mut first_err: Option<String> = None;
    let mut finished_clients = Vec::with_capacity(lane_handles.len());
    for h in lane_handles {
        let (c, lane_latency, res) = h.await.map_err(|_| "测量任务 panic".to_owned())?;
        finished_clients.push(c);
        merged.merge(lane_latency);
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
    Ok((total, total_bytes, merged))
}

async fn run_direct_lane(
    conn: &mut Conn,
    plan: &PreparedPlan,
    ctx: &mut LaneCtx<'_>,
    mut quota: LaneQuota,
) -> Result<(u64, u64), String> {
    let mut completed = 0_u64;
    let mut payload_bytes = 0_u64;

    match plan {
        PreparedPlan::Read(stmt) if ctx.inflight == 1 => {
            let mut now = Instant::now();
            loop {
                if !quota.should_continue_at(now, ctx.deadline, ctx.hard_deadline, completed) {
                    break;
                }
                let row: Option<(i32,)> = conn
                    .exec_first(stmt, (VALUE,))
                    .await
                    .map_err(|_| "zero-compio 单值点查失败".to_owned())?;
                if row != Some((VALUE,)) {
                    return Err("zero-compio 查询返回值与输入不符".to_owned());
                }
                completed += 1;
                payload_bytes += 4;
                let finished = Instant::now();
                if let Some(lat) = ctx.latency.as_mut() {
                    lat.record(duration_nanos(now, finished));
                }
                now = finished;
            }
        }
        PreparedPlan::Read(stmt) if ctx.mode == ZeroMode::Group => {
            let measure = ctx.latency.is_some();
            let mut batch: Vec<(Ticket<'_>, Option<Instant>)> = Vec::with_capacity(ctx.inflight);
            conn.pipeline(async |p| {
                loop {
                    let first_ts = Instant::now();
                    if !quota.should_continue_at(
                        first_ts,
                        ctx.deadline,
                        ctx.hard_deadline,
                        completed,
                    ) {
                        break;
                    }
                    batch.clear();
                    for idx in 0..ctx.inflight {
                        let start = if measure {
                            Some(if idx == 0 { first_ts } else { Instant::now() })
                        } else {
                            None
                        };
                        let ticket = p.exec(stmt, (VALUE,))?;
                        batch.push((ticket, start));
                    }
                    p.sync().await?;
                    for &(ticket, started_at) in &batch {
                        let row: Option<(i32,)> = p.claim_one(ticket).await?;
                        if row != Some((VALUE,)) {
                            return Err(zero_postgres::Error::InvalidUsage(
                                "查询返回值不符".to_owned(),
                            ));
                        }
                        completed += 1;
                        payload_bytes += 4;
                        if let (Some(lat), Some(t0)) = (ctx.latency.as_mut(), started_at) {
                            lat.record(elapsed_nanos(t0));
                        }
                    }
                    batch.clear();
                }
                Ok(())
            })
            .await
            .map_err(|_| "zero-compio-group 组批流水线执行失败".to_owned())?;
        }
        PreparedPlan::Read(stmt) => {
            let measure = ctx.latency.is_some();
            let mut admitted = 0_u64;
            let mut allowed = true;
            let mut window: VecDeque<(Ticket<'_>, Option<Instant>)> =
                VecDeque::with_capacity(ctx.inflight);
            conn.pipeline(async |p| {
                while window.len() < ctx.inflight && allowed {
                    let check_quota = (admitted & latency::PIPELINE_DEADLINE_MASK) == 0;
                    let now = (measure || check_quota).then(Instant::now);
                    if check_quota && let Some(ts) = now {
                        allowed =
                            quota.should_continue_at(ts, ctx.deadline, ctx.hard_deadline, admitted);
                    }
                    if !allowed {
                        break;
                    }
                    let ticket = p.exec(stmt, (VALUE,))?;
                    p.sync().await?;
                    window.push_back((ticket, if measure { now } else { None }));
                    admitted = admitted.wrapping_add(1);
                }
                while let Some((ticket, started_at)) = window.pop_front() {
                    let row: Option<(i32,)> = p.claim_one(ticket).await?;
                    if row != Some((VALUE,)) {
                        return Err(zero_postgres::Error::InvalidUsage(
                            "查询返回值不符".to_owned(),
                        ));
                    }
                    completed += 1;
                    payload_bytes += 4;
                    let check_quota = allowed && (admitted & latency::PIPELINE_DEADLINE_MASK) == 0;
                    let now = (measure || check_quota).then(Instant::now);
                    if let (Some(lat), Some(t0), Some(done_at)) =
                        (ctx.latency.as_mut(), started_at, now)
                    {
                        lat.record(duration_nanos(t0, done_at));
                    }
                    if check_quota && let Some(ts) = now {
                        allowed =
                            quota.should_continue_at(ts, ctx.deadline, ctx.hard_deadline, admitted);
                    }
                    if allowed {
                        let next_ticket = p.exec(stmt, (VALUE,))?;
                        p.sync().await?;
                        window.push_back((next_ticket, if measure { now } else { None }));
                        admitted = admitted.wrapping_add(1);
                    }
                }
                Ok(())
            })
            .await
            .map_err(|_| "zero-compio 流水线查询失败".to_owned())?;
        }
        PreparedPlan::Write(stmt) => {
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
                if let Some(lat) = ctx.latency.as_mut() {
                    lat.record(duration_nanos(now, finished));
                }
                now = finished;
            }
        }
        PreparedPlan::TxPipeline {
            begin,
            write,
            commit,
        } => {
            conn.pipeline(async |p| {
                let mut now = Instant::now();
                loop {
                    if !quota.should_continue_at(now, ctx.deadline, ctx.hard_deadline, completed) {
                        break;
                    }
                    let key = write_key(ctx.lane_id, completed, ctx.total_lanes, ctx.write_total);
                    let t_begin = p.exec(begin, ())?;
                    let t_write = p.exec(write, (1_i64, 1_i32, key))?;
                    let t_commit = p.exec(commit, ())?;
                    p.sync().await?;
                    p.claim_drop(t_begin).await?;
                    let row: Option<(i64, i32)> = p.claim_one(t_write).await?;
                    p.claim_drop(t_commit).await?;
                    let Some((bal, ver)) = row else {
                        return Err(zero_postgres::Error::InvalidUsage(
                            "事务更新未返回行".to_owned(),
                        ));
                    };
                    if !latency::valid_write_result(bal, ver) {
                        return Err(zero_postgres::Error::InvalidUsage(
                            "事务更新返回值异常".to_owned(),
                        ));
                    }
                    completed += 1;
                    payload_bytes += 12;
                    let finished = Instant::now();
                    if let Some(lat) = ctx.latency.as_mut() {
                        lat.record(duration_nanos(now, finished));
                    }
                    now = finished;
                }
                Ok(())
            })
            .await
            .map_err(|_| "zero-compio-tx-pipeline 单往返写事务失败".to_owned())?;
        }
    }

    Ok((completed, payload_bytes))
}

async fn exec_write_tx(conn: &mut Conn, stmt: &PreparedStatement, key: i32) -> Result<(), String> {
    conn.transaction(async |c, tx| {
        let row: Option<(i64, i32)> = c.exec_first(stmt, (1_i64, 1_i32, key)).await?;
        let Some((bal, ver)) = row else {
            drop(tx.rollback(c).await);
            return Err(zero_postgres::Error::InvalidUsage(
                "事务更新未返回行".to_owned(),
            ));
        };
        if !latency::valid_write_result(bal, ver) {
            drop(tx.rollback(c).await);
            return Err(zero_postgres::Error::InvalidUsage(
                "事务更新返回值异常".to_owned(),
            ));
        }
        tx.commit(c).await?;
        Ok(())
    })
    .await
    .map_err(|_| "zero-compio 写事务执行失败".to_owned())
}

/// `zero_postgres::compio::Pool` 连接池模式：每次归还由池内置逻辑执行 `DISCARD ALL`，
/// 因此查询通过匿名预备语句（`exec_first` 传入 SQL）执行。
async fn worker_pool(
    mut opts: Opts,
    tls_verifier: TlsVerifier,
    spec: PoolSpec,
    sync: WorkerSync<'_>,
) -> Result<(u64, u64, Latency), String> {
    if spec.connections == 0 {
        abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
        return Err("连接池容量必须大于零".to_owned());
    }
    opts.pool_max_idle_conn = spec.connections;
    opts.pool_max_concurrency = Some(spec.connections);
    let pool = Pool::new(opts);

    let mut prewarmed = Vec::with_capacity(spec.connections);
    for _ in 0..spec.connections {
        match pool.get().await {
            Ok(conn) => {
                if let Err(err) = tls_verifier.verify_one() {
                    drop(conn);
                    drop(prewarmed);
                    compio::time::sleep(Duration::from_millis(20)).await;
                    abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
                    return Err(err);
                }
                prewarmed.push(conn);
            }
            Err(_) => {
                drop(prewarmed);
                compio::time::sleep(Duration::from_millis(20)).await;
                abort_before_start(sync.init_failed, sync.start_gate, sync.end_gate);
                return Err("预热 zero-compio-pool 失败".to_owned());
            }
        }
    }
    drop(prewarmed);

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
        let pool_ref = Rc::clone(&pool);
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
                if let Err(err) = exec_pool_once(
                    &pool_ref,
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
                    &pool_ref,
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
    } else {
        // 无论零预热（排空 prewarmed）还是非零预热（排空末轮归还），均在进入同步测量屏障前排空后台 DISCARD ALL 往返。
        compio::time::sleep(Duration::from_millis(50)).await;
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
        compio::time::sleep(Duration::from_millis(20)).await;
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
    // 测量窗口外等待归还连接触发的后台 DISCARD ALL 完成，避免 runtime 退出时残留任务。
    compio::time::sleep(Duration::from_millis(20)).await;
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

async fn exec_pool_once(
    pool: &Rc<Pool>,
    workload: Workload,
    lane_id: usize,
    iter: u64,
    total_tasks: usize,
    write_total: usize,
) -> Result<(), String> {
    let mut conn = pool
        .get()
        .await
        .map_err(|_| "zero-compio-pool 借出连接失败".to_owned())?;
    match workload {
        Workload::Write => {
            let key = write_key(lane_id, iter, total_tasks, write_total);
            conn.transaction(async |c, tx| {
                let row: Option<(i64, i32)> = c.exec_first(SQL_WRITE, (1_i64, 1_i32, key)).await?;
                let Some((bal, ver)) = row else {
                    drop(tx.rollback(c).await);
                    return Err(zero_postgres::Error::InvalidUsage(
                        "事务更新未返回行".to_owned(),
                    ));
                };
                if !latency::valid_write_result(bal, ver) {
                    drop(tx.rollback(c).await);
                    return Err(zero_postgres::Error::InvalidUsage(
                        "事务更新返回值异常".to_owned(),
                    ));
                }
                tx.commit(c).await?;
                Ok(())
            })
            .await
            .map_err(|_| "zero-compio-pool 写事务失败".to_owned())
        }
        _ => {
            let row: Option<(i32,)> = conn
                .exec_first(SQL_READ, (VALUE,))
                .await
                .map_err(|_| "zero-compio-pool 点查失败".to_owned())?;
            drop(conn);
            if row == Some((VALUE,)) {
                Ok(())
            } else {
                Err("zero-compio-pool 点查返回值不符".to_owned())
            }
        }
    }
}
