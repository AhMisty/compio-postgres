//! compio + 同步 `postgres` crate（`spawn_blocking` + 条件变量连接池）对照客户端。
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
    collections::VecDeque,
    io::{BufRead, Write},
    net::{IpAddr, ToSocketAddrs},
    process::ExitCode,
    rc::Rc,
    sync::{
        Arc, Barrier, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use local_sync::{CountdownGuard, LocalCountdown, LocalGate, LocalPermitPool};

use latency::{
    CSV_HEADER, LaneQuota, Latency, MeasurementClock, RunConfig, RunResult, SharedQuota, Workload,
    diff_process, distribute, duration_nanos, elapsed_nanos, env_string, sample_process, write_key,
    write_rows,
};
use postgres::{
    Client, NoTls, Statement,
    config::{ChannelBinding, SslMode, SslNegotiation},
    types::Type,
};
use tokio_postgres_rustls::MakeRustlsConnect;

use latency::SQL_WRITE;
use latency::{SQL_COPY_IN, SQL_COPY_OUT, SQL_READ};
const VALUE: i32 = 42;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match latency::parse_arguments("compare-compio-sync", &args) {
        Ok(config) => config,
        Err(code) => return code,
    };
    if let Err(error) = latency::run_with_heap_trace(|| run(&config)) {
        latency::eprint_line(format_args!("{error}"));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

struct Login {
    config: postgres::Config,
    tls: Option<(MakeRustlsConnect, Arc<pqc_tls::Mlkem1024Verifier>)>,
}

impl Login {
    fn from_env(encrypted: bool) -> Result<Self, String> {
        let unix = latency::unix_endpoint_from_env(encrypted)?;
        let mut config = postgres::Config::new();
        config
            .user(&env_string("CPG_USER", "postgres"))
            .password(std::env::var("CPG_PASSWORD").unwrap_or_default())
            .dbname(&env_string("CPG_DATABASE", "postgres"));
        if let Some(unix) = unix {
            config
                .host(&unix.socket_dir)
                .port(unix.port)
                .ssl_mode(SslMode::Disable);
            return Ok(Self { config, tls: None });
        }
        let host = env_string("CPG_HOST", "127.0.0.1");
        let port = env_string("CPG_PORT", "5432")
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("CPG_PORT 无效")?;
        let address = match host.parse::<IpAddr>() {
            Ok(address) => address,
            Err(_) => (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|_| "解析数据库地址失败")?
                .next()
                .ok_or("数据库地址没有可用端点")?
                .ip(),
        };
        config.port(port);
        let tls = if encrypted {
            let (name, pem) = latency::tls_settings().map_err(|_| "未能读取 TLS CA 证书")?;
            config
                .host(&name)
                .hostaddr(address)
                .ssl_mode(SslMode::Require)
                .ssl_negotiation(SslNegotiation::Postgres)
                .channel_binding(ChannelBinding::Require);
            let (cfg, verifier) = pqc_tls::build_pure_pqc_client_config_verified(&pem)?;
            Some((MakeRustlsConnect::new(cfg), verifier))
        } else {
            config
                .host(&host)
                .hostaddr(address)
                .ssl_mode(SslMode::Disable);
            None
        };
        Ok(Self { config, tls })
    }

    fn connect(&self) -> Result<Client, String> {
        match &self.tls {
            Some((tls, verifier)) => {
                let client = self
                    .config
                    .connect(tls.clone())
                    .map_err(|_| "compio-sync 数据库建连失败".to_owned())?;
                if let Err(err) = verifier.verify_handshake() {
                    drop(client.close());
                    return Err(err);
                }
                Ok(client)
            }
            None => self
                .config
                .connect(NoTls)
                .map_err(|_| "compio-sync 数据库建连失败".to_owned()),
        }
    }

    fn connect_tls_cycle(&self, started: Instant) -> Result<u64, String> {
        let Some((tls, verifier)) = &self.tls else {
            return Err("TLS 登录缺少 TLS 配置".to_owned());
        };
        let client = self
            .config
            .connect(tls.clone())
            .map_err(|_| "compio-sync 数据库建连失败".to_owned())?;
        let ns = elapsed_nanos(started);
        let verified = verifier.verify_handshake();
        client.close().map_err(|_| "TLS 会话关闭失败".to_owned())?;
        verified?;
        Ok(ns)
    }
}

enum Prepared {
    Read(Statement),
    Write(Statement),
    CopyIn {
        statement: Statement,
        data: Arc<[u8]>,
        rows: u64,
    },
    CopyOut {
        statement: Statement,
        rows: u64,
        bytes: u64,
        latency: Latency,
    },
}

struct PooledSyncConn {
    client: Client,
    query: Prepared,
}

impl PooledSyncConn {
    fn execute(
        &mut self,
        key: i32,
        submitted: Instant,
        measure: bool,
    ) -> Result<(u64, u64), String> {
        let client = &mut self.client;
        match &mut self.query {
            Prepared::Read(stmt) => {
                let row = client
                    .query_one(&*stmt, &[&VALUE])
                    .map_err(|_| "点查失败".to_owned())?;
                if row
                    .try_get::<_, i32>(0)
                    .map_err(|_| "读取点查结果失败".to_owned())?
                    != VALUE
                {
                    return Err("返回值不符".to_owned());
                }
                Ok((1, 4))
            }
            Prepared::Write(stmt) => {
                let mut tx = client
                    .transaction()
                    .map_err(|_| "开启事务失败".to_owned())?;
                let row = tx
                    .query_one(&*stmt, &[&1_i64, &1_i32, &key])
                    .map_err(|_| "更新失败".to_owned())?;
                let bal: i64 = row.try_get(0).map_err(|_| "读取余额失败".to_owned())?;
                let ver: i32 = row.try_get(1).map_err(|_| "读取版本失败".to_owned())?;
                if !latency::valid_write_result(bal, ver) {
                    return Err("更新返回异常".to_owned());
                }
                tx.commit().map_err(|_| "提交事务失败".to_owned())?;
                Ok((1, 12))
            }
            Prepared::CopyIn {
                statement,
                data,
                rows,
            } => {
                let mut writer = client
                    .copy_in(&*statement)
                    .map_err(|_| "启动 COPY IN 失败".to_owned())?;
                writer
                    .write_all(data)
                    .map_err(|_| "发送 COPY IN 失败".to_owned())?;
                if writer
                    .finish()
                    .map_err(|_| "完成 COPY IN 失败".to_owned())?
                    != *rows
                {
                    return Err("COPY IN 服务端确认行数不符".to_owned());
                }
                Ok((*rows, latency::usize_to_u64(data.len())))
            }
            Prepared::CopyOut {
                statement,
                rows,
                bytes,
                latency,
            } => {
                let mut previous = submitted;
                let mut reader = client
                    .copy_out(&*statement)
                    .map_err(|_| "启动 COPY OUT 失败".to_owned())?;
                read_copy_rows(&mut reader, *rows, *bytes, || {
                    if measure {
                        let now = Instant::now();
                        latency.record(
                            u64::try_from(now.saturating_duration_since(previous).as_nanos())
                                .unwrap_or(u64::MAX),
                        );
                        previous = now;
                    }
                })
            }
        }
    }
}

/// COPY 文本载荷中的实际换行才结束一行。读取缓冲可以包含半行或多行。
fn read_copy_rows(
    reader: &mut impl BufRead,
    expected: u64,
    expected_bytes: u64,
    mut complete: impl FnMut(),
) -> Result<(u64, u64), String> {
    let mut rows = 0_u64;
    let mut bytes = 0_u64;
    let mut partial_bytes = 0_usize;
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|_| "读取 COPY OUT 失败".to_owned())?;
        if buf.is_empty() {
            break;
        }
        for piece in buf.split_inclusive(|&b| b == b'\n') {
            partial_bytes += piece.len();
            if piece.ends_with(b"\n") {
                if partial_bytes <= 1 {
                    return Err("COPY OUT 返回了空记录".to_owned());
                }
                rows += 1;
                complete();
                partial_bytes = 0;
            }
        }
        let consumed = buf.len();
        bytes += latency::usize_to_u64(consumed);
        reader.consume(consumed);
    }
    if partial_bytes != 0 || rows != expected || bytes != expected_bytes {
        return Err("COPY OUT 行边界或行数不符".to_owned());
    }
    Ok((rows, bytes))
}

/// 基于条件变量的阻塞连接池，避免等待连接时忙等自旋空耗 CPU。
struct SyncPool {
    queue: Mutex<VecDeque<PooledSyncConn>>,
    available: Condvar,
}

impl SyncPool {
    fn new(conns: VecDeque<PooledSyncConn>) -> Self {
        Self {
            queue: Mutex::new(conns),
            available: Condvar::new(),
        }
    }

    fn checkout(&self) -> Result<PooledSyncConn, String> {
        let mut guard = self.queue.lock().map_err(|_| "连接池锁损坏".to_owned())?;
        loop {
            if let Some(conn) = guard.pop_front() {
                return Ok(conn);
            }
            guard = self
                .available
                .wait(guard)
                .map_err(|_| "连接池条件变量损坏".to_owned())?;
        }
    }

    fn checkin(&self, conn: PooledSyncConn) {
        if let Ok(mut guard) = self.queue.lock() {
            guard.push_back(conn);
            self.available.notify_one();
        }
    }
}

/// 连接归属：1:1 独占模式避免全局池锁争用，并发池模式共享有界条件变量池。
#[derive(Clone)]
enum ConnSource {
    Pool(Arc<SyncPool>),
    Dedicated(Arc<Mutex<PooledSyncConn>>),
}

impl ConnSource {
    fn execute(&self, key: i32, start: Instant, measure: bool) -> Result<(u64, u64), String> {
        match self {
            Self::Pool(pool) => {
                let mut conn = std::mem::DropGuard::new(pool.checkout()?, |c| pool.checkin(c));
                conn.execute(key, start, measure)
            }
            Self::Dedicated(slot) => {
                let mut conn = slot.lock().map_err(|_| "连接锁损坏".to_owned())?;
                conn.execute(key, start, measure)
            }
        }
    }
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
        .map_err(|_| "建立 compio runtime 失败".to_owned())
}

fn run(config: &RunConfig) -> Result<(), String> {
    let login = Arc::new(Login::from_env(matches!(
        config.workload,
        Workload::Tls | Workload::TlsConnect
    ))?);
    if config.workload == Workload::TlsConnect {
        let result = latency::measure_tls_connect_workers(config, |lanes| {
            let rt = build_worker_runtime(lanes)?;
            let login = Arc::clone(&login);
            let mut handles = Vec::with_capacity(lanes);
            Ok(move |phase: latency::LoginPhase| {
                rt.block_on(async {
                    for _ in 0..lanes {
                        let login = Arc::clone(&login);
                        let phase = phase.clone();
                        handles.push(compio::runtime::spawn(async move {
                            phase
                                .run(async || {
                                    let login = Arc::clone(&login);
                                    // 计时起点位于进入阻塞线程池之前，与 run_task 及全部异步客户端保持一致。
                                    let started = Instant::now();
                                    compio::runtime::spawn_blocking(move || {
                                        login.connect_tls_cycle(started)
                                    })
                                    .await
                                    .map_err(|_| "spawn_blocking panic".to_owned())?
                                })
                                .await
                        }));
                    }
                    let mut failure = None;
                    while let Some(handle) = handles.pop() {
                        if let Err(err) = handle
                            .await
                            .map_err(|_| "TLS 连接任务异常退出".to_owned())
                            .and_then(|res| res)
                        {
                            failure.get_or_insert(err);
                        }
                    }
                    failure.map_or(Ok(()), Err)
                })
            })
        })?;
        return output(config, &result);
    }
    if config.inflight != 1 {
        return Err("同步 postgres 每连接仅支持一个在途操作，D 须为 1".to_owned());
    }
    let input_rows = latency::copy_in_rows();
    let data = (config.workload == Workload::CopyIn)
        .then(|| Arc::<[u8]>::from(latency::build_copy_in_payload(input_rows)));
    let output_rows = if config.workload == Workload::CopyOut {
        latency::copy_out_rows()
    } else {
        0
    };
    let output_bytes = latency::expected_copy_out_bytes(output_rows)?;
    let mut conns = VecDeque::with_capacity(config.connections);
    for _ in 0..config.connections {
        let mut client = login.connect()?;
        let query = match config.workload {
            Workload::Read | Workload::Tls | Workload::Concurrency => Prepared::Read(
                client
                    .prepare_typed(SQL_READ, &[Type::INT4])
                    .map_err(|_| "准备查询失败".to_owned())?,
            ),
            Workload::Write => Prepared::Write(
                client
                    .prepare_typed(SQL_WRITE, &[Type::INT8, Type::INT4, Type::INT4])
                    .map_err(|_| "准备更新失败".to_owned())?,
            ),
            Workload::CopyIn => Prepared::CopyIn {
                statement: client
                    .prepare(SQL_COPY_IN)
                    .map_err(|_| "准备 COPY IN 失败".to_owned())?,
                data: Arc::clone(data.as_ref().ok_or("缺少 COPY IN 数据")?),
                rows: latency::usize_to_u64(input_rows),
            },
            Workload::CopyOut => Prepared::CopyOut {
                statement: client
                    .prepare(SQL_COPY_OUT)
                    .map_err(|_| "准备 COPY OUT 失败".to_owned())?,
                rows: latency::usize_to_u64(output_rows),
                bytes: output_bytes,
                latency: Latency::new(),
            },
            Workload::TlsConnect => return Err("TLS 建连负载不使用连接池".to_owned()),
        };
        conns.push_back(PooledSyncConn { client, query });
    }
    let dedicated = config.connections == config.concurrency;
    let mut worker_pools: Vec<Arc<SyncPool>> = Vec::new();
    let mut dedicated_slots: Vec<Arc<Mutex<PooledSyncConn>>> = Vec::new();
    if dedicated {
        dedicated_slots = conns.into_iter().map(|c| Arc::new(Mutex::new(c))).collect();
    } else {
        worker_pools.reserve(config.workers);
        for worker_index in 0..config.workers {
            let count = distribute(config.connections, config.workers, worker_index);
            let slice: VecDeque<PooledSyncConn> = conns.drain(..count).collect();
            worker_pools.push(Arc::new(SyncPool::new(slice)));
        }
    }
    let start_gate = Arc::new(Barrier::new(config.workers + 1));
    let end_gate = Arc::new(Barrier::new(config.workers + 1));
    let init_failed = Arc::new(AtomicBool::new(false));
    let quota = SharedQuota::from_config(config);

    let mut handles = Vec::with_capacity(config.workers);
    for worker_index in 0..config.workers {
        let tasks = distribute(config.concurrency, config.workers, worker_index);
        let worker_conns = distribute(config.connections, config.workers, worker_index).max(1);
        let lane_offset: usize = (0..worker_index)
            .map(|idx| distribute(config.concurrency, config.workers, idx))
            .sum();
        let sources: Vec<ConnSource> = if dedicated {
            (0..tasks)
                .map(|local| {
                    dedicated_slots
                        .get(lane_offset + local)
                        .map(|slot| ConnSource::Dedicated(Arc::clone(slot)))
                        .ok_or_else(|| "缺少独享同步连接槽位".to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let p = worker_pools.get(worker_index).ok_or("缺少同步连接池")?;
            (0..tasks)
                .map(|_| ConnSource::Pool(Arc::clone(p)))
                .collect()
        };
        let start_gate = Arc::clone(&start_gate);
        let end_gate = Arc::clone(&end_gate);
        let init_failed = Arc::clone(&init_failed);
        let quota = Arc::clone(&quota);
        let workload = config.workload;
        let warmup = config.warmup_seconds;
        let seconds = config.seconds;
        let max_seconds = config.max_seconds;
        let total_tasks = config.concurrency;
        let rows = write_rows();

        let handle = std::thread::spawn(move || {
            let runtime = match build_worker_runtime(worker_conns) {
                Ok(rt) => rt,
                Err(err) => {
                    init_failed.store(true, Ordering::Release);
                    start_gate.wait();
                    start_gate.wait();
                    end_gate.wait();
                    end_gate.wait();
                    return Err(err);
                }
            };
            runtime.block_on(worker_main(WorkerCtx {
                sources,
                permit_limit: (!dedicated).then_some(worker_conns),
                init_failed,
                start_gate,
                end_gate,
                workload,
                lane_offset,
                total_tasks,
                rows,
                warmup_seconds: warmup,
                seconds,
                max_seconds,
                quota,
            }))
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

    if !dedicated {
        for pool in worker_pools {
            let mut slots = pool.queue.lock().map_err(|_| "连接池锁损坏")?;
            for slot in slots.drain(..) {
                if let Prepared::CopyOut { latency, .. } = slot.query {
                    merged.merge(latency);
                }
                slot.client.close().map_err(|_| "连接池关闭失败")?;
            }
        }
    } else {
        for slot in dedicated_slots {
            let inner = Arc::into_inner(slot)
                .ok_or("独占同步连接仍有未释放引用")?
                .into_inner()
                .map_err(|_| "连接锁损坏")?;
            if let Prepared::CopyOut { latency, .. } = inner.query {
                merged.merge(latency);
            }
            inner.client.close().map_err(|_| "连接关闭失败")?;
        }
    }
    let result = RunResult {
        latency: merged,
        completed: total_completed,
        payload_bytes: total_bytes,
        process: diff_process(before, after),
        interval,
    };
    output(config, &result)
}

fn output(config: &RunConfig, result: &RunResult) -> Result<(), String> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{CSV_HEADER}").map_err(|_| "写入 CSV 表头失败".to_owned())?;
    latency::write_row(config, result, &mut out)
}

struct WorkerCtx {
    sources: Vec<ConnSource>,
    permit_limit: Option<usize>,
    init_failed: Arc<AtomicBool>,
    start_gate: Arc<Barrier>,
    end_gate: Arc<Barrier>,
    workload: Workload,
    lane_offset: usize,
    total_tasks: usize,
    rows: usize,
    warmup_seconds: u64,
    seconds: u64,
    max_seconds: u64,
    quota: Arc<SharedQuota>,
}

#[derive(Clone, Copy)]
struct TaskCtx {
    workload: Workload,
    lane_id: usize,
    total_lanes: usize,
    rows: usize,
}

async fn worker_main(ctx: WorkerCtx) -> Result<(u64, u64, Latency), String> {
    let WorkerCtx {
        sources,
        permit_limit,
        init_failed,
        start_gate,
        end_gate,
        workload,
        lane_offset,
        total_tasks,
        rows,
        warmup_seconds,
        seconds,
        max_seconds,
        quota,
    } = ctx;
    let tasks = sources.len();
    let permit_pool = permit_limit.map(LocalPermitPool::new);
    let worker_latency =
        (workload != Workload::CopyOut).then(|| Rc::new(RefCell::new(Latency::new())));
    let warmup_err_cell = Rc::new(RefCell::new(None::<String>));
    let go_gate = LocalGate::new(tasks);
    let ready_cd = LocalCountdown::new(tasks);
    let done_cd = LocalCountdown::new(tasks);
    let local_abort = Rc::new(Cell::new(false));
    let deadlines = Rc::new(Cell::new((Instant::now(), Instant::now())));

    let warmup_deadline = Instant::now() + Duration::from_secs(warmup_seconds);
    let mut task_handles = Vec::with_capacity(tasks);
    for (local, source) in sources.into_iter().enumerate() {
        let permits = permit_pool.clone();
        let lat = worker_latency.as_ref().map(Rc::clone);
        let warm_err = Rc::clone(&warmup_err_cell);
        let gate = go_gate.clone();
        let ready = ready_cd.clone();
        let done = done_cd.clone();
        let abort = Rc::clone(&local_abort);
        let dl = Rc::clone(&deadlines);
        let mut lane_quota = quota.lane();
        let task_ctx = TaskCtx {
            workload,
            lane_id: lane_offset + local,
            total_lanes: total_tasks,
            rows,
        };
        task_handles.push(compio::runtime::spawn(async move {
            let mut ready_guard = CountdownGuard::new(ready);
            let mut done_guard = CountdownGuard::new(done);
            let mut warm_quota = LaneQuota::warmup();

            match run_task(
                &source,
                permits.as_ref(),
                task_ctx,
                warmup_deadline,
                warmup_deadline,
                &mut warm_quota,
                MeasureMode::Warmup,
            )
            .await
            {
                Ok((count, _)) => latency::write_warmup::record(count),
                Err(err) => {
                    let mut slot = warm_err.borrow_mut();
                    if slot.is_none() {
                        *slot = Some(err);
                    }
                }
            }

            ready_guard.arrive_now();
            gate.wait().await;
            if abort.get() {
                done_guard.arrive_now();
                return Ok::<(u64, u64), String>((0, 0));
            }

            let (deadline, hard_deadline) = dl.get();
            let outcome = run_task(
                &source,
                permits.as_ref(),
                task_ctx,
                deadline,
                hard_deadline,
                &mut lane_quota,
                MeasureMode::Measured(lat),
            )
            .await;
            done_guard.arrive_now();
            outcome
        }));
    }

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
        now + Duration::from_secs(seconds),
        now + Duration::from_secs(max_seconds),
    ));
    go_gate.open();
    done_cd.wait().await;

    end_gate.wait();
    end_gate.wait();

    let mut total = 0_u64;
    let mut bytes = 0_u64;
    let mut first_err: Option<String> = None;
    for h in task_handles {
        match h.await {
            Ok(Ok((count, payload))) => {
                total += count;
                bytes += payload;
            }
            Ok(Err(err)) if first_err.is_none() => first_err = Some(err),
            Err(_) if first_err.is_none() => first_err = Some("测量任务 panic".to_owned()),
            _ => {}
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    let latency = match worker_latency {
        Some(lat) => Rc::try_unwrap(lat)
            .map_err(|_| "worker 直方图仍有未释放引用".to_owned())?
            .into_inner(),
        None => Latency::new(),
    };
    Ok((total, bytes, latency))
}

enum MeasureMode {
    Warmup,
    Measured(Option<Rc<RefCell<Latency>>>),
}

async fn run_task(
    source: &ConnSource,
    permits: Option<&Rc<LocalPermitPool>>,
    ctx: TaskCtx,
    deadline: Instant,
    hard_deadline: Instant,
    quota: &mut LaneQuota,
    mode: MeasureMode,
) -> Result<(u64, u64), String> {
    let TaskCtx {
        workload,
        lane_id,
        total_lanes,
        rows,
    } = ctx;
    let (measure, latency) = match mode {
        MeasureMode::Warmup => (false, None),
        MeasureMode::Measured(lat) => (true, lat),
    };
    let mut completed = 0_u64;
    let mut payload_bytes = 0_u64;
    let mut start = Instant::now();
    loop {
        if !quota.should_continue_at(start, deadline, hard_deadline, completed) {
            break;
        }
        let _permit = if let Some(pool) = permits {
            Some(pool.acquire().await)
        } else {
            None
        };
        let source_ref = source.clone();
        let key = if workload == Workload::Write {
            write_key(lane_id, completed, total_lanes, rows)
        } else {
            VALUE
        };
        let (count, bytes) =
            compio::runtime::spawn_blocking(move || source_ref.execute(key, start, measure))
                .await
                .map_err(|_| "spawn_blocking panic".to_owned())
                .and_then(|result| result)
                .inspect_err(latency::mark_failure)?;
        drop(_permit);
        completed += count;
        payload_bytes += bytes;
        let finished = Instant::now();
        if workload != Workload::CopyOut
            && let Some(lat) = latency.as_ref()
        {
            lat.borrow_mut().record(duration_nanos(start, finished));
        }
        start = finished;
    }
    Ok((completed, payload_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    #[test]
    fn copy_row_samples_survive_split_and_coalesced_reads() -> Result<(), String> {
        let data = latency::build_copy_in_payload(12);
        let bytes = latency::expected_copy_out_bytes(12)?;
        if bytes != latency::usize_to_u64(data.len()) {
            return Err("载荷字节数与预期不符".to_owned());
        }
        for capacity in [1, 8, 73, data.len()] {
            let mut reader = BufReader::with_capacity(capacity, Cursor::new(&data));
            let mut samples = 0;
            if read_copy_rows(&mut reader, 12, bytes, || samples += 1)? != (12, bytes) {
                return Err("COPY OUT 行数或字节数不符".to_owned());
            }
            if samples != 12 {
                return Err("COPY OUT 行采样次数不符".to_owned());
            }
        }
        let truncated = data.get(..data.len().saturating_sub(1)).ok_or("切片失败")?;
        if read_copy_rows(&mut Cursor::new(truncated), 12, bytes, || {}).is_ok()
            || read_copy_rows(&mut Cursor::new(&data), 13, bytes, || {}).is_ok()
            || read_copy_rows(&mut Cursor::new(&data), 12, bytes - 1, || {}).is_ok()
        {
            return Err("异常边界输入未被拒绝".to_owned());
        }
        Ok(())
    }
}
