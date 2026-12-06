//! 同步 Diesel 的 libpq COPY。每条连接由一条阻塞线程独占，预热与测量复用同一连接。

use std::{
    io::BufRead,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use diesel::prelude::ExecuteCopyFromDsl;
use diesel::{Connection, PgConnection, pg::CopyFormat};

use bench_common::latency::{
    LaneQuota, Latency, MeasurementClock, RunConfig, RunResult, SharedQuota, Workload,
    build_copy_in_payload, copy_in_rows, copy_out_rows, diff_process, duration_nanos, env_string,
    expected_copy_out_bytes, sample_process, unix_endpoint_from_env, usize_to_u64,
};

diesel::table! {
    cpg_bench_copy (id) {
        id -> Int4,
        tag -> Text,
        payload -> Text,
    }
}
diesel::table! {
    cpg_bench_copy_out (id) {
        id -> Int4,
        tag -> Text,
        payload -> Text,
    }
}

fn conninfo() -> Result<String, String> {
    let mut fields = String::from(
        "sslmode=disable connect_timeout='0' options='' min_protocol_version=3.2 max_protocol_version=3.2",
    );
    let (host, hostaddr, port) = if let Some(unix) = unix_endpoint_from_env(false)? {
        (unix.socket_dir, String::new(), unix.port.to_string())
    } else {
        let host = env_string("CPG_HOST", "127.0.0.1");
        let port = env_string("CPG_PORT", "5432")
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| "CPG_PORT 无效".to_owned())?;
        use std::net::ToSocketAddrs as _;
        let resolved = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| "无法解析数据库端点".to_owned())?
            .next()
            .ok_or_else(|| "数据库端点为空".to_owned())?;
        (host, resolved.ip().to_string(), port.to_string())
    };
    for (key, value) in [
        ("host", host),
        ("hostaddr", hostaddr),
        ("port", port),
        ("user", env_string("CPG_USER", "postgres")),
        ("dbname", env_string("CPG_DATABASE", "postgres")),
        (
            "password",
            std::env::var("CPG_PASSWORD").unwrap_or_default(),
        ),
    ] {
        use std::fmt::Write as _;
        let _ = write!(
            fields,
            " {key}='{}'",
            value.replace('\\', "\\\\").replace('\'', "\\'")
        );
    }
    Ok(fields)
}

struct Work {
    kind: Workload,
    payload: Vec<u8>,
    rows: usize,
    bytes: u64,
}

impl Work {
    fn cycle(
        &self,
        conn: &mut PgConnection,
        latency: &mut Latency,
        measure: bool,
        start: Instant,
    ) -> Result<(u64, Instant), String> {
        if self.kind == Workload::CopyIn {
            let count = diesel::copy_from(cpg_bench_copy::table)
                .from_raw_data(cpg_bench_copy::table, |writer| {
                    writer
                        .write_all(&self.payload)
                        .map_err(|err| diesel::result::Error::SerializationError(Box::new(err)))
                })
                .with_format(CopyFormat::Text)
                .execute(conn)
                .map_err(|_| "Diesel COPY IN 失败")?;
            if count != self.rows {
                return Err("COPY IN 确认行数不符".into());
            }
            let finished = Instant::now();
            if measure {
                latency.record(duration_nanos(start, finished));
            }
            return Ok((usize_to_u64(self.rows), finished));
        }
        let mut stream = diesel::copy_to(cpg_bench_copy_out::table)
            .with_format(CopyFormat::Text)
            .load_raw(conn)
            .map_err(|_| "启动 Diesel COPY OUT 失败")?;
        let mut rows = 0;
        let mut bytes = 0;
        let mut last = start;
        loop {
            // PgConnection 给出的 BufRead 每次填充一条 PQgetCopyData 记录。
            let row = stream.fill_buf().map_err(|_| "读取 Diesel COPY OUT 失败")?;
            if row.is_empty() {
                break;
            }
            if row.last() != Some(&b'\n') {
                return Err("COPY OUT 行无换行结尾".into());
            }
            let length = row.len();
            if measure {
                let now = Instant::now();
                latency.record(duration_nanos(last, now));
                last = now;
            }
            bytes += usize_to_u64(length);
            rows += 1;
            stream.consume(length);
        }
        if !measure {
            last = Instant::now();
        }
        if rows != usize_to_u64(self.rows) || bytes != self.bytes {
            return Err("COPY OUT 行数或字节数不符".into());
        }
        Ok((rows, last))
    }
}

#[derive(Clone, Copy)]
struct Phase {
    measure: bool,
    deadline: Instant,
    hard: Instant,
}

impl Phase {
    fn new(seconds: u64, max_seconds: u64, measure: bool) -> Result<Self, String> {
        let now = Instant::now();
        Ok(Self {
            measure,
            deadline: now
                .checked_add(Duration::from_secs(seconds))
                .ok_or("运行时间无效")?,
            hard: now
                .checked_add(Duration::from_secs(max_seconds))
                .ok_or("运行上限无效")?,
        })
    }
}

pub(super) fn run(config: &RunConfig) -> Result<RunResult, String> {
    if config.client != "diesel-sync-copy"
        || config.inflight != 1
        || config.connections != config.concurrency
    {
        return Err("同步 Diesel COPY 需要 diesel-sync-copy、D=1 且每条连接一个任务".into());
    }
    let input = config.workload == Workload::CopyIn;
    let rows = if input {
        copy_in_rows()
    } else {
        copy_out_rows()
    };
    let payload = if input {
        build_copy_in_payload(rows)
    } else {
        Vec::new()
    };
    let bytes = if input {
        usize_to_u64(payload.len())
    } else {
        expected_copy_out_bytes(rows)?
    };
    let work = Work {
        kind: config.workload,
        payload,
        rows,
        bytes,
    };
    let dsn = conninfo()?;
    let failed = AtomicBool::new(false);
    let (histograms, window, process) = thread::scope(|scope| {
        let mut lanes = Vec::with_capacity(config.connections);
        let (ready, readiness) = mpsc::channel();
        for _ in 0..config.connections {
            let ready = ready.clone();
            let mut conn = PgConnection::establish(&dsn).map_err(|_| "无法建立 libpq 连接")?;
            let (send, phases) = mpsc::sync_channel::<(Phase, Latency, LaneQuota)>(1);
            let (report, recv) = mpsc::sync_channel(1);
            let failed = &failed;
            let work = &work;
            thread::Builder::new()
                .spawn_scoped(scope, move || {
                    if ready.send(()).is_err() {
                        return;
                    }
                    drop(ready);
                    for (phase, mut latency, mut quota) in phases {
                        let mut done = 0;
                        let mut now = Instant::now();
                        let result = (|| {
                            while !failed.load(Ordering::Relaxed)
                                && quota.should_continue_at(now, phase.deadline, phase.hard, done)
                            {
                                let (batch_done, finished) =
                                    work.cycle(&mut conn, &mut latency, phase.measure, now)?;
                                done += batch_done;
                                now = finished;
                            }
                            Ok::<_, String>((done, latency))
                        })()
                        .inspect_err(|_| failed.store(true, Ordering::Relaxed));
                        if report.send(result).is_err() {
                            break;
                        }
                    }
                })
                .map_err(|_| "创建 libpq 线程失败")?;
            lanes.push((send, recv));
        }
        drop(ready);
        if readiness.iter().count() != config.connections {
            return Err("libpq 工作线程未完成初始化".into());
        }
        let drive = |phase,
                     buffers: Vec<Latency>,
                     quota: Option<&Arc<SharedQuota>>|
         -> Result<Vec<(u64, Latency)>, String> {
            for ((send, _), latency) in lanes.iter().zip(buffers) {
                let lane_quota = quota.map_or_else(LaneQuota::warmup, SharedQuota::lane);
                send.send((phase, latency, lane_quota))
                    .map_err(|_| "libpq 任务已退出")?;
            }
            lanes
                .iter()
                .map(|(_, recv)| recv.recv().map_err(|_| "libpq 任务异常")?)
                .collect()
        };
        let mut buffers = (0..config.connections).map(|_| Latency::new()).collect();
        if config.warmup_seconds > 0 {
            buffers = drive(
                Phase::new(config.warmup_seconds, config.warmup_seconds, false)?,
                buffers,
                None,
            )?
            .into_iter()
            .map(|(_, lat)| lat)
            .collect();
        }
        let quota = SharedQuota::from_config(config);
        let before = sample_process(&config.interface);
        let clock = MeasurementClock::start();
        let histograms = drive(
            Phase::new(config.seconds, config.max_seconds, true)?,
            buffers,
            Some(&quota),
        )?;
        let interval = clock.finish();
        Ok::<_, String>((
            histograms,
            interval,
            diff_process(before, sample_process(&config.interface)),
        ))
    })?;
    let mut completed = 0_u64;
    let mut latency = Latency::new();
    for (done, lane) in histograms {
        completed += done;
        latency.merge(lane);
    }
    if completed == 0 || completed < config.min_samples {
        return Err("有效 COPY 样本不足".into());
    }
    let batches = completed / usize_to_u64(rows);
    let payload_bytes = batches.checked_mul(bytes).ok_or("COPY 载荷字节计数溢出")?;
    Ok(RunResult {
        latency,
        completed,
        payload_bytes,
        process,
        interval: window,
    })
}
