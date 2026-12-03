//! TLS 登录的通用采样窗口。一次操作返回到达 PostgreSQL Ready 的耗时，
//! 并在返回前完成关闭；关闭占用的时间计入整轮连接吞吐。

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use super::{
    HistogramPool, LaneQuota, Latency, MeasurementClock, RunConfig, RunResult, SharedQuota,
    diff_process, distribute, sample_process,
};

#[derive(Clone)]
pub(crate) struct LoginPhase {
    deadline: Instant,
    hard: Instant,
    quota: Option<Arc<SharedQuota>>,
    measured: bool,
    histograms: HistogramPool,
    failed: Arc<AtomicBool>,
}

impl LoginPhase {
    fn new(
        seconds: u64,
        maximum: u64,
        quota: Option<Arc<SharedQuota>>,
        measured: bool,
        histograms: HistogramPool,
        failed: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let now = Instant::now();
        Ok(Self {
            deadline: now
                .checked_add(Duration::from_secs(seconds))
                .ok_or("登录测量时间无效")?,
            hard: now
                .checked_add(Duration::from_secs(maximum))
                .ok_or("登录测量上限无效")?,
            quota,
            measured,
            histograms,
            failed,
        })
    }

    fn lane_quota(&self) -> LaneQuota {
        self.quota
            .as_ref()
            .map_or_else(LaneQuota::warmup, SharedQuota::lane)
    }

    fn active(&self, latency: &Latency, quota: &mut LaneQuota) -> bool {
        !self.failed.load(Ordering::Relaxed)
            && quota.should_continue(self.deadline, self.hard, latency.total())
    }

    fn observe(&self, result: Result<u64, String>, latency: &mut Latency) -> Result<(), String> {
        let value = result.inspect_err(|_| self.failed.store(true, Ordering::Relaxed))?;
        if self.measured {
            latency.record(value);
        }
        Ok(())
    }

    pub(crate) async fn run(
        self,
        mut cycle: impl AsyncFnMut() -> Result<u64, String>,
    ) -> Result<Latency, String> {
        let mut latency = self.histograms.take()?;
        let mut quota = self.lane_quota();
        while self.active(&latency, &mut quota) {
            let sample = cycle().await;
            self.observe(sample, &mut latency)?;
        }
        Ok(latency)
    }
}

pub(crate) fn measure_tls_connect(
    config: &RunConfig,
    mut drive: impl FnMut(LoginPhase) -> Result<Vec<Latency>, String>,
) -> Result<RunResult, String> {
    if config.connections == 0 || config.inflight != 1 || config.concurrency != config.connections {
        return Err("TLS 登录需要 D=1，任务数等于连接槽数".into());
    }
    let mut histograms = HistogramPool::new(config.connections);
    let failed = Arc::new(AtomicBool::new(false));
    if config.warmup_seconds != 0 {
        let warmed = drive(LoginPhase::new(
            config.warmup_seconds,
            config.warmup_seconds,
            None,
            false,
            histograms,
            Arc::clone(&failed),
        )?)?;
        if warmed.len() != config.connections || warmed.iter().any(|h| h.total() != 0) {
            return Err("登录预热的直方图数量或内容不符".into());
        }
        histograms = HistogramPool::from_histograms(warmed);
    }
    let before = sample_process(&config.interface);
    let clock = MeasurementClock::start();
    let quota = SharedQuota::from_config(config);
    let lanes = drive(LoginPhase::new(
        config.seconds,
        config.max_seconds,
        Some(quota),
        true,
        histograms,
        failed,
    )?)?;
    let interval = clock.finish();
    let after = sample_process(&config.interface);
    if lanes.len() != config.connections {
        return Err("TLS 登录实际任务数与配置不符".into());
    }
    let mut latency = Latency::new();
    for lane in lanes {
        latency.merge(lane);
    }
    let completed = latency.total();
    if completed == 0 || completed < config.min_samples {
        return Err("TLS 登录轮未达到有效观测门槛".into());
    }
    Ok(RunResult {
        latency,
        completed,
        payload_bytes: 0,
        interval,
        process: diff_process(before, after),
    })
}

/// 每个 OS worker 只初始化一次本地 runtime，预热和测量共享配置与 runtime。
/// 各线程在启动时或某阶段退出时关闭通道，协调线程能结束等待并回收所有 worker。
pub(crate) fn measure_tls_connect_workers<Init, Drive>(
    config: &RunConfig,
    init: Init,
) -> Result<RunResult, String>
where
    Init: Fn(usize) -> Result<Drive, String> + Sync,
    Drive: FnMut(LoginPhase) -> Result<Vec<Latency>, String>,
{
    if config.workers == 0 || config.workers > config.connections {
        return Err("TLS 登录需要每个 worker 至少一个连接槽".into());
    }
    thread::scope(|scope| {
        let init = &init;
        let mut workers = Vec::with_capacity(config.workers);
        for index in 0..config.workers {
            let (command, commands) = mpsc::sync_channel::<LoginPhase>(1);
            let (answer, answers) = mpsc::sync_channel(1);
            let lanes = distribute(config.connections, config.workers, index);
            thread::Builder::new()
                .spawn_scoped(scope, move || {
                    let mut drive = match init(lanes) {
                        Ok(drive) => drive,
                        Err(error) => {
                            drop(answer.send(Err(error)));
                            return;
                        }
                    };
                    if answer.send(Ok(Vec::new())).is_err() {
                        return;
                    }
                    for phase in commands {
                        if answer.send(drive(phase)).is_err() {
                            break;
                        }
                    }
                })
                .map_err(|error| format!("创建登录 worker 失败：{error}"))?;
            workers.push((command, answers));
        }
        for (_, ready) in &workers {
            ready.recv().map_err(|_| "登录 worker 初始化时退出")??;
        }
        measure_tls_connect(config, |phase| {
            for (command, _) in &workers {
                command
                    .send(phase.clone())
                    .map_err(|_| "登录 worker 已退出")?;
            }
            let mut result = Vec::with_capacity(config.connections);
            for (_, answer) in &workers {
                result.extend(answer.recv().map_err(|_| "登录 worker 未返回结果")??);
            }
            Ok(result)
        })
    })
}
