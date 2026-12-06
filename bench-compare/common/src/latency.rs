//! 对照客户端共用的延迟统计、进程指标与 CSV 输出。
//!
//! 本模块由工作区共享 crate `bench-common` 统一提供，保证所有 Rust 对照客户端使用同一套
//! 采样口径：每次完成都记录从本轮提交到该成员完成的纳秒延迟，写入同一分桶直方图与
//! 同一份精确尾部样本，因此分位定义与 CSV 列可直接横向比较。
//!
//! 直方图按纳秒分桶，相邻档位步长不超过当前量级的 1/128，跨档位取桶上界；
//! 距最大值不超过 [`EXACT_TAIL`] 个样本的分位直接给出原始值。均值用无溢出的
//! 纳秒总和除以样本数，与分位估计分开计算。

pub const SQL_COPY_IN: &str = "COPY cpg_bench_copy (id, tag, payload) FROM STDIN (FORMAT text)";
pub const SQL_COPY_OUT: &str = "COPY cpg_bench_copy_out (id, tag, payload) TO STDOUT (FORMAT text)";
pub const SQL_WRITE: &str = include_str!("../../go-pgx-client/write.sql").trim_ascii_end();
pub const SQL_READ: &str = "SELECT val FROM cpg_bench_read WHERE id = $1::int4";

use std::{
    cell::RefCell,
    collections::BinaryHeap,
    io::Write,
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// 饱和无损将 `usize` 转为 `u64`（用于计数与字节统计，消除显式 `as u64` 转换）。
#[inline]
#[must_use]
pub fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// 向标准错误输出一行诊断信息（避开 `clippy::print_stderr` 并在断管时静默忽略）。
pub fn eprint_line(args: std::fmt::Arguments<'_>) {
    let mut err = std::io::stderr().lock();
    drop(err.write_fmt(args));
    drop(err.write_all(b"\n"));
}

#[cfg(feature = "alloc-stats")]
pub use crate::heap_trace::CountingSystemAlloc;
pub use crate::heap_trace::{run_with_heap_trace, sample_alloc_stats};

/// 分位定义：CSV 列名、分子与分母（9 档连续分位：p50、p90、p99..p99.999999）。
pub const PERCENTILES: [(&str, u64, u64); 9] = [
    ("p50", 50, 100),
    ("p90", 90, 100),
    ("p99", 99, 100),
    ("p999", 999, 1_000),
    ("p9999", 9_999, 10_000),
    ("p99999", 99_999, 100_000),
    ("p999999", 999_999, 1_000_000),
    ("p9999999", 9_999_999, 10_000_000),
    ("p99999999", 99_999_999, 100_000_000),
];

const BUCKETS_PER_STAGE: usize = 1_024;
const BUCKETS_PER_STAGE_U64: u64 = 1_024;
const STAGES: usize = 10;
const BUCKETS: usize = BUCKETS_PER_STAGE * STAGES;
/// 精确尾部样本容量：在亿级（`10^8`）乃至更高样本规模下完整覆盖 `p99.999999` 精确排名。
pub const EXACT_TAIL: usize = 16_384;

/// 纳秒延迟的分桶直方图，附带精确尾部样本。
pub struct Latency {
    buckets: Box<[u64]>,
    exact: BinaryHeap<std::cmp::Reverse<u64>>,
    total: u64,
    max: u64,
    sum: u128,
}

/// 在计量前为每条连接或 runtime worker 准备直方图。任务只在首次领取时加锁。
#[derive(Clone)]
pub struct HistogramPool(Arc<Mutex<Vec<Latency>>>);

impl HistogramPool {
    #[must_use]
    pub fn new(count: usize) -> Self {
        Self::from_histograms((0..count).map(|_| Latency::new()).collect())
    }

    #[must_use]
    pub fn from_histograms(values: Vec<Latency>) -> Self {
        Self(Arc::new(Mutex::new(values)))
    }

    pub fn take(&self) -> Result<Latency, &'static str> {
        self.0
            .lock()
            .map_err(|_| "直方图领取锁损坏")?
            .pop()
            .ok_or("预分配直方图不足")
    }

    pub fn put(&self, latency: Latency) -> Result<(), &'static str> {
        self.0.lock().map_err(|_| "直方图归还锁损坏")?.push(latency);
        Ok(())
    }

    pub fn len_and_all_empty(&self) -> Result<(usize, bool), &'static str> {
        let guard = self.0.lock().map_err(|_| "直方图校验锁损坏")?;
        Ok((guard.len(), guard.iter().all(|h| h.total() == 0)))
    }

    pub fn take_all(&self) -> Result<Vec<Latency>, &'static str> {
        let mut guard = self.0.lock().map_err(|_| "直方图回收锁损坏")?;
        Ok(std::mem::take(&mut *guard))
    }
}

thread_local! {
    static THREAD_HISTOGRAM_POOL: RefCell<Option<HistogramPool>> = const { RefCell::new(None) };
    static THREAD_LOCAL_LATENCY: RefCell<Option<Latency>> = const { RefCell::new(None) };
}

/// 连续流水线每 16 次提交复查一次截止时间。各成员另行记录提交和完成时刻。
pub const PIPELINE_DEADLINE_MASK: u64 = 15;

/// 在当前线程的直方图记录纳秒延迟；首次取得缓冲后无跨线程同步。
#[inline]
pub fn record_thread_local(nanos: u64) {
    THREAD_LOCAL_LATENCY.with(|cell| {
        let mut slot = cell.borrow_mut();
        if let Some(latency) = slot.as_mut() {
            latency.record(nanos);
            return;
        }
        let histogram = THREAD_HISTOGRAM_POOL
            .with_borrow(|pool| pool.as_ref().and_then(|pool| pool.take().ok()));
        if let Some(mut latency) = histogram {
            latency.record(nanos);
            *slot = Some(latency);
        } else {
            mark_failure(&"当前 worker 未取得预分配直方图");
        }
    });
}

/// 取出当前 OS 线程累积的局部直方图（用于在线程退出钩子或主线程收尾时汇入汇总器）。
#[must_use]
pub fn take_thread_local() -> Option<Latency> {
    THREAD_LOCAL_LATENCY.with(|cell| cell.borrow_mut().take())
}

/// 跨多线程 runtime 汇总各工作线程局部直方图的收集器。
///
/// 首次采样领取预分配缓冲。此后的观测写入本线程的直方图，
/// 仅在工作线程退出（`on_thread_stop`）与主线程收尾时加锁归并一次。
#[derive(Clone)]
pub struct ThreadLocalLatencyCollector {
    pool: HistogramPool,
    collected: Arc<Mutex<Vec<Latency>>>,
}

impl ThreadLocalLatencyCollector {
    #[must_use]
    pub fn new(workers: usize) -> Self {
        Self {
            pool: HistogramPool::new(workers),
            collected: Arc::new(Mutex::new(Vec::with_capacity(workers))),
        }
    }

    pub fn on_thread_start_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let pool = self.pool.clone();
        move || THREAD_HISTOGRAM_POOL.with_borrow_mut(|slot| *slot = Some(pool.clone()))
    }

    /// 生成供 `tokio::runtime::Builder::on_thread_stop` 使用的线程退出收集回调。
    pub fn on_thread_stop_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let collected = Arc::clone(&self.collected);
        move || {
            if let Some(latency) = take_thread_local()
                && let Ok(mut guard) = collected.lock()
            {
                guard.push(latency);
            }
        }
    }

    /// 收割主线程局部样本并合并所有已退出工作线程的直方图。
    ///
    /// 调用前须先通过 `runtime.shutdown_timeout(...)` 等待所有 Tokio worker 线程退出，
    /// 确保每个 worker 的 `on_thread_stop` 钩子已经执行完毕。
    #[must_use]
    pub fn into_merged(self) -> Latency {
        let mut merged = Latency::new();
        if let Some(local) = take_thread_local() {
            merged.merge(local);
        }
        if let Ok(mut guard) = self.collected.lock() {
            for latency in std::mem::take(&mut *guard) {
                merged.merge(latency);
            }
        }
        merged
    }
}

/// 一次测量窗口的纯指标摘要（供多线程 runtime 先返回窗口统计、待线程停机后再合并直方图）。
pub struct RunWindow {
    pub completed: u64,
    pub payload_bytes: u64,
    pub process: ProcessSample,
    pub interval: MeasurementInterval,
}

impl RunWindow {
    #[must_use]
    pub fn with_latency(self, latency: Latency) -> RunResult {
        RunResult {
            latency,
            completed: self.completed,
            payload_bytes: self.payload_bytes,
            process: self.process,
            interval: self.interval,
        }
    }
}

/// 计算前后两次进程采样的增量。
#[must_use]
pub fn diff_process(before: ProcessSample, after: ProcessSample) -> ProcessSample {
    ProcessSample {
        cpu_seconds: (after.cpu_seconds - before.cpu_seconds).max(0.0),
        user_cpu_seconds: (after.user_cpu_seconds - before.user_cpu_seconds).max(0.0),
        sys_cpu_seconds: (after.sys_cpu_seconds - before.sys_cpu_seconds).max(0.0),
        rss_kib: after.rss_kib,
        voluntary_switches: after
            .voluntary_switches
            .saturating_sub(before.voluntary_switches),
        involuntary_switches: after
            .involuntary_switches
            .saturating_sub(before.involuntary_switches),
        syscr: after.syscr.saturating_sub(before.syscr),
        syscw: after.syscw.saturating_sub(before.syscw),
        alloc_count: after.alloc_count.saturating_sub(before.alloc_count),
        alloc_bytes: after.alloc_bytes.saturating_sub(before.alloc_bytes),
        rx_bytes: after.rx_bytes.saturating_sub(before.rx_bytes),
        tx_bytes: after.tx_bytes.saturating_sub(before.tx_bytes),
    }
}

impl Default for Latency {
    fn default() -> Self {
        Self::new()
    }
}

impl Latency {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buckets: vec![0_u64; BUCKETS].into_boxed_slice(),
            exact: BinaryHeap::with_capacity(EXACT_TAIL),
            total: 0,
            max: 0,
            sum: 0,
        }
    }

    /// 记录一次完成的延迟（纳秒）。
    pub fn record(&mut self, nanos: u64) {
        self.total += 1;
        self.max = self.max.max(nanos);
        self.sum += u128::from(nanos);
        if let Some(slot) = self.buckets.get_mut(bucket_index(nanos)) {
            *slot += 1;
        }
        if self.exact.len() < EXACT_TAIL {
            self.exact.push(std::cmp::Reverse(nanos));
        } else if let Some(mut smallest) = self.exact.peek_mut()
            && nanos > smallest.0
        {
            *smallest = std::cmp::Reverse(nanos);
        }
    }

    /// 合并另一份采样；跨 worker 汇总时使用。
    pub fn merge(&mut self, other: Self) {
        self.total += other.total;
        self.max = self.max.max(other.max);
        self.sum += other.sum;
        for (target, value) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *target += *value;
        }
        let mut values: Vec<u64> = self
            .exact
            .drain()
            .map(|std::cmp::Reverse(value)| value)
            .chain(
                other
                    .exact
                    .into_iter()
                    .map(|std::cmp::Reverse(value)| value),
            )
            .collect();
        values.sort_unstable_by(|left, right| right.cmp(left));
        values.truncate(EXACT_TAIL);
        self.exact = values
            .into_iter()
            .map(std::cmp::Reverse)
            .collect::<BinaryHeap<_>>();
    }

    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }

    #[must_use]
    pub fn max(&self) -> u64 {
        self.max
    }

    /// 全部样本的算术平均延迟（纳秒），按整数纳秒向下取整。
    #[must_use]
    pub fn mean(&self) -> u64 {
        if self.total == 0 {
            0
        } else {
            u64::try_from(self.sum / u128::from(self.total)).unwrap_or(u64::MAX)
        }
    }

    /// 按 [`PERCENTILES`] 的顺序给出分位值（纳秒）。
    #[must_use]
    pub fn percentiles(&self) -> [u64; 9] {
        let mut sorted: Vec<u64> = self
            .exact
            .iter()
            .map(|std::cmp::Reverse(value)| *value)
            .collect();
        sorted.sort_unstable();
        let tail_start = self.total - usize_to_u64(sorted.len());
        let mut output = [0_u64; 9];
        for (slot, (_, numerator, denominator)) in output.iter_mut().zip(PERCENTILES) {
            *slot = if self.total == 0 {
                0
            } else {
                let rank =
                    (u128::from(self.total) * u128::from(numerator) - 1) / u128::from(denominator);
                let rank = u64::try_from(rank).unwrap_or(self.total - 1);
                if rank >= tail_start {
                    usize::try_from(rank - tail_start)
                        .ok()
                        .and_then(|idx| sorted.get(idx))
                        .copied()
                        .unwrap_or(self.max)
                } else {
                    let bucket = rank_bucket(&self.buckets, rank);
                    let upper = if bucket == BUCKETS - 1 {
                        self.max
                    } else {
                        bucket_upper(bucket)
                    };
                    upper.min(sorted.first().copied().unwrap_or(self.max))
                }
            };
        }
        output
    }
}

/// 延迟所在桶的下标。
fn bucket_index(nanos: u64) -> usize {
    // 第 0 档覆盖 0..1024 ns（1 ns 步长），后续每档 1024 桶且步长 ×8，与 Go 客户端共用分桶定义。
    if nanos < BUCKETS_PER_STAGE_U64 {
        return usize::try_from(nanos).unwrap_or(BUCKETS_PER_STAGE - 1);
    }
    let mut stage = 0_usize;
    let mut width = 8_u64;
    let mut base = BUCKETS_PER_STAGE_U64;
    while stage + 1 < STAGES {
        let span = width * BUCKETS_PER_STAGE_U64;
        if nanos < base + span {
            return (stage + 1) * BUCKETS_PER_STAGE
                + usize::try_from((nanos - base) / width).unwrap_or(BUCKETS_PER_STAGE - 1);
        }
        base += span;
        width *= 8;
        stage += 1;
    }
    BUCKETS - 1
}

/// 桶的上界；最后一桶表示所有更大值。
fn bucket_upper(index: usize) -> u64 {
    if index < BUCKETS_PER_STAGE {
        return usize_to_u64(index);
    }
    let stage = index / BUCKETS_PER_STAGE - 1;
    let offset = index % BUCKETS_PER_STAGE;
    let mut width = 8_u64;
    let mut base = BUCKETS_PER_STAGE_U64;
    for _ in 0..stage {
        base += width * BUCKETS_PER_STAGE_U64;
        width *= 8;
    }
    base + (usize_to_u64(offset) + 1) * width
}

/// 找到累计计数覆盖第 `rank` 个样本（从零起算）的桶下标。
fn rank_bucket(buckets: &[u64], rank: u64) -> usize {
    let mut accumulated = 0_u64;
    for (index, count) in buckets.iter().enumerate() {
        accumulated += *count;
        if rank < accumulated {
            return index;
        }
    }
    BUCKETS - 1
}

/// 一次测量窗口的进程级采样。
#[derive(Clone, Copy, Default)]
pub struct ProcessSample {
    pub cpu_seconds: f64,
    pub user_cpu_seconds: f64,
    pub sys_cpu_seconds: f64,
    pub rss_kib: u64,
    pub voluntary_switches: u64,
    pub involuntary_switches: u64,
    pub syscr: u64,
    pub syscw: u64,
    pub alloc_count: u64,
    pub alloc_bytes: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// 采样当前进程与指定网卡的计数。
///
/// CPU、I/O 和网卡计数来自 Linux 的 `/proc`，读取失败时用零填充。解读零值需核对同期外部采样。
/// 分配计数来自诊断构建的进程内分配器。
#[must_use]
pub fn sample_process(interface: &str) -> ProcessSample {
    // /proc 探针会分配路径和读取缓冲，这些内存属于采样器自身。
    let _observer = crate::heap_trace::ObserverGuard::enter();
    let (voluntary_switches, involuntary_switches) = proc_all_thread_switches();
    let (user_cpu_seconds, sys_cpu_seconds) = proc_cpu_breakdown();
    let (syscr, syscw) = proc_io_syscalls();
    let (alloc_count, alloc_bytes) = sample_alloc_stats();
    let (rx_bytes, tx_bytes) = net_dev_bytes(interface);
    ProcessSample {
        cpu_seconds: user_cpu_seconds + sys_cpu_seconds,
        user_cpu_seconds,
        sys_cpu_seconds,
        rss_kib: proc_peak_rss_kib(),
        voluntary_switches,
        involuntary_switches,
        syscr,
        syscw,
        alloc_count,
        alloc_bytes,
        rx_bytes,
        tx_bytes,
    }
}

/// 承载数据库流量的默认网卡名：取默认路由所在网卡；读不到时用 `eth0`，非 Linux 返回空串。
#[must_use]
pub fn default_interface() -> String {
    if let Ok(interface) = std::env::var("CPG_INTERFACE") {
        return interface;
    }
    if let Ok(route) = std::fs::read_to_string("/proc/net/route") {
        for line in route.lines().skip(1) {
            let mut columns = line.split_whitespace();
            if let (Some(iface), Some("00000000")) = (columns.next(), columns.next()) {
                return iface.to_owned();
            }
        }
    }
    if cfg!(target_os = "linux") {
        "eth0".to_owned()
    } else {
        String::new()
    }
}

#[expect(
    clippy::as_conversions,
    reason = "CSV 吞吐率与字节率按 IEEE 754 浮点展示"
)]
#[inline]
fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

/// 进程累计用户态与内核态 CPU 秒数：`/proc/self/stat` 的 `(utime, stime)`，按系统时钟节拍换算。
fn proc_cpu_breakdown() -> (f64, f64) {
    let ticks_per_second = u64_to_f64(env_nonzero_u64("CPG_CLK_TCK", 100));
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return (0.0, 0.0);
    };
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return (0.0, 0.0);
    };
    // 去掉 "pid (comm)" 后第一个字段是 state，utime 与 stime 位于第 12、13 个字段（索引 11、12）。
    let mut fields = rest.split_whitespace();
    let parse_ticks = |field: Option<&str>| -> f64 {
        field
            .and_then(|value| value.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    let utime = parse_ticks(fields.nth(11));
    let stime = parse_ticks(fields.next());
    (utime / ticks_per_second, stime / ticks_per_second)
}

/// 进程累计读写系统调用次数：`/proc/self/io` 的 `syscr` 与 `syscw`。
fn proc_io_syscalls() -> (u64, u64) {
    let Ok(io_text) = std::fs::read_to_string("/proc/self/io") else {
        return (0, 0);
    };
    let mut syscr = 0_u64;
    let mut syscw = 0_u64;
    for line in io_text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val) = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        match name.trim() {
            "syscr" => syscr = val,
            "syscw" => syscw = val,
            _ => {}
        }
    }
    (syscr, syscw)
}

/// 峰值常驻内存（KiB）：`/proc/self/status` 的 `VmHWM`。
fn proc_peak_rss_kib() -> u64 {
    proc_status_value("VmHWM")
}

/// 汇总进程下全部线程的上下文切换次数（`/proc/self/task/*/status`）。
///
/// Linux `/proc/self/status` 只报告主线程自身的切换次数；多线程客户端须遍历各线程任务目录
/// 累加，才能反映真实工作线程的切换开销。
fn proc_all_thread_switches() -> (u64, u64) {
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return (
            proc_status_value("voluntary_ctxt_switches"),
            proc_status_value("nonvoluntary_ctxt_switches"),
        );
    };
    let mut voluntary = 0_u64;
    let mut involuntary = 0_u64;
    for entry in entries.flatten() {
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        for line in status.lines() {
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            let key = name.trim();
            if key == "voluntary_ctxt_switches" {
                if let Some(v) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    voluntary = voluntary.saturating_add(v);
                }
            } else if key == "nonvoluntary_ctxt_switches"
                && let Some(v) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
            {
                involuntary = involuntary.saturating_add(v);
            }
        }
    }
    (voluntary, involuntary)
}

/// 读取 `/proc/self/status` 中以 `key:` 开头的数值；行不存在或解析失败时返回零。
fn proc_status_value(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                let (name, rest) = line.split_once(':')?;
                if name.trim() != key {
                    return None;
                }
                rest.split_whitespace()
                    .next()
                    .and_then(|value| value.parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

/// 指定网卡的累计接收/发送字节数；Unix 域套接字或读不到时返回零。
fn net_dev_bytes(interface: &str) -> (u64, u64) {
    if interface.is_empty() || interface == "unix" {
        return (0, 0);
    }
    let Ok(devices) = std::fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    for line in devices.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != interface {
            continue;
        }
        let columns: Vec<&str> = rest.split_whitespace().collect();
        let field = |index: usize| -> u64 {
            columns
                .get(index)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
        };
        // 接收字节是冒号后第 1 个字段，发送字节是第 9 个字段。
        return (field(0), field(8));
    }
    (0, 0)
}

/// Unix 域套接字连接目标（由 `CPG_UNIX_PATH` 显式启用）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixEndpoint {
    /// 完整套接字文件路径（例如 `/var/run/postgresql/.s.PGSQL.55432`）。
    pub socket_path: std::path::PathBuf,
    /// 套接字所在目录（供按目录与端口寻址的客户端使用）。
    pub socket_dir: String,
    /// 从 `.s.PGSQL.<port>` 后缀解析得到的端口。
    pub port: u16,
}

/// 解析 PostgreSQL 标准 Unix 域套接字完整路径（`.s.PGSQL.<port>`）为 `(路径, 目录, 端口)`。
pub fn parse_unix_endpoint(raw: &str) -> Result<UnixEndpoint, String> {
    if !raw.starts_with('/') {
        return Err(
            "CPG_UNIX_PATH 须为绝对路径（如 /var/run/postgresql/.s.PGSQL.55432）".to_owned(),
        );
    }
    let Some((dir, file_name)) = raw.rsplit_once('/') else {
        return Err("CPG_UNIX_PATH 缺少有效目录边界".to_owned());
    };
    if file_name.is_empty() {
        return Err("CPG_UNIX_PATH 须指向套接字文件而非目录".to_owned());
    }
    let socket_dir = if dir.is_empty() { "/" } else { dir };
    let Some(suffix) = file_name.strip_prefix(".s.PGSQL.") else {
        return Err("CPG_UNIX_PATH 须使用 PostgreSQL 标准套接字名 .s.PGSQL.<port>".to_owned());
    };
    let port = suffix
        .parse::<u16>()
        .map_err(|_| "CPG_UNIX_PATH 端口后缀无效".to_owned())?;
    if port == 0 {
        return Err("CPG_UNIX_PATH 端口不能为 0".to_owned());
    }
    Ok(UnixEndpoint {
        socket_path: std::path::PathBuf::from(raw),
        socket_dir: socket_dir.to_owned(),
        port,
    })
}

/// 当环境变量 `CPG_UNIX_PATH` 非空时解析 Unix 域套接字连接目标，并校验平台与明文约束。
pub fn unix_endpoint_from_env(encrypted: bool) -> Result<Option<UnixEndpoint>, String> {
    let value = match std::env::var("CPG_UNIX_PATH") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("CPG_UNIX_PATH 须为有效 UTF-8 路径".to_owned());
        }
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if encrypted {
        return Err("Unix 域套接字不支持 TLS 工作负载".to_owned());
    }
    if !cfg!(unix) {
        return Err("Unix 域套接字仅支持 Unix 平台".to_owned());
    }
    parse_unix_endpoint(trimmed).map(Some)
}

/// 单调时钟计算测量时长，墙上时钟仅用于关联两端的资源采样。
pub struct MeasurementClock {
    start: Instant,
    unix_ms: u128,
}

pub struct MeasurementInterval {
    started_unix_ms: u128,
    finished_unix_ms: u128,
    elapsed: std::time::Duration,
}

impl MeasurementClock {
    #[must_use]
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
            unix_ms: unix_millis(),
        }
    }

    #[must_use]
    pub fn finish(self) -> MeasurementInterval {
        MeasurementInterval {
            elapsed: self.start.elapsed(),
            started_unix_ms: self.unix_ms,
            finished_unix_ms: unix_millis(),
        }
    }
}

/// 当前 Unix 毫秒时间戳。
pub(crate) fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

/// 基准负载类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workload {
    Read,
    Write,
    Tls,
    TlsConnect,
    CopyIn,
    CopyOut,
    Concurrency,
}

impl Workload {
    pub fn from_env() -> Result<Self, ExitCode> {
        let value = match std::env::var("CPG_WORKLOAD") {
            Ok(val) if val.is_empty() => "read".to_owned(),
            Ok(val) => val,
            Err(std::env::VarError::NotPresent) => "read".to_owned(),
            Err(std::env::VarError::NotUnicode(_)) => {
                eprint_line(format_args!("CPG_WORKLOAD 须为有效 UTF-8 字符串"));
                return Err(ExitCode::from(2));
            }
        };
        match value.as_str() {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "tls" => Ok(Self::Tls),
            "tls_connect" => Ok(Self::TlsConnect),
            "copy_in" => Ok(Self::CopyIn),
            "copy_out" => Ok(Self::CopyOut),
            "concurrency" => Ok(Self::Concurrency),
            _ => {
                eprint_line(format_args!("CPG_WORKLOAD 不属于支持的负载类型"));
                Err(ExitCode::from(2))
            }
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Tls => "tls",
            Self::TlsConnect => "tls_connect",
            Self::CopyIn => "copy_in",
            Self::CopyOut => "copy_out",
            Self::Concurrency => "concurrency",
        }
    }
}

pub use crate::{
    login::{LoginPhase, measure_tls_connect, measure_tls_connect_workers},
    write_warmup,
};

/// 校验二进制、模式标签与实际执行路径之间的对应关系。
fn supports_mode(driver: &str, mode: &str, workload: Workload, depth: usize) -> bool {
    use Workload::{Concurrency, CopyIn, CopyOut, Read, Tls, TlsConnect, Write};
    let single = depth == 1;
    let query = matches!(workload, Read | Tls);
    let copy = matches!(workload, CopyIn | CopyOut);
    let direct = query || (single && matches!(workload, Write | CopyIn | CopyOut | TlsConnect));
    let pool = single && matches!(workload, Read | Tls | Write | Concurrency);
    match (driver, mode) {
        ("compare-compio", "compio") | ("compare-tokio", "tokio" | "tokio-tpc") => direct,
        ("compare-compio", "compio-multishot") => {
            cfg!(target_os = "linux")
                && (query || (single && matches!(workload, Write | CopyIn | CopyOut)))
        }
        ("compare-compio", "compio-ring") => depth > 1 && query,
        ("compare-compio", "compio-group") | ("compare-zero-compio", "zero-compio-group") => {
            depth > 1 && workload == Read
        }
        ("compare-compio", "compio-tx-pipeline")
        | ("compare-zero-compio", "zero-compio-tx-pipeline") => single && workload == Write,
        ("compare-compio", "compio-service") => {
            query || (single && workload == Write) || (depth > 1 && workload == Concurrency)
        }
        ("compare-compio", "compio-pool-crate") => cfg!(unix) && pool,
        ("compare-compio", "compio-pool")
        | ("compare-zero-compio", "zero-compio-pool")
        | ("compare-tokio", "deadpool")
        | ("compare-sqlx", "sqlx-pool") => pool,
        ("compare-zero-compio", "zero-compio") => {
            query || (single && matches!(workload, Write | TlsConnect))
        }
        ("compare-compio-bridge", "compio-bridge") => {
            query || (single && matches!(workload, Write | TlsConnect)) || workload == Concurrency
        }
        ("compare-tokio", "tokio-mux" | "tokio-tpc-mux") => depth > 1 && workload == Concurrency,
        ("compare-compio-sync", "compio-sync") => single,
        ("compare-sqlx", "sqlx") => single && workload != Concurrency,
        ("compare-diesel", "diesel") => query || (single && !copy),
        ("compare-seaorm", "seaorm") => single && !copy,
        ("compare-diesel", "diesel-sync-copy") | ("compare-seaorm", "seaorm-sqlx-copy") => {
            single && copy
        }
        _ => false,
    }
}

/// 客户端运行参数。
pub struct RunConfig {
    pub workload: Workload,
    pub client: String,
    pub connections: usize,
    pub inflight: usize,
    pub concurrency: usize,
    pub workers: usize,
    pub seconds: u64,
    pub warmup_seconds: u64,
    pub min_samples: u64,
    pub max_seconds: u64,
    pub interface: String,
    segment_path: Option<std::path::PathBuf>,
}

/// 一次运行的结果。
pub struct RunResult {
    pub latency: Latency,
    pub completed: u64,
    pub payload_bytes: u64,
    pub process: ProcessSample,
    pub interval: MeasurementInterval,
}

/// 解析位置参数：支持 `-h`/`--help`，或连接数、每连接在途数、测量秒数与可选预热秒数（默认 5）。
pub fn parse_arguments(default_name: &'static str, args: &[String]) -> Result<RunConfig, ExitCode> {
    const USAGE_SPEC: &str = "[-h | --help | <连接数> <每连接在途> <测量秒数> [预热秒数]]；环境变量见 bench-compare/README.md";
    if args.len() == 2 && matches!(args.get(1).map(String::as_str), Some("-h" | "--help")) {
        let mut out = std::io::stdout().lock();
        let ok = writeln!(out, "用法：{default_name} {USAGE_SPEC}")
            .and_then(|()| out.flush())
            .is_ok();
        drop(out);
        return Err(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }
    if args.len() < 4
        || args.len() > 5
        || args
            .iter()
            .skip(1)
            .any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        eprint_line(format_args!("用法：{default_name} {USAGE_SPEC}"));
        return Err(ExitCode::from(2));
    }
    let connections = parse_number::<usize>(args, 1, "连接数")?;
    let inflight = parse_number::<usize>(args, 2, "每连接在途")?;
    let seconds = parse_number::<u64>(args, 3, "测量秒数")?;
    let warmup_seconds = match args.get(4) {
        Some(value) => value.parse::<u64>().map_err(|_| {
            eprint_line(format_args!("预热秒数须为非负整数"));
            ExitCode::from(2)
        })?,
        None => 5,
    };
    if connections == 0 || inflight == 0 || seconds == 0 {
        eprint_line(format_args!("连接数、每连接在途与测量秒数都必须大于零"));
        return Err(ExitCode::from(2));
    }
    let workload = Workload::from_env()?;
    let client = match std::env::var("CPG_CLIENT_MODE") {
        Ok(value) if !value.is_empty() => value,
        Ok(_) | Err(std::env::VarError::NotPresent) => default_name
            .strip_prefix("compare-")
            .unwrap_or(default_name)
            .to_owned(),
        Err(std::env::VarError::NotUnicode(_)) => {
            eprint_line(format_args!("CPG_CLIENT_MODE 须为有效 UTF-8 字符串"));
            return Err(ExitCode::from(2));
        }
    };
    let slots = connections.checked_mul(inflight).ok_or_else(|| {
        eprint_line(format_args!("总在途数超出范围"));
        ExitCode::from(2)
    })?;
    let workers = checked_env_nonzero_usize("CPG_WORKERS", connections.min(2))?;
    let concurrency = checked_env_nonzero_usize("CPG_CONCURRENCY", slots)?;
    if workers > connections
        || !supports_mode(default_name, &client, workload, inflight)
        || (workload != Workload::Concurrency && concurrency != slots)
    {
        eprint_line(format_args!(
            "此客户端无法按选定的负载、深度和任务数运行该模式"
        ));
        return Err(ExitCode::from(2));
    }
    let min_samples = checked_env_u64("CPG_MIN_SAMPLES", 0)?;
    let max_seconds =
        checked_env_nonzero_u64("CPG_MAX_SECONDS", seconds.saturating_mul(4).max(600))?;
    let _ = checked_env_nonzero_usize("CPG_WRITE_ROWS", 200_000)?;
    let batch_rows = usize_to_u64(checked_env_nonzero_usize("CPG_COPY_IN_ROWS", 1_000)?);
    let _ = checked_env_nonzero_usize("CPG_COPY_OUT_ROWS", 200_000)?;
    let _ = checked_env_nonzero_u64("CPG_CLK_TCK", 100)?;
    let segment_path = std::env::var_os("CPG_HISTOGRAM_PATH")
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    if [seconds, warmup_seconds, max_seconds].into_iter().any(|s| {
        Instant::now()
            .checked_add(std::time::Duration::from_secs(s))
            .is_none()
    }) {
        eprint_line(format_args!("采样时长超出本机单调时钟范围"));
        return Err(ExitCode::from(2));
    }
    let segmented = match std::env::var("CPG_COPY_IN_SEGMENT").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) | Ok("0") | Ok("") => false,
        _ => {
            eprint_line(format_args!("CPG_COPY_IN_SEGMENT 须为 0 或 1"));
            return Err(ExitCode::from(2));
        }
    };
    if !segmented && max_seconds < seconds {
        eprint_line(format_args!("CPG_MAX_SECONDS 不能小于测量秒数"));
        return Err(ExitCode::from(2));
    }
    if segmented != segment_path.is_some()
        || (segmented
            && (workload != Workload::CopyIn
                || warmup_seconds != 0
                || inflight != 1
                || concurrency != connections
                || !connections.is_multiple_of(workers)
                || min_samples == 0
                || batch_rows == 0
                || !min_samples.is_multiple_of(batch_rows)
                || !(min_samples / batch_rows).is_multiple_of(usize_to_u64(connections))))
    {
        eprint_line(format_args!(
            "COPY IN 分段需要独占输出、零预热、整批行配额与等额的连接及 worker 分配"
        ));
        return Err(ExitCode::from(2));
    }
    // 固定配额只有硬截止。普通测量仍同时满足最短持续时间和样本数。
    let seconds = if segmented { 0 } else { seconds };
    write_warmup::configure(workload == Workload::Write && warmup_seconds > 0).map_err(
        |reason| {
            eprint_line(format_args!("{reason}"));
            ExitCode::from(2)
        },
    )?;
    Ok(RunConfig {
        segment_path,
        workload,
        client,
        connections,
        inflight,
        concurrency,
        workers,
        seconds,
        warmup_seconds,
        min_samples,
        max_seconds,
        interface: default_interface(),
    })
}

fn checked_env_nonzero_usize(name: &str, fallback: usize) -> Result<usize, ExitCode> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(fallback),
        Ok(value) if value.is_empty() => Ok(fallback),
        Ok(value) => value
            .parse::<usize>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| {
                eprint_line(format_args!("{name} 须为正整数"));
                ExitCode::from(2)
            }),
        Err(std::env::VarError::NotUnicode(_)) => {
            eprint_line(format_args!("{name} 须为有效 UTF-8 正整数"));
            Err(ExitCode::from(2))
        }
    }
}

fn checked_env_u64(name: &str, fallback: u64) -> Result<u64, ExitCode> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(fallback),
        Ok(value) if value.is_empty() => Ok(fallback),
        Ok(value) => value.parse::<u64>().map_err(|_| {
            eprint_line(format_args!("{name} 须为非负整数"));
            ExitCode::from(2)
        }),
        Err(std::env::VarError::NotUnicode(_)) => {
            eprint_line(format_args!("{name} 须为有效 UTF-8 非负整数"));
            Err(ExitCode::from(2))
        }
    }
}

fn checked_env_nonzero_u64(name: &str, fallback: u64) -> Result<u64, ExitCode> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(fallback),
        Ok(value) if value.is_empty() => Ok(fallback),
        Ok(value) => value.parse::<u64>().ok().filter(|&v| v > 0).ok_or_else(|| {
            eprint_line(format_args!("{name} 须为正整数"));
            ExitCode::from(2)
        }),
        Err(std::env::VarError::NotUnicode(_)) => {
            eprint_line(format_args!("{name} 须为有效 UTF-8 正整数"));
            Err(ExitCode::from(2))
        }
    }
}

#[must_use]
pub fn env_string(name: &str, fallback: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}

#[must_use]
pub fn env_usize(name: &str, fallback: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(fallback)
}

#[must_use]
pub fn env_u64(name: &str, fallback: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(fallback)
}

#[must_use]
pub fn env_nonzero_u64(name: &str, fallback: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(fallback)
}

#[must_use]
pub fn distribute(total: usize, workers: usize, index: usize) -> usize {
    total / workers + usize::from(index < total % workers)
}

#[must_use]
pub fn write_rows() -> usize {
    env_usize("CPG_WRITE_ROWS", 200_000)
}

#[must_use]
pub fn copy_in_rows() -> usize {
    env_usize("CPG_COPY_IN_ROWS", 1_000)
}

/// 文本行包含十进制主键、两个 Tab、五字节标签、64 字节载荷和换行。
pub fn expected_copy_out_bytes(rows: usize) -> Result<u64, String> {
    let n = u64::try_from(rows).map_err(|_| "COPY OUT 行数溢出")?;
    let mut bytes = n.checked_mul(73).ok_or("COPY OUT 载荷超出计数范围")?;
    let mut power = 10_u64;
    while power <= n {
        bytes = bytes
            .checked_add(n - power + 1)
            .ok_or("COPY OUT 载荷超出计数范围")?;
        let Some(next) = power.checked_mul(10) else {
            break;
        };
        power = next;
    }
    Ok(bytes)
}

#[must_use]
pub fn copy_out_rows() -> usize {
    env_usize("CPG_COPY_OUT_ROWS", 200_000)
}

/// 写夹具的两列都从零开始，每次成功更新都将两者同时加一。
#[must_use]
pub fn valid_write_result(balance: i64, version: i32) -> bool {
    version > 0 && balance == i64::from(version)
}

#[must_use]
pub fn write_key(lane_id: usize, iteration: u64, total_lanes: usize, rows: usize) -> i32 {
    let lanes = total_lanes.max(1);
    let rows = rows.max(lanes);
    let buckets = usize_to_u64((rows / lanes).max(1));
    let slot = lane_id + usize::try_from(iteration % buckets).unwrap_or(0) * lanes;
    i32::try_from((slot % rows) + 1).unwrap_or(1)
}

#[must_use]
pub fn build_copy_in_payload(rows: usize) -> Vec<u8> {
    let pad = "x".repeat(64);
    let mut payload = Vec::with_capacity(rows * 74);
    for index in 0..rows {
        let id = (index % 100_000) + 1;
        payload.extend_from_slice(id.to_string().as_bytes());
        payload.extend_from_slice(b"\tbench\t");
        payload.extend_from_slice(pad.as_bytes());
        payload.push(b'\n');
    }
    payload
}

// 每个适配器进程执行一个配置；失败后保留在途工作的排空与资源回收。
static ADMISSION_STOPPED: AtomicBool = AtomicBool::new(false);

pub fn mark_failure<E>(_: &E) {
    ADMISSION_STOPPED.store(true, Ordering::Relaxed);
}

/// 跨连接/跨协程共享的批量原子样本配额：消除静态均分造成的快连接早退与慢连接长尾拖尾。
///
/// - 非分段模式（`exact = false`）：各通道按批量步长累加全局进度，达标后全通道在毫秒内同步收敛，保证总完成数 `>= target`。
/// - 精确分段模式（`exact = true`，用于 `COPY IN` 分段）：按 1 批次原子扣减剩余配额，保证总已提交行数严格等于 `config.min_samples`。
pub struct SharedQuota {
    target: u64,
    chunk: u64,
    exact: bool,
    counter: AtomicU64,
}

impl SharedQuota {
    #[must_use]
    pub fn from_config(config: &RunConfig) -> Arc<Self> {
        let exact = config.segment_path.is_some();
        let target = if exact {
            let rows_per_batch = usize_to_u64(copy_in_rows()).max(1);
            config.min_samples / rows_per_batch
        } else {
            config.min_samples
        };
        Self::new(target, exact)
    }

    #[must_use]
    pub fn new(target: u64, exact: bool) -> Arc<Self> {
        let chunk = if exact || target == 0 {
            1
        } else {
            (target / 4096).clamp(1, 512)
        };
        Arc::new(Self {
            target,
            chunk,
            exact,
            counter: AtomicU64::new(if exact { target } else { 0 }),
        })
    }

    #[inline]
    #[must_use]
    pub fn lane(self: &Arc<Self>) -> LaneQuota {
        LaneQuota {
            shared: Some(Arc::clone(self)),
            last_reported: 0,
        }
    }

    #[inline]
    fn claim_exact_one(&self) -> bool {
        let mut current = self.counter.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return false;
            }
            match self.counter.compare_exchange_weak(
                current,
                current - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(next) => current = next,
            }
        }
    }
}

/// 单条连接或协程持有的轻量本地配额视图（栈上仅 16 字节，稳态零堆分配）。
pub struct LaneQuota {
    shared: Option<Arc<SharedQuota>>,
    last_reported: u64,
}

impl LaneQuota {
    /// 预热阶段使用的无配额视图（仅受时间窗与中止标志约束）。
    #[inline]
    #[must_use]
    pub const fn warmup() -> Self {
        Self {
            shared: None,
            last_reported: 0,
        }
    }

    #[inline]
    pub fn should_continue(
        &mut self,
        deadline: Instant,
        hard_deadline: Instant,
        completed: u64,
    ) -> bool {
        self.should_continue_at(Instant::now(), deadline, hard_deadline, completed)
    }

    /// 复用调用方已读取的单调时钟 `now` 检查截止与共享配额，避免紧邻操作计时重复调用时钟。
    #[inline]
    pub fn should_continue_at(
        &mut self,
        now: Instant,
        deadline: Instant,
        hard_deadline: Instant,
        completed: u64,
    ) -> bool {
        if now >= hard_deadline || ADMISSION_STOPPED.load(Ordering::Relaxed) {
            return false;
        }
        let Some(shared) = self.shared.as_deref() else {
            return now < deadline;
        };
        if shared.target == 0 {
            return now < deadline;
        }
        if shared.exact {
            return shared.claim_exact_one();
        }
        let delta = completed.saturating_sub(self.last_reported);
        if delta >= shared.chunk {
            self.last_reported = completed;
            let global = shared.counter.fetch_add(delta, Ordering::Relaxed) + delta;
            if now < deadline {
                return true;
            }
            return global < shared.target;
        }
        if now < deadline {
            return true;
        }
        let global = shared.counter.load(Ordering::Relaxed);
        if global >= shared.target {
            return false;
        }
        if delta > 0 && global.saturating_add(delta) >= shared.target {
            self.last_reported = completed;
            let updated = shared.counter.fetch_add(delta, Ordering::Relaxed) + delta;
            return updated < shared.target;
        }
        true
    }

    /// 流水线热路径统一采样频率的截止判断：每 16 次提交检查一次时钟与共享配额。
    #[inline]
    pub fn should_continue_pipelined(
        &mut self,
        deadline: Instant,
        hard_deadline: Instant,
        launched: u64,
        last_allowed: &mut bool,
    ) -> bool {
        if !*last_allowed {
            return false;
        }
        if (launched & PIPELINE_DEADLINE_MASK) == 0 {
            *last_allowed = self.should_continue(deadline, hard_deadline, launched);
        }
        *last_allowed
    }
}

pub fn tls_settings() -> Result<(String, Vec<u8>), String> {
    let server_name = env_string("CPG_TLS_SERVER_NAME", "postgres.local");
    let ca_path = env_string("CPG_TLS_CA_PEM", "/root/cpg-bench/tls/ca.pem");
    let pem = std::fs::read(&ca_path)
        .map_err(|error| format!("无法读取 CPG_TLS_CA_PEM 指定的证书：{}", error.kind()))?;
    Ok((server_name, pem))
}

fn parse_number<T: std::str::FromStr>(
    args: &[String],
    index: usize,
    label: &str,
) -> Result<T, ExitCode> {
    match args.get(index).map(|value| value.parse()) {
        Some(Ok(value)) => Ok(value),
        _ => {
            eprint_line(format_args!("参数 {label} 须为有效整数"));
            Err(ExitCode::from(2))
        }
    }
}

/// CSV 表头（37 列）。
///
/// 各客户端（含 `go-pgx-client`）与 `run-matrix.sh` 必须逐字使用同一行；`run-matrix.sh`
/// 会在追加前校验表头与列数，`summarize.py` 按本表头解析。
pub const CSV_HEADER: &str = "workload,client,connections,inflight,concurrency,workers,completed,payload_bytes,rate,rx_bytes_per_query,tx_bytes_per_query,client_cores,client_us_per_query,p50_ns,p90_ns,p99_ns,p999_ns,p9999_ns,p99999_ns,p999999_ns,p9999999_ns,p99999999_ns,max_ns,mean_ns,rss_kib,voluntary_switches,involuntary_switches,user_cpu_s,sys_cpu_s,syscr,syscw,alloc_count,alloc_bytes,started_unix_ms,finished_unix_ms,latency_samples,elapsed_ns";

fn export_segment(path: &std::path::Path, hist: &Latency) -> std::io::Result<()> {
    use std::io::BufWriter;
    let file = std::fs::File::create_new(path)?;
    let mut out = BufWriter::new(file);
    write!(
        out,
        r#"{{"total":{},"max":{},"sum":"{}","buckets":["#,
        hist.total, hist.max, hist.sum
    )?;
    for (i, count) in hist.buckets.iter().enumerate() {
        if i != 0 {
            out.write_all(b",")?;
        }
        write!(out, "{count}")?;
    }
    out.write_all(br#"],"tail":["#)?;
    let mut tail: Vec<_> = hist.exact.iter().map(|value| value.0).collect();
    tail.sort_unstable();
    for (i, value) in tail.iter().enumerate() {
        if i != 0 {
            out.write_all(b",")?;
        }
        write!(out, "{value}")?;
    }
    out.write_all(b"]}\n")?;
    out.flush()
}

/// 输出一行 CSV：负载、配置、吞吐、载荷字节、全部分位、进程/系统调用/分配指标与测量窗口。
pub fn write_row(
    config: &RunConfig,
    result: &RunResult,
    out: &mut impl Write,
) -> Result<(), String> {
    let expected_samples = if config.workload == Workload::CopyIn {
        let rows_per_batch = usize_to_u64(copy_in_rows());
        if rows_per_batch == 0 || !result.completed.is_multiple_of(rows_per_batch) {
            return Err("COPY IN 完成行数须为每批行数的整数倍".into());
        }
        result.completed / rows_per_batch
    } else {
        result.completed
    };
    if ADMISSION_STOPPED.load(Ordering::Relaxed)
        || result.interval.elapsed.is_zero()
        || result.completed == 0
        || result.latency.total() != expected_samples
        || result.completed < config.min_samples
    {
        return Err("测量窗口、实际完成数、直方图计数或样本门槛不符".into());
    }
    if let Some(path) = &config.segment_path {
        if result.interval.elapsed > std::time::Duration::from_secs(config.max_seconds) {
            return Err("COPY IN 分段超过单调时钟硬截止".into());
        }
        if result.completed != config.min_samples {
            return Err("分段的实际完成数、直方图计数与分配的配额不一致".into());
        }
        export_segment(path, &result.latency)
            .map_err(|e| format!("无法写入分段直方图：{}", e.kind()))?;
    }
    let completed = result.completed;
    let window_seconds = result.interval.elapsed.as_secs_f64();
    let rate = if window_seconds > 0.0 {
        u64_to_f64(completed) / window_seconds
    } else {
        0.0
    };
    let [
        p50,
        p90,
        p99,
        p999,
        p9999,
        p99999,
        p999999,
        p9999999,
        p99999999,
    ] = result.latency.percentiles();
    let (alloc_count, alloc_bytes) = if cfg!(feature = "alloc-stats") {
        (
            result.process.alloc_count.to_string(),
            result.process.alloc_bytes.to_string(),
        )
    } else {
        (String::new(), String::new())
    };
    let cpu_cores = if window_seconds > 0.0 {
        result.process.cpu_seconds / window_seconds
    } else {
        0.0
    };
    let cpu_us_per_query = if completed > 0 {
        result.process.cpu_seconds * 1.0e6 / u64_to_f64(completed)
    } else {
        0.0
    };
    let rx_per_query = if completed > 0 {
        u64_to_f64(result.process.rx_bytes) / u64_to_f64(completed)
    } else {
        0.0
    };
    let tx_per_query = if completed > 0 {
        u64_to_f64(result.process.tx_bytes) / u64_to_f64(completed)
    } else {
        0.0
    };
    writeln!(
        out,
        "{workload},{client},{connections},{inflight},{concurrency},{workers},{completed},{payload_bytes},{rate:.2},{rx_per_query:.1},{tx_per_query:.1},{cpu_cores:.2},{cpu_us_per_query:.3},{p50},{p90},{p99},{p999},{p9999},{p99999},{p999999},{p9999999},{p99999999},{max},{mean},{rss},{voluntary},{involuntary},{user_cpu:.4},{sys_cpu:.4},{syscr},{syscw},{alloc_count},{alloc_bytes},{started},{finished},{samples},{elapsed_ns}",
        workload = config.workload.as_str(),
        client = config.client,
        connections = config.connections,
        inflight = config.inflight,
        concurrency = config.concurrency,
        workers = config.workers,
        completed = completed,
        payload_bytes = result.payload_bytes,
        rate = rate,
        rx_per_query = rx_per_query,
        tx_per_query = tx_per_query,
        cpu_cores = cpu_cores,
        cpu_us_per_query = cpu_us_per_query,
        max = result.latency.max(),
        mean = result.latency.mean(),
        rss = result.process.rss_kib,
        voluntary = result.process.voluntary_switches,
        involuntary = result.process.involuntary_switches,
        user_cpu = result.process.user_cpu_seconds,
        sys_cpu = result.process.sys_cpu_seconds,
        syscr = result.process.syscr,
        syscw = result.process.syscw,
        started = result.interval.started_unix_ms,
        finished = result.interval.finished_unix_ms,
        samples = result.latency.total(),
        elapsed_ns = result.interval.elapsed.as_nanos(),
    )
    .map_err(|e| format!("写入 CSV 结果行失败：{}", e.kind()))?;
    out.flush()
        .map_err(|e| format!("刷新 CSV 输出失败：{}", e.kind()))
}

/// 测量的单调时钟起点与截止时刻辅助：返回自 `start` 起的纳秒数。
#[inline]
#[must_use]
pub fn elapsed_nanos(start: Instant) -> u64 {
    duration_nanos(start, Instant::now())
}

/// 返回 `start` 至 `end` 之间的饱和纳秒差值，供调用方复用同一采样时刻。
#[inline]
#[must_use]
pub fn duration_nanos(start: Instant, end: Instant) -> u64 {
    u64::try_from(end.saturating_duration_since(start).as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{BUCKETS, Latency, bucket_index, bucket_upper};

    #[test]
    fn worker_histograms_use_the_reserved_buffers() {
        let collector = super::ThreadLocalLatencyCollector::new(2);
        std::thread::scope(|scope| {
            for delay in [100, 200] {
                let start = collector.on_thread_start_hook();
                let stop = collector.on_thread_stop_hook();
                scope.spawn(move || {
                    start();
                    super::record_thread_local(delay);
                    super::record_thread_local(delay);
                    stop();
                });
            }
        });
        assert!(collector.pool.take().is_err());
        let latency = collector.into_merged();
        assert_eq!(
            (latency.total(), latency.mean(), latency.max()),
            (4, 150, 200)
        );
    }

    #[test]
    fn mode_labels_identify_the_driver_and_request_model() {
        use super::{Workload::*, supports_mode};
        assert!(!supports_mode("compare-compio", "pgx", Read, 1));
        assert!(!supports_mode("compare-compio", "compio-ring", Read, 1));
        assert!(!supports_mode("compare-tokio", "tokio-mux", Read, 8));
        assert!(!supports_mode("compare-sqlx", "sqlx-pool", CopyIn, 1));
        assert!(!supports_mode(
            "compare-compio-sync",
            "compio-sync",
            Read,
            8
        ));
        assert!(supports_mode(
            "compare-seaorm",
            "seaorm-sqlx-copy",
            CopyOut,
            1
        ));
        assert!(supports_mode(
            "compare-compio",
            "compio-service",
            Concurrency,
            8
        ));
        for workload in [Read, Tls] {
            assert!(supports_mode("compare-diesel", "diesel", workload, 64));
        }
        for workload in [Concurrency, Write, TlsConnect, CopyIn, CopyOut] {
            assert!(!supports_mode("compare-diesel", "diesel", workload, 64));
        }
        assert_eq!(
            supports_mode("compare-compio", "compio-multishot", Tls, 64),
            cfg!(target_os = "linux")
        );
        assert_eq!(
            supports_mode("compare-compio", "compio-multishot", Tls, 1),
            cfg!(target_os = "linux")
        );
        assert_eq!(
            supports_mode("compare-compio", "compio-pool-crate", Concurrency, 1),
            cfg!(unix)
        );
        assert!(supports_mode(
            "compare-compio",
            "compio-tx-pipeline",
            Write,
            1
        ));
        assert!(!supports_mode(
            "compare-compio",
            "compio-tx-pipeline",
            Read,
            1
        ));
        assert!(supports_mode("compare-zero-compio", "zero-compio", Tls, 64));
        assert!(!supports_mode(
            "compare-zero-compio",
            "zero-compio",
            CopyIn,
            1
        ));
        assert!(supports_mode(
            "compare-zero-compio",
            "zero-compio-group",
            Read,
            64
        ));
        assert!(supports_mode(
            "compare-zero-compio",
            "zero-compio-pool",
            Concurrency,
            1
        ));
        assert!(supports_mode(
            "compare-zero-compio",
            "zero-compio-tx-pipeline",
            Write,
            1
        ));
        assert!(supports_mode(
            "compare-compio-bridge",
            "compio-bridge",
            Concurrency,
            64
        ));
    }

    #[test]
    fn bucket_mapping_round_trips() {
        // 核对各档位精确边界（1024 桶/档，步长依次 1、8、64、512、4096...）且桶宽误差有界。
        let cases: &[(u64, u64)] = &[
            (0, 1),
            (1, 1),
            (1_023, 1),
            (1_024, 8),
            (1_031, 8),
            (9_215, 8),
            (9_216, 64),
            (74_751, 64),
            (74_752, 512),
            (599_039, 512),
            (599_040, 4_096),
        ];
        for &(nanos, width) in cases {
            let index = bucket_index(nanos);
            assert!(index < BUCKETS);
            let upper = bucket_upper(index);
            assert!(upper >= nanos);
            assert!(upper - nanos <= width);
        }
    }

    #[test]
    fn percentiles_resolve_hundred_million_samples_and_p99_999999() {
        let mut latency = Latency::new();
        // 构造 N = 100_000_000 样本：主体 99_999_990 个为 50_000 ns，精确尾部 10 个依次递增至最大值。
        let bulk = 99_999_990_u64;
        let bulk_ns = 50_000_u64;
        let bulk_bucket = bucket_index(bulk_ns);
        if let Some(slot) = latency.buckets.get_mut(bulk_bucket) {
            *slot += bulk;
        }
        latency.total += bulk;
        latency.sum += u128::from(bulk) * u128::from(bulk_ns);
        latency.max = bulk_ns;
        for tail in 1..=10_u64 {
            latency.record(100_000 + tail * 1_000);
        }
        assert_eq!(latency.total(), 100_000_000);
        let pct = latency.percentiles();
        // p99.999999 在 N = 10^8 处对应倒数第 2 个样本（rank = 99_999_998），即精确尾部第 9 个样本 109_000 ns。
        assert_eq!(pct[8], 109_000);
        assert_eq!(latency.max(), 110_000);
        assert!(pct[0] >= bulk_ns && pct[0] <= bucket_upper(bulk_bucket));
    }

    #[test]
    fn percentiles_resolve_exact_tail() {
        let mut latency = Latency::new();
        for value in 0..1_000_u64 {
            latency.record(value * 1_000);
        }
        let percentiles = latency.percentiles();
        assert_eq!(percentiles[0], 499_000);
        assert_eq!(percentiles[1], 899_000);
        assert_eq!(percentiles[2], 989_000);
        assert_eq!(percentiles[7], 999_000);
        assert_eq!(percentiles[8], 999_000);
        assert_eq!(latency.max(), 999_000);
        assert_eq!(latency.mean(), 499_500);
    }

    #[test]
    fn copy_text_size_accounts_for_decimal_boundaries() {
        for rows in [1, 9, 10, 99, 100, 999, 1000] {
            let expected: usize = (1..=rows).map(|id| 72 + id.to_string().len()).sum();
            assert_eq!(
                super::expected_copy_out_bytes(rows),
                Ok(super::usize_to_u64(expected))
            );
        }
    }

    #[test]
    fn merge_preserves_sum_and_count() {
        let mut left = Latency::new();
        left.record(1_000);
        left.record(3_000);
        let mut right = Latency::new();
        right.record(2_000);
        left.merge(right);
        assert_eq!(left.total(), 3);
        assert_eq!(left.mean(), 2_000);
        assert_eq!(left.max(), 3_000);
    }

    #[test]
    fn shared_quota_satisfies_minimum_and_exact_modes() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{Duration, Instant};

        // 批量共享配额（非分段模式）：总完成数必须 >= target，且多车道并发收敛。
        let target = 50_000_u64;
        let quota = super::SharedQuota::new(target, false);
        let total = AtomicU64::new(0);
        let now = Instant::now();
        let hard = now + Duration::from_secs(10);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let mut lane = quota.lane();
                let total = &total;
                scope.spawn(move || {
                    let mut count = 0_u64;
                    while lane.should_continue(now, hard, count) {
                        count += 1;
                    }
                    total.fetch_add(count, Ordering::Relaxed);
                });
            }
        });
        let got = total.load(Ordering::Relaxed);
        assert!(got >= target, "got={got} < target={target}");

        // 精确配额（COPY IN 分段模式）：总完成数必须严格等于 target。
        let exact_target = 10_000_u64;
        let exact_quota = super::SharedQuota::new(exact_target, true);
        let exact_total = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let mut lane = exact_quota.lane();
                let exact_total = &exact_total;
                scope.spawn(move || {
                    let mut count = 0_u64;
                    while lane.should_continue(now, hard, count) {
                        count += 1;
                    }
                    exact_total.fetch_add(count, Ordering::Relaxed);
                });
            }
        });
        assert_eq!(exact_total.load(Ordering::Relaxed), exact_target);
    }

    #[test]
    fn parse_unix_endpoint_extracts_dir_and_port() {
        assert_eq!(
            super::parse_unix_endpoint("/var/run/postgresql/.s.PGSQL.55432"),
            Ok(super::UnixEndpoint {
                socket_path: std::path::PathBuf::from("/var/run/postgresql/.s.PGSQL.55432"),
                socket_dir: "/var/run/postgresql".to_owned(),
                port: 55432,
            })
        );
        assert_eq!(
            super::parse_unix_endpoint("/.s.PGSQL.5432"),
            Ok(super::UnixEndpoint {
                socket_path: std::path::PathBuf::from("/.s.PGSQL.5432"),
                socket_dir: "/".to_owned(),
                port: 5432,
            })
        );
        assert!(super::parse_unix_endpoint("/tmp/pg.sock").is_err());
        assert!(super::parse_unix_endpoint("relative/.s.PGSQL.5432").is_err());
        assert!(super::parse_unix_endpoint("/var/run/postgresql/").is_err());
        assert!(super::parse_unix_endpoint("/var/run/postgresql/.s.PGSQL.0").is_err());
        assert!(super::parse_unix_endpoint("/var/run/postgresql/.s.PGSQL.bad").is_err());
    }

    #[test]
    fn copy_in_row_accounting_preserves_batch_latency_samples() {
        use std::time::Duration;

        let default_batch_rows = super::usize_to_u64(super::copy_in_rows());
        let batches = 4_u64;
        let completed_rows = batches * default_batch_rows;
        let config = super::RunConfig {
            workload: super::Workload::CopyIn,
            client: "compio".to_owned(),
            connections: 2,
            inflight: 1,
            concurrency: 2,
            workers: 1,
            seconds: 1,
            warmup_seconds: 0,
            min_samples: completed_rows,
            max_seconds: 60,
            interface: String::new(),
            segment_path: None,
        };
        let mut hist = Latency::new();
        for ns in [1_000_u64, 2_000, 3_000, 4_000] {
            hist.record(ns);
        }
        let result = super::RunResult {
            latency: hist,
            completed: completed_rows,
            payload_bytes: batches * 73_000,
            process: super::ProcessSample::default(),
            interval: super::MeasurementInterval {
                started_unix_ms: 1_000,
                finished_unix_ms: 2_000,
                elapsed: Duration::from_secs(1),
            },
        };
        let mut out = Vec::new();
        assert!(super::write_row(&config, &result, &mut out).is_ok());
        let line = String::from_utf8(out).unwrap_or_default();
        let cols: Vec<&str> = line.trim().split(',').collect();
        assert_eq!(
            cols.get(6).copied(),
            Some(completed_rows.to_string().as_str())
        );
        assert_eq!(cols.get(35).copied(), Some("4"));
    }

    #[test]
    fn parse_arguments_handles_help_and_arity_errors() {
        use std::process::ExitCode;

        let code_of = |items: &[&str]| -> Option<String> {
            let owned: Vec<String> = items.iter().map(|s| (*s).to_owned()).collect();
            super::parse_arguments("compare-compio", &owned)
                .err()
                .map(|code| format!("{code:?}"))
        };
        let success = Some(format!("{:?}", ExitCode::SUCCESS));
        let usage_err = Some(format!("{:?}", ExitCode::from(2)));

        assert_eq!(code_of(&["compare-compio", "-h"]), success);
        assert_eq!(code_of(&["compare-compio", "--help"]), success);
        assert_eq!(code_of(&["compare-compio"]), usage_err);
        assert_eq!(code_of(&["compare-compio", "-h", "1", "1", "1"]), usage_err);
        assert_eq!(code_of(&["compare-compio", "1", "1", "--help"]), usage_err);
        assert_eq!(
            code_of(&["compare-compio", "1", "1", "1", "0", "--help"]),
            usage_err
        );
    }
}
