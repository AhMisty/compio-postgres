//! 配对诊断轮的堆分配时序与可选进程内全局分配计数器。设备 I/O 和线程调度开销只归入诊断轮。

#[cfg(feature = "alloc-stats")]
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Cursor, Write},
    sync::{
        Barrier,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "alloc-stats")]
use crate::latency::{unix_millis, usize_to_u64};

/// 每个分片按 64 字节对齐。按栈地址分散计数更新以降低原子争用，多个线程可能选中同一分片。
#[cfg(feature = "alloc-stats")]
#[repr(align(64))]
struct AllocShard {
    count: AtomicU64,
    bytes: AtomicU64,
}

#[cfg(feature = "alloc-stats")]
impl AllocShard {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }
}

#[cfg(feature = "alloc-stats")]
const ALLOC_SHARDS: usize = 64;

#[cfg(feature = "alloc-stats")]
static SHARDED_ALLOC: [AllocShard; ALLOC_SHARDS] = [const { AllocShard::new() }; ALLOC_SHARDS];

#[cfg(feature = "alloc-stats")]
pub struct CountingSystemAlloc;

#[cfg(feature = "alloc-stats")]
impl CountingSystemAlloc {
    #[inline]
    fn shard_index() -> usize {
        let stack_anchor = 0_u8;
        // Linux 默认 8 MiB 线程栈按 2^23 步进，经黄金比例乘散列分散到全部 64 个缓存行分片。
        (((&raw const stack_anchor).addr() >> 16).wrapping_mul(0x9e37_79b9) >> 26)
            & (ALLOC_SHARDS - 1)
    }
}

#[cfg(feature = "alloc-stats")]
thread_local! {
    static ALLOC_OBSERVER: Cell<bool> = const { Cell::new(false) };
}

#[cfg(feature = "alloc-stats")]
fn account_allocation(size: usize) {
    if ALLOC_OBSERVER.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    if let Some(shard) = SHARDED_ALLOC.get(CountingSystemAlloc::shard_index()) {
        shard.count.fetch_add(1, Ordering::Relaxed);
        shard.bytes.fetch_add(usize_to_u64(size), Ordering::Relaxed);
    }
}

#[cfg(feature = "alloc-stats")]
#[expect(
    unsafe_code,
    reason = "Rust 标准库 GlobalAlloc 为 unsafe trait，仅用于 alloc-stats 诊断模式统计堆分配"
)]
// SAFETY: CountingSystemAlloc 仅将所有分配与释放调用原样转发给标准库全局分配器
// std::alloc::System，并在分配成功返回非空指针后累加原子统计计数，不修改指针或布局契约。
unsafe impl GlobalAlloc for CountingSystemAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: 调用方遵守 GlobalAlloc::alloc 的非零布局前置条件，原样转发给 System。
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            account_allocation(layout.size());
        }
        ptr
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: 调用方遵守 GlobalAlloc::alloc_zeroed 的非零布局前置条件，原样转发给 System。
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            account_allocation(layout.size());
        }
        ptr
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: ptr 与 layout 由同一底层 System 分配器分配且调用方满足 GlobalAlloc::realloc 前置条件。
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            account_allocation(new_size);
        }
        out
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr 与 layout 由同一底层 System 分配器分配且调用方满足 GlobalAlloc::dealloc 前置条件。
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// 进程探针采样期间屏蔽采样器自身内存分配计数的守卫；非 `alloc-stats` 构建为零开销空类型。
#[cfg(feature = "alloc-stats")]
pub(crate) struct ObserverGuard(bool);

#[cfg(feature = "alloc-stats")]
impl Drop for ObserverGuard {
    fn drop(&mut self) {
        ALLOC_OBSERVER.set(self.0);
    }
}

#[cfg(not(feature = "alloc-stats"))]
pub(crate) struct ObserverGuard;

impl ObserverGuard {
    #[inline]
    #[must_use]
    pub(crate) fn enter() -> Self {
        #[cfg(feature = "alloc-stats")]
        {
            Self(ALLOC_OBSERVER.replace(true))
        }
        #[cfg(not(feature = "alloc-stats"))]
        {
            Self
        }
    }
}

/// 汇总全部线程分片的累计分配次数与字节数。
#[must_use]
pub fn sample_alloc_stats() -> (u64, u64) {
    #[cfg(feature = "alloc-stats")]
    {
        let mut count = 0_u64;
        let mut bytes = 0_u64;
        for shard in &SHARDED_ALLOC {
            count = count.saturating_add(shard.count.load(Ordering::Relaxed));
            bytes = bytes.saturating_add(shard.bytes.load(Ordering::Relaxed));
        }
        (count, bytes)
    }
    #[cfg(not(feature = "alloc-stats"))]
    {
        (0, 0)
    }
}

/// 配对诊断轮在整个工作负载期间记录进程累计堆分配。
pub fn run_with_heap_trace(run: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let Some(path) = std::env::var_os("CPG_HEAP_TRACE_PATH").filter(|p| !p.is_empty()) else {
        return run();
    };
    #[cfg(feature = "alloc-stats")]
    return record(path, run);

    #[cfg(not(feature = "alloc-stats"))]
    {
        drop(path);
        Err("堆分配时序需要使用 alloc-stats 诊断二进制".into())
    }
}

#[cfg(feature = "alloc-stats")]
fn write_sample(file: &mut impl Write, origin: Instant) -> io::Result<()> {
    let (count, bytes) = sample_alloc_stats();
    let mut storage = [0_u8; 128];
    let mut row = Cursor::new(storage.as_mut_slice());
    writeln!(
        row,
        "{},{},{count},{bytes}",
        unix_millis(),
        origin.elapsed().as_nanos()
    )?;
    let written = usize::try_from(row.position()).unwrap_or(storage.len());
    let slice = storage.get(..written).unwrap_or(&storage);
    file.write_all(slice)
}

#[cfg(feature = "alloc-stats")]
fn record(path: OsString, run: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|error| format!("无法创建堆时序文件：{}", error.kind()))?;
    writeln!(file, "unix_ms,monotonic_ns,alloc_count,alloc_bytes")
        .map_err(|error| format!("无法写入堆时序表头：{}", error.kind()))?;
    let origin = Instant::now();
    write_sample(&mut file, origin)
        .map_err(|error| format!("首条堆时序采样失败：{}", error.kind()))?;
    let ready = Barrier::new(2);
    thread::scope(|scope| {
        let (stop, receiver) = mpsc::channel::<()>();
        let ready_ref = &ready;
        let sampler = thread::Builder::new()
            .name("alloc-observer".into())
            .spawn_scoped(scope, move || {
                ALLOC_OBSERVER.set(true);
                ready_ref.wait();
                let period = Duration::from_millis(200);
                while receiver.recv_timeout(period) == Err(mpsc::RecvTimeoutError::Timeout) {
                    write_sample(&mut file, origin)?;
                }
                write_sample(&mut file, origin)
            })
            .map_err(|error| format!("无法启动堆时序采样：{}", error.kind()))?;
        ready.wait();
        // 发送端在正常结束、提前出错及展开栈时均析构，唤醒阻塞中的采样线程。
        let result = run();
        drop(stop);
        sampler
            .join()
            .map_err(|_| "堆时序采样线程异常退出".to_owned())?
            .map_err(|error| format!("堆时序采样失败：{}", error.kind()))?;
        result
    })
}
