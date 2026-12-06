//! 连接与服务组件所属的 Compio runtime 归属身份校验。
//!
//! 每次检查当前线程实际进入的 runtime。Future 的任务唤醒器可以被上层复用，
//! 无法证明轮询它的 runtime 与连接相同。

use std::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering},
    task::Waker,
};
#[cfg(target_os = "linux")]
use std::{
    cell::RefCell,
    mem::DropGuard,
    sync::{Arc, atomic::AtomicBool},
};

#[cfg(target_os = "linux")]
use compio::driver::DriverType;
use compio::{
    driver::{AsRawFd as _, RawFd},
    runtime::Runtime,
};

use crate::Error;

static NEXT_THREAD_KEY: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static CURRENT_THREAD_KEY: Cell<u64> = const { Cell::new(0) };
}

#[cfg(target_os = "linux")]
thread_local! {
    /// 按当前线程缓存各活跃 `io_uring` runtime 的存活哨兵（按需清理已失效项），
    /// 避免单线程内多个 runtime 交替构造连接时重复派生哨兵任务。
    static LINUX_IOURING_SENTINEL: RefCell<Vec<(RawFd, Arc<AtomicBool>, Waker)>> =
        const { RefCell::new(Vec::new()) };
}

#[cfg(target_os = "linux")]
#[inline]
fn spawn_iouring_sentinel(runtime: &Runtime, alive: Arc<AtomicBool>) {
    // `compio::runtime::Runtime` 为 `!Send`，哨兵析构写入与热路径读取恒发生在同一操作系统线程，
    // 线程内修改序由 `Relaxed` 完整保证，避免在 ARM64 上产生冗余屏障指令。
    let guard = DropGuard::new(alive, |flag| {
        flag.store(false, Ordering::Relaxed);
    });
    runtime
        .spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        })
        .detach();
}

#[cfg(target_os = "linux")]
fn purge_dead_sentinels(cache: &RefCell<Vec<(RawFd, Arc<AtomicBool>, Waker)>>) {
    while let Some(stale_entry) = {
        if let Ok(mut entries) = cache.try_borrow_mut() {
            let dead_idx = entries
                .iter()
                .position(|(_, a, _)| !a.load(Ordering::Relaxed));
            let removed = dead_idx.map(|idx| entries.swap_remove(idx));
            drop(entries);
            removed
        } else {
            None
        }
    } {
        drop(stale_entry);
    }
}

/// 获取当前 Linux `io_uring` runtime 的存活哨兵。
///
/// 哨兵任务永久挂起于该 runtime 的 `Executor` 中，零 CPU、零周期唤醒；
/// 当 `Runtime` 析构（或在 `block_on` 捕获 panic 清空任务队列）时，`Executor::clear`
/// 在关闭 `io_uring` 文件描述符之前同步析构哨兵并将标志置为 `false`，
/// 因此只要标志为 `true`，原 `io_uring` 描述符必然仍处于打开状态，绝不可能发生同线程 fd 复用 ABA。
/// 若同一仍存活的 runtime 曾因捕获 panic 清空过哨兵，原地重新派生哨兵恢复零原子快路径。
#[cfg(target_os = "linux")]
#[cold]
#[inline(never)]
fn acquire_iouring_sentinel(runtime: &Runtime, driver_fd: RawFd) -> (Arc<AtomicBool>, Waker) {
    LINUX_IOURING_SENTINEL.with(|cache| {
        let mut dead_candidate: Option<(Arc<AtomicBool>, Waker)> = None;
        let live_hit = {
            let borrowed = cache.borrow();
            let mut found = None;
            for (cached_fd, cached_alive, cached_waker) in borrowed.iter() {
                if *cached_fd == driver_fd {
                    if cached_alive.load(Ordering::Relaxed) {
                        found = Some((Arc::clone(cached_alive), cached_waker.clone()));
                        break;
                    }
                    if dead_candidate.is_none() {
                        dead_candidate = Some((Arc::clone(cached_alive), cached_waker.clone()));
                    }
                }
            }
            drop(borrowed);
            found
        };
        if let Some(hit) = live_hit {
            return hit;
        }
        let waker = runtime.waker();
        if let Some((reused_alive, cached_waker)) = dead_candidate
            && cached_waker.will_wake(&waker)
        {
            reused_alive.store(true, Ordering::Relaxed);
            spawn_iouring_sentinel(runtime, Arc::clone(&reused_alive));
            purge_dead_sentinels(cache);
            return (reused_alive, waker);
        }
        let alive = Arc::new(AtomicBool::new(true));
        spawn_iouring_sentinel(runtime, Arc::clone(&alive));
        purge_dead_sentinels(cache);
        {
            let mut entries = cache.borrow_mut();
            entries.push((driver_fd, Arc::clone(&alive), waker.clone()));
            drop(entries);
        }
        (alive, waker)
    })
}

#[cold]
#[inline(never)]
fn init_thread_key(cell: &Cell<u64>) -> u64 {
    let key = NEXT_THREAD_KEY.fetch_add(1, Ordering::Relaxed);
    cell.set(key);
    key
}

#[inline]
fn current_thread_key() -> u64 {
    CURRENT_THREAD_KEY.with(|cell| {
        let key = cell.get();
        if key != 0 { key } else { init_thread_key(cell) }
    })
}

#[cold]
#[inline(never)]
const fn err_wrong_runtime() -> Error {
    Error::WrongRuntime
}

/// 连接、池或挂起操作的 Compio runtime 归属标记。
#[derive(Debug, Clone)]
pub(crate) enum IoOwner {
    /// 尚未绑定到任何 Compio runtime（用于离线纯内存测试或尚未挂起的惰性句柄）。
    Unbound,
    /// 已绑定到指定线程上的特定 Compio runtime 实例。
    Bound {
        /// 创建时所在操作系统线程的局部单调标识。
        thread_key: u64,
        /// 所属 runtime 驱动的底层原生描述符/句柄，供零原子快速身份比对。
        driver_fd: RawFd,
        /// Linux `io_uring` 驱动的存活哨兵（`Poll` 驱动为 `None`，其 `Waker` 已直接持有底层 poller fd）。
        #[cfg(target_os = "linux")]
        sentinel_alive: Option<Arc<AtomicBool>>,
        /// 所属 runtime 的驱动唤醒器，作为哨兵失效或非 `io_uring` 驱动的防 ABA 权威凭证。
        waker: Waker,
    },
}

impl IoOwner {
    /// 捕获当前线程正在运行的 Compio runtime 身份；不在 runtime 内时返回 [`Self::Unbound`]。
    #[inline]
    pub(crate) fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            match Runtime::try_with_current(|runtime| {
                let driver_fd = runtime.as_raw_fd();
                if runtime.driver_type() == DriverType::Poll {
                    (driver_fd, None, runtime.waker())
                } else {
                    let (alive, waker) = acquire_iouring_sentinel(runtime, driver_fd);
                    (driver_fd, Some(alive), waker)
                }
            }) {
                Ok((driver_fd, sentinel_alive, waker)) => Self::Bound {
                    thread_key: current_thread_key(),
                    driver_fd,
                    sentinel_alive,
                    waker,
                },
                Err(_) => Self::Unbound,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            match Runtime::try_with_current(|runtime| (runtime.as_raw_fd(), runtime.waker())) {
                Ok((driver_fd, waker)) => Self::Bound {
                    thread_key: current_thread_key(),
                    driver_fd,
                    waker,
                },
                Err(_) => Self::Unbound,
            }
        }
    }

    /// 捕获能够驱动套接字和本地任务的当前 runtime。
    pub(crate) fn current_bound() -> Result<Self, Error> {
        match Self::current() {
            Self::Unbound => Err(err_wrong_runtime()),
            owner => Ok(owner),
        }
    }

    /// 原生套接字及 TLS 握手尚无 Transport 守卫，在首次提交和每次挂起恢复时核对归属。
    pub(crate) async fn bind_io<T>(io: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        let owner = Self::current_bound()?;
        let mut io = std::pin::pin!(io);
        let mut resumed = false;
        std::future::poll_fn(|cx| {
            if resumed {
                owner.check()?;
            }
            resumed = true;
            io.as_mut().poll(cx)
        })
        .await
    }

    /// 在调用方已校验归属后保护一次原生驱动 I/O（挂起恢复时复核归属），单层 `poll_fn` 避免嵌套 `bind_io` 放大 Future 体积。
    pub(crate) async fn guard_io<T>(
        &self,
        io: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        let bound = if matches!(self, Self::Unbound) {
            Some(Self::current_bound()?)
        } else {
            None
        };
        let active = bound.as_ref().unwrap_or(self);
        let mut io = std::pin::pin!(io);
        let mut resumed = false;
        std::future::poll_fn(|cx| {
            if resumed {
                active.check()?;
            }
            resumed = true;
            io.as_mut().poll(cx)
        })
        .await
    }

    /// 判断当前执行上下文是否与记录的归属 runtime 一致。
    #[inline(always)]
    pub(crate) fn matches_current(&self) -> bool {
        match self {
            Self::Unbound => true,
            Self::Bound {
                thread_key,
                driver_fd,
                #[cfg(target_os = "linux")]
                sentinel_alive,
                waker,
            } => {
                // `Bound.thread_key` 由从 1 递增的 `NEXT_THREAD_KEY` 分配，恒为非零；
                // 未初始化线程读取到 0 时直接不等返回 `false`，免除热路径 `key != 0` 分支与冷函数引用。
                if CURRENT_THREAD_KEY.with(Cell::get) != *thread_key {
                    return false;
                }
                Runtime::try_with_current(|runtime| {
                    // Linux io_uring 路径：哨兵仍在原 Executor 中存活时，原 ring fd 绝未关闭，
                    // 零原子 RMW 单次 fd 比对即严格无 ABA；哨兵已清空（runtime 析构或 panic 清队）
                    // 时回退至 Waker 精确比对。Linux Poll 及其他平台的驱动 Waker 直接持有底层句柄，
                    // 描述符相等本身即严格无 ABA 且零原子操作。
                    #[cfg(target_os = "linux")]
                    if let Some(alive) = sentinel_alive {
                        return if alive.load(Ordering::Relaxed) {
                            runtime.as_raw_fd() == *driver_fd
                        } else {
                            Self::matches_waker_fallback(alive, *driver_fd, waker, runtime)
                        };
                    }
                    let _ = waker;
                    runtime.as_raw_fd() == *driver_fd
                })
                .unwrap_or(false)
            }
        }
    }

    /// 哨兵已被清空后的冷路径核对：经 `runtime.waker()` 精确确认仍为同一存活 runtime 后，
    /// 原地重新挂载新哨兵任务以恢复后续轮询的零原子快路径。
    #[cfg(target_os = "linux")]
    #[cold]
    #[inline(never)]
    fn matches_waker_fallback(
        alive: &Arc<AtomicBool>,
        driver_fd: RawFd,
        expected_waker: &Waker,
        runtime: &Runtime,
    ) -> bool {
        let current_waker = runtime.waker();
        if !expected_waker.will_wake(&current_waker) {
            return false;
        }
        alive.store(true, Ordering::Relaxed);
        spawn_iouring_sentinel(runtime, Arc::clone(alive));
        LINUX_IOURING_SENTINEL.with(|cache| {
            purge_dead_sentinels(cache);
            if let Ok(mut entries) = cache.try_borrow_mut() {
                let has_self = entries.iter().any(|(_, a, _)| Arc::ptr_eq(a, alive));
                if !has_self {
                    entries.push((driver_fd, Arc::clone(alive), current_waker));
                }
                drop(entries);
            }
        });
        true
    }

    /// 校验当前上下文归属；不匹配时返回 [`Error::WrongRuntime`]。
    #[inline]
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.matches_current() {
            Ok(())
        } else {
            Err(err_wrong_runtime())
        }
    }

    /// 判断两个已绑定归属是否指向同一个 Compio runtime。
    #[cfg(feature = "service")]
    #[inline]
    pub(crate) fn same_owner(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Unbound, _) | (_, Self::Unbound) => true,
            (
                Self::Bound {
                    thread_key: t1,
                    driver_fd: fd1,
                    waker: w1,
                    ..
                },
                Self::Bound {
                    thread_key: t2,
                    driver_fd: fd2,
                    waker: w2,
                    ..
                },
            ) => t1 == t2 && fd1 == fd2 && w1.will_wake(w2),
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;
    use std::task::{Context, Poll};

    #[test]
    fn pending_connect_io_rejects_a_different_runtime_before_polling_again() {
        let polls = Cell::new(0);
        let io = std::future::poll_fn(|_| {
            polls.set(polls.get() + 1);
            Poll::<Result<(), Error>>::Pending
        });
        let mut guarded = std::pin::pin!(IoOwner::bind_io(io));
        let mut cx = Context::from_waker(Waker::noop());
        let first = Runtime::new().unwrap();
        let second = Runtime::new().unwrap();
        assert!(first.enter(|| guarded.as_mut().poll(&mut cx)).is_pending());
        assert!(matches!(
            second.enter(|| guarded.as_mut().poll(&mut cx)),
            Poll::Ready(Err(Error::WrongRuntime))
        ));
        assert_eq!(polls.get(), 1);
    }

    #[test]
    fn owner_checks_same_spawned_and_recreated_runtimes() {
        let rt1 = Runtime::new().unwrap();
        let owner1 = rt1.block_on(async {
            let owner = IoOwner::current();
            assert!(owner.matches_current());
            assert!(owner.check().is_ok());

            // 同 runtime 派生任务中应依然判定为归属匹配。
            let cloned = owner.clone();
            compio::runtime::spawn(async move {
                assert!(cloned.matches_current());
                assert!(cloned.check().is_ok());
            })
            .await
            .unwrap();

            owner
        });

        // 释放原 runtime 后立刻在同一线程重建新 runtime，验证无句柄/fd ABA 误判。
        let previous_waker = rt1.waker();
        drop(rt1);
        let rt2 = Runtime::new().unwrap();
        rt2.block_on(async {
            assert!(!owner1.matches_current());
            assert!(matches!(owner1.check(), Err(Error::WrongRuntime)));
            let mut check = std::pin::pin!(async { owner1.check() });
            assert!(matches!(
                check
                    .as_mut()
                    .poll(&mut Context::from_waker(&previous_waker)),
                Poll::Ready(Err(Error::WrongRuntime))
            ));
        });
    }

    #[test]
    fn owner_survives_caught_panic_and_distinguishes_concurrent_runtimes() {
        let rt1 = Runtime::new().unwrap();
        let rt2 = Runtime::new().unwrap();
        let owner1 = rt1.enter(IoOwner::current);
        let owner2 = rt2.enter(IoOwner::current);
        assert!(rt1.enter(|| owner1.matches_current()));
        assert!(!rt1.enter(|| owner2.matches_current()));
        assert!(rt2.enter(|| owner2.matches_current()));
        assert!(!rt2.enter(|| owner1.matches_current()));

        // block_on 内部 panic 被捕获后 Executor 清空哨兵，复用同一 runtime 时自动重挂新哨兵且后续析构仍防 ABA。
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rt1.block_on(async {
                assert!(owner1.matches_current());
                std::panic::resume_unwind(Box::new("simulated panic"));
            });
        }));
        assert!(caught.is_err());
        assert!(rt1.block_on(async { owner1.matches_current() }));
        #[cfg(target_os = "linux")]
        if let IoOwner::Bound {
            sentinel_alive: Some(alive),
            ..
        } = &owner1
        {
            assert!(
                alive.load(Ordering::Relaxed),
                "捕获 panic 后继续使用同一 runtime 应重新挂载存活哨兵"
            );
        }
        assert!(!rt2.block_on(async { owner1.matches_current() }));
        drop(rt1);
        let rt3 = Runtime::new().unwrap();
        assert!(!rt3.block_on(async { owner1.matches_current() }));
    }
}
