//! 单线程 worker 内的轻量同步原语，用于统一测量屏障同步与无原子严格 FIFO 许可门控。

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::poll_fn,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

/// 让同一 worker 预先创建的各个任务在测量开始时一起运行。
#[derive(Clone)]
pub(crate) struct LocalGate {
    state: Rc<RefCell<(bool, Vec<Waker>)>>,
}

impl LocalGate {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Rc::new(RefCell::new((false, Vec::with_capacity(capacity)))),
        }
    }

    pub(crate) fn open(&self) {
        let wakers = {
            let mut guard = self.state.borrow_mut();
            guard.0 = true;
            std::mem::take(&mut guard.1)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    pub(crate) async fn wait(&self) {
        poll_fn(|cx| {
            let mut guard = self.state.borrow_mut();
            if guard.0 {
                Poll::Ready(())
            } else {
                guard.1.push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}

/// 等待同一 worker 的全部任务结束预热或完成测量。
#[derive(Clone)]
pub(crate) struct LocalCountdown {
    remaining: Rc<Cell<usize>>,
    waker: Rc<RefCell<Option<Waker>>>,
}

impl LocalCountdown {
    pub(crate) fn new(count: usize) -> Self {
        Self {
            remaining: Rc::new(Cell::new(count)),
            waker: Rc::new(RefCell::new(None)),
        }
    }

    pub(crate) fn arrive(&self) {
        let cur = self.remaining.get();
        if cur == 0 {
            return;
        }
        let next = cur - 1;
        self.remaining.set(next);
        if next == 0
            && let Some(w) = self.waker.borrow_mut().take()
        {
            w.wake();
        }
    }

    pub(crate) async fn wait(&self) {
        poll_fn(|cx| {
            if self.remaining.get() == 0 {
                Poll::Ready(())
            } else {
                *self.waker.borrow_mut() = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}

/// 析构兜底倒计数守卫，确保任务提前报错或 panic 时不阻塞屏障。
pub(crate) struct CountdownGuard {
    countdown: LocalCountdown,
    armed: bool,
}

impl CountdownGuard {
    pub(crate) fn new(countdown: LocalCountdown) -> Self {
        Self {
            countdown,
            armed: true,
        }
    }

    pub(crate) fn arrive_now(&mut self) {
        if self.armed {
            self.armed = false;
            self.countdown.arrive();
        }
    }
}

impl Drop for CountdownGuard {
    fn drop(&mut self) {
        self.arrive_now();
    }
}

struct PermitWaiter {
    granted: Cell<bool>,
    cancelled: Cell<bool>,
    waker: Cell<Option<Waker>>,
}

struct PermitState {
    available: usize,
    waiters: VecDeque<Rc<PermitWaiter>>,
}

/// 单线程 worker 内无原子、严格 FIFO、可取消安全的许可门控。
///
/// 归还许可时直接移交队首等待者而不放回公共计数，杜绝释放者在同轮 poll 中插队抢回造成长尾饥饿。
pub(crate) struct LocalPermitPool {
    state: RefCell<PermitState>,
}

pub(crate) struct LocalPermit {
    pool: Rc<LocalPermitPool>,
}

impl Drop for LocalPermit {
    fn drop(&mut self) {
        self.pool.release_one();
    }
}

pub(crate) struct AcquirePermit {
    pool: Rc<LocalPermitPool>,
    waiter: Option<Rc<PermitWaiter>>,
}

impl Future for AcquirePermit {
    type Output = LocalPermit;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(waiter) = self.waiter.as_ref() {
            if waiter.granted.get() {
                self.waiter = None;
                return Poll::Ready(LocalPermit {
                    pool: Rc::clone(&self.pool),
                });
            }
            let updated = match waiter.waker.take() {
                Some(mut w) => {
                    w.clone_from(cx.waker());
                    w
                }
                None => cx.waker().clone(),
            };
            waiter.waker.set(Some(updated));
            return Poll::Pending;
        }

        let mut st = self.pool.state.borrow_mut();
        while st.waiters.front().is_some_and(|w| w.cancelled.get()) {
            drop(st.waiters.pop_front());
        }
        if st.available > 0 && st.waiters.is_empty() {
            st.available -= 1;
            return Poll::Ready(LocalPermit {
                pool: Rc::clone(&self.pool),
            });
        }
        let waiter = Rc::new(PermitWaiter {
            granted: Cell::new(false),
            cancelled: Cell::new(false),
            waker: Cell::new(Some(cx.waker().clone())),
        });
        st.waiters.push_back(Rc::clone(&waiter));
        drop(st);
        self.waiter = Some(waiter);
        Poll::Pending
    }
}

impl Drop for AcquirePermit {
    fn drop(&mut self) {
        if let Some(waiter) = self.waiter.take() {
            if waiter.granted.get() {
                self.pool.release_one();
            } else {
                waiter.cancelled.set(true);
                drop(waiter.waker.take());
            }
        }
    }
}

impl LocalPermitPool {
    pub(crate) fn new(permits: usize) -> Rc<Self> {
        Rc::new(Self {
            state: RefCell::new(PermitState {
                available: permits.max(1),
                waiters: VecDeque::new(),
            }),
        })
    }

    pub(crate) fn acquire(self: &Rc<Self>) -> AcquirePermit {
        AcquirePermit {
            pool: Rc::clone(self),
            waiter: None,
        }
    }

    fn release_one(&self) {
        let waker = {
            let mut st = self.state.borrow_mut();
            let mut wake = None;
            let mut handed_off = false;
            while let Some(waiter) = st.waiters.pop_front() {
                if waiter.cancelled.get() {
                    continue;
                }
                waiter.granted.set(true);
                wake = waiter.waker.take();
                handed_off = true;
                break;
            }
            if !handed_off {
                st.available += 1;
            }
            wake
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_permit_pool_is_strictly_fifo_and_cancel_safe() -> Result<(), &'static str> {
        let ready = |poll: Poll<LocalPermit>| match poll {
            Poll::Ready(p) => Ok(p),
            Poll::Pending => Err("预期立即获得本地许可"),
        };
        let pool = LocalPermitPool::new(1);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut f1 = pool.acquire();
        let p1 = ready(Pin::new(&mut f1).poll(&mut cx))?;

        let mut f2 = pool.acquire();
        if !Pin::new(&mut f2).poll(&mut cx).is_pending() {
            return Err("f2 应处于 Pending");
        }

        let mut f3 = pool.acquire();
        if !Pin::new(&mut f3).poll(&mut cx).is_pending() {
            return Err("f3 应处于 Pending");
        }

        drop(p1);
        let mut f4 = pool.acquire();
        if !Pin::new(&mut f4).poll(&mut cx).is_pending() {
            return Err("f4 应排队等待而非插队");
        }

        drop(f2);
        let p3 = ready(Pin::new(&mut f3).poll(&mut cx))?;

        drop(p3);
        let p4 = ready(Pin::new(&mut f4).poll(&mut cx))?;
        drop(p4);
        if pool.state.borrow().available != 1 {
            return Err("归还全部许可后可用数应恢复为 1");
        }
        Ok(())
    }
}
