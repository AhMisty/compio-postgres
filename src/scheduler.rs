//! 单线程 Compio worker 上的协作调度额度。
//!
//! 协作调度通过显式让出点平衡单次操作吞吐与同 worker 上其他任务的尾延迟，不改变协议语义。

use std::{
    future::poll_fn,
    num::NonZeroUsize,
    task::{Context, Poll},
};

use crate::{Error, transport::IoOwner};

/// 查询、流水线与 COPY 的调度策略。
///
/// - [`Self::Uninterrupted`]：处理就绪数据时不主动插入让出点，单任务开销最低，但大结果流会独占当前 worker。
/// - [`Self::Cooperative`]：每消耗 `max_work_per_turn` 个工作单位（1 单位 = 1 KiB；单步推进向上取整至少 1 单位，
///   连续缓冲排空按实际线帧字节数累加且每帧保底 64 字节）即主动让出一次事件循环。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecutionScheduling {
    /// 连续推进已就绪数据，不插入协作让出点。
    Uninterrupted,
    /// 工作额度耗尽后主动让出当前 worker，下一轮询自动补满额度。
    Cooperative {
        /// 每轮询最多连续消耗的工作单位数。
        max_work_per_turn: NonZeroUsize,
    },
}

impl ExecutionScheduling {
    /// 每轮处理给定数量的工作单位后让出一次。
    #[must_use]
    #[inline]
    pub const fn cooperative(max_work_per_turn: NonZeroUsize) -> Self {
        Self::Cooperative { max_work_per_turn }
    }
}

/// 单个协作工作单位对应的字节数（1 KiB）。
const WORK_UNIT_BYTES: usize = 1024;

/// 连续排空已缓冲线帧时的单帧最低计费字节数（64 字节 = 1/16 工作单位），
/// 既防止海量空控制帧无限占用单轮事件循环，又消除对几十字节短帧的十余倍超额计费。
const MIN_BUFFERED_FRAME_WORK_BYTES: usize = 64;

/// 跨挂起与恢复保留的内部调度状态（单分支紧凑布局：`quantum_bytes == 0` 表示非协作，此时 `remaining_bytes` 恒为 `usize::MAX`）。
#[derive(Debug)]
pub(crate) struct ExecutionQuantum {
    quantum_bytes: usize,
    remaining_bytes: usize,
    yielded: bool,
}

#[inline]
const fn byte_work_units(bytes: usize) -> usize {
    (bytes.saturating_sub(1) >> 10) + 1
}

/// 在寄存器局部协作字节额度上扣减单条已缓冲线帧（含 5 字节帧头）并返回额度是否耗尽。
///
/// 非协作模式下 `coop_bytes` 恒为 `usize::MAX`，首条快速短路保持哨兵不变量并消除逐帧算术开销。
#[inline(always)]
pub(crate) const fn spend_buffered_frame(coop_bytes: &mut usize, payload_len: usize) -> bool {
    if *coop_bytes == usize::MAX {
        return false;
    }
    let frame_bytes = payload_len.saturating_add(5);
    let cost = if frame_bytes < MIN_BUFFERED_FRAME_WORK_BYTES {
        MIN_BUFFERED_FRAME_WORK_BYTES
    } else {
        frame_bytes
    };
    *coop_bytes = coop_bytes.saturating_sub(cost);
    *coop_bytes == 0
}

impl ExecutionQuantum {
    #[inline]
    pub(crate) const fn new(scheduling: ExecutionScheduling) -> Self {
        match scheduling {
            ExecutionScheduling::Uninterrupted => Self {
                quantum_bytes: 0,
                remaining_bytes: usize::MAX,
                yielded: false,
            },
            ExecutionScheduling::Cooperative { max_work_per_turn } => {
                let bytes = max_work_per_turn.get().saturating_mul(WORK_UNIT_BYTES);
                Self {
                    quantum_bytes: bytes,
                    remaining_bytes: bytes,
                    yielded: false,
                }
            }
        }
    }

    #[inline]
    pub(crate) fn spend_bytes(&mut self, bytes: usize) {
        if self.quantum_bytes != 0 {
            if self.yielded {
                self.remaining_bytes = self.quantum_bytes;
                self.yielded = false;
            }
            let cost = byte_work_units(bytes).saturating_mul(WORK_UNIT_BYTES);
            self.remaining_bytes = self.remaining_bytes.saturating_sub(cost);
        }
    }

    /// 底层网络 I/O 真实挂起后补满本轮协作额度，消除紧邻真实等待的冗余自让出。
    #[inline]
    pub(crate) fn refill_if(&mut self, suspended: bool) {
        if suspended && self.quantum_bytes != 0 {
            self.remaining_bytes = self.quantum_bytes;
            self.yielded = false;
        }
    }

    /// 返回当前剩余协作字节额度（非协作模式下恒为 `usize::MAX`），供紧致帧排空循环直接驻留单个通用寄存器。
    #[inline(always)]
    pub(crate) fn remaining_bytes(&mut self) -> usize {
        if self.yielded {
            self.remaining_bytes = self.quantum_bytes;
            self.yielded = false;
        }
        self.remaining_bytes
    }

    /// 紧致帧排空循环结束后将寄存器中的剩余协作字节额度写回状态机。
    #[inline(always)]
    pub(crate) fn set_remaining_bytes(&mut self, remaining_bytes: usize) {
        if self.quantum_bytes != 0 {
            self.remaining_bytes = remaining_bytes;
            self.yielded = false;
        }
    }

    /// 返回当前是否已耗尽本轮协作额度（非协作模式下 `remaining_bytes == usize::MAX`，单次比较即可完成）。
    #[inline]
    pub(crate) const fn is_exhausted(&self) -> bool {
        self.remaining_bytes == 0
    }

    #[inline]
    pub(crate) fn yield_on_worker<'a>(
        &'a mut self,
        owner: &'a IoOwner,
    ) -> impl Future<Output = Result<(), Error>> + 'a {
        poll_fn(move |cx| {
            if self.remaining_bytes != 0 {
                return Poll::Ready(Ok(()));
            }
            if self.yielded {
                owner.check()?;
                self.remaining_bytes = self.quantum_bytes;
                self.yielded = false;
                return Poll::Ready(Ok(()));
            }
            self.suspend_once(cx)
        })
    }

    /// 在协作调度模式下主动让出一次事件循环（恢复时校验归属 runtime 并补满本轮额度）；
    /// 非协作模式下直接零开销返回。
    #[inline]
    pub(crate) fn yield_now_on_worker<'a>(
        &'a mut self,
        owner: &'a IoOwner,
    ) -> impl Future<Output = Result<(), Error>> + 'a {
        poll_fn(move |cx| {
            if self.quantum_bytes == 0 {
                return Poll::Ready(Ok(()));
            }
            if self.yielded {
                owner.check()?;
                self.remaining_bytes = self.quantum_bytes;
                self.yielded = false;
                return Poll::Ready(Ok(()));
            }
            // 主动让出时同步清零本轮剩余额度，确保 `yielded == true` 始终对应 `remaining_bytes == 0` 的唯一不变量。
            self.remaining_bytes = 0;
            self.suspend_once(cx)
        })
    }

    #[cold]
    #[inline(never)]
    fn suspend_once(&mut self, cx: &Context<'_>) -> Poll<Result<(), Error>> {
        self.yielded = true;
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::cooperative_yield();
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// 协作调度工作额度计数器，可供外层循环或自定义调度器复用。
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct BatchQuantum {
    quantum: NonZeroUsize,
    remaining: usize,
    yielded: bool,
}

impl BatchQuantum {
    /// 以每轮 `quantum` 个工作单位构造额度。
    #[must_use]
    #[inline]
    pub const fn new(quantum: NonZeroUsize) -> Self {
        Self {
            quantum,
            remaining: quantum.get(),
            yielded: false,
        }
    }

    /// 返回每轮配置的工作单位额度上限。
    #[must_use]
    #[inline]
    pub const fn quantum(&self) -> NonZeroUsize {
        self.quantum
    }

    /// 饱和扣减本轮已完成的工作单位数。
    #[inline]
    pub fn spend(&mut self, work: usize) {
        if self.yielded {
            self.remaining = self.quantum.get();
            self.yielded = false;
        }
        self.remaining = self.remaining.saturating_sub(work);
    }

    /// 返回本轮剩余的工作单位数。
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// 返回本轮工作额度是否已耗尽。
    #[must_use]
    #[inline]
    pub const fn is_exhausted(&self) -> bool {
        self.remaining == 0
    }

    /// 挂起外部 I/O 返回后补满本轮额度，避免紧邻真实挂起再额外让出。
    #[inline]
    pub fn refill(&mut self) {
        self.remaining = self.quantum.get();
        self.yielded = false;
    }

    /// 额度耗尽时主动让出一次事件循环。
    #[inline]
    pub fn yield_if_exhausted(&mut self) -> impl Future<Output = ()> + '_ {
        poll_fn(|cx| {
            if self.remaining != 0 {
                return Poll::Ready(());
            }
            if self.yielded {
                self.remaining = self.quantum.get();
                self.yielded = false;
                return Poll::Ready(());
            }
            self.suspend_once(cx)
        })
    }

    #[cold]
    #[inline(never)]
    fn suspend_once(&mut self, cx: &Context<'_>) -> Poll<()> {
        self.yielded = true;
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::cooperative_yield();
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;
    use std::{
        pin::pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };

    struct Wakes(AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn rebuilt_waiter_preserves_exhausted_turn() {
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut turn = BatchQuantum::new(NonZeroUsize::new(3).unwrap());
        turn.spend(2);
        assert!(pin!(turn.yield_if_exhausted()).poll(&mut cx).is_ready());
        assert_eq!(turn.remaining(), 1);
        turn.spend(2);
        assert!(pin!(turn.yield_if_exhausted()).poll(&mut cx).is_pending());
        assert_eq!(turn.remaining(), 0);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(pin!(turn.yield_if_exhausted()).poll(&mut cx).is_ready());
        assert_eq!(turn.remaining(), 3);
    }

    #[test]
    fn cooperative_loop_lets_competing_task_run() {
        use std::{cell::Cell, rc::Rc};
        let runtime = compio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let ran = Rc::new(Cell::new(false));
            let competitor = Rc::clone(&ran);
            let task = compio::runtime::spawn(async move {
                competitor.set(true);
            });
            let mut turn = BatchQuantum::new(NonZeroUsize::new(32).unwrap());
            for _ in 0..512 {
                turn.spend(1);
                turn.yield_if_exhausted().await;
            }
            assert!(ran.get(), "协作让出后同 worker 并发任务应获得调度机会");
            task.await.unwrap();
        });
    }

    #[test]
    fn batch_quantum_layout_is_compact_and_yield_on_worker_checks_owner() {
        assert!(size_of::<BatchQuantum>() <= 24);
        assert!(size_of::<ExecutionQuantum>() <= 24);

        let rt1 = compio::runtime::Runtime::new().unwrap();
        let owner1 = rt1.block_on(async {
            let owner = IoOwner::current();
            let mut turn = ExecutionQuantum::new(ExecutionScheduling::cooperative(
                NonZeroUsize::new(1).unwrap(),
            ));
            turn.spend_bytes(1);
            assert!(turn.is_exhausted());
            turn.yield_on_worker(&owner).await.unwrap();
            assert!(!turn.is_exhausted());
            owner
        });

        drop(rt1);
        let rt2 = compio::runtime::Runtime::new().unwrap();
        rt2.block_on(async {
            let mut turn = ExecutionQuantum::new(ExecutionScheduling::cooperative(
                NonZeroUsize::new(1).unwrap(),
            ));
            turn.spend_bytes(1);
            assert!(matches!(
                turn.yield_on_worker(&owner1).await,
                Err(Error::WrongRuntime)
            ));
        });
    }

    #[test]
    fn yield_now_on_worker_respects_scheduling_refills_and_checks_owner() {
        let rt1 = compio::runtime::Runtime::new().unwrap();
        let owner1 = rt1.block_on(async {
            let owner = IoOwner::current();
            let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
            let waker = Waker::from(wakes.clone());
            let mut cx = Context::from_waker(&waker);

            // 非协作模式下立即就绪且不触发任何唤醒。
            let mut uninterrupted = ExecutionQuantum::new(ExecutionScheduling::Uninterrupted);
            assert!(matches!(
                pin!(uninterrupted.yield_now_on_worker(&owner)).poll(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(wakes.0.load(Ordering::Relaxed), 0);

            // 协作模式下即使剩余额度尚未耗尽，也会主动让出一轮并在恢复时补满额度。
            let mut cooperative = ExecutionQuantum::new(ExecutionScheduling::cooperative(
                NonZeroUsize::new(8).unwrap(),
            ));
            cooperative.spend_bytes(1024);
            assert!(
                pin!(cooperative.yield_now_on_worker(&owner))
                    .poll(&mut cx)
                    .is_pending()
            );
            assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
            assert!(matches!(
                pin!(cooperative.yield_now_on_worker(&owner)).poll(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(!cooperative.is_exhausted());
            assert_eq!(cooperative.remaining_bytes, 8 * WORK_UNIT_BYTES);
            owner
        });

        drop(rt1);
        let rt2 = compio::runtime::Runtime::new().unwrap();
        rt2.block_on(async {
            let mut cooperative = ExecutionQuantum::new(ExecutionScheduling::cooperative(
                NonZeroUsize::new(4).unwrap(),
            ));
            assert!(matches!(
                cooperative.yield_now_on_worker(&owner1).await,
                Err(Error::WrongRuntime)
            ));
        });
    }

    #[test]
    fn cancelled_pending_yield_does_not_grant_double_quantum() {
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes);
        let mut cx = Context::from_waker(&waker);

        let q4 = NonZeroUsize::new(4).unwrap();
        let mut batch = BatchQuantum::new(q4);
        assert_eq!(batch.quantum(), q4);
        assert!(!batch.is_exhausted());
        batch.spend(4);
        assert!(batch.is_exhausted());
        // 首次轮询进入 Pending 后丢弃让出 Future，随后直接记账新工作不得获得双倍额度。
        assert!(pin!(batch.yield_if_exhausted()).poll(&mut cx).is_pending());
        batch.spend(1);
        assert_eq!(batch.remaining(), 3);
        assert!(!batch.is_exhausted());
        batch.spend(3);
        assert!(batch.is_exhausted());
        assert!(pin!(batch.yield_if_exhausted()).poll(&mut cx).is_pending());

        let rt = compio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let owner = IoOwner::current();
            let mut exec = ExecutionQuantum::new(ExecutionScheduling::cooperative(q4));
            exec.spend_bytes(4 * WORK_UNIT_BYTES);
            assert!(exec.is_exhausted());
            assert!(
                pin!(exec.yield_on_worker(&owner))
                    .poll(&mut cx)
                    .is_pending()
            );
            exec.spend_bytes(WORK_UNIT_BYTES);
            assert_eq!(exec.remaining_bytes(), 3 * WORK_UNIT_BYTES);
            exec.spend_bytes(3 * WORK_UNIT_BYTES);
            assert!(exec.is_exhausted());
            assert!(
                pin!(exec.yield_on_worker(&owner))
                    .poll(&mut cx)
                    .is_pending()
            );

            // 通过 remaining_bytes() 寄存器排空路径读取同样先兑现补满并清除 yielded。
            let mut exec_reg = ExecutionQuantum::new(ExecutionScheduling::cooperative(q4));
            exec_reg.spend_bytes(4 * WORK_UNIT_BYTES);
            assert!(
                pin!(exec_reg.yield_on_worker(&owner))
                    .poll(&mut cx)
                    .is_pending()
            );
            let mut coop = exec_reg.remaining_bytes();
            assert_eq!(coop, 4 * WORK_UNIT_BYTES);
            assert!(!spend_buffered_frame(&mut coop, 1024));
            exec_reg.set_remaining_bytes(coop);
            assert!(exec_reg.remaining_bytes() < 4 * WORK_UNIT_BYTES);
        });
    }
}
