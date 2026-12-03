//! 基于侵入式双向链表 Slab FIFO、公平多连接均衡与持续滑动窗口拉取的批式流水线派发器。
//!
//! 设计要点：
//! 1. **侵入式双向索引链表**：在定长回复槽表内直接嵌入 `prev/next: Option<NonZeroU32>`，
//!    入队、单条拉取与任意中段超时撤回均严格 O(1)，无墓碑与队列搬移。
//! 2. **多连接分担与持续拉取**：按可用连接数分配排队请求；在其他连接忙碌时，
//!    [`BatchDeliverer::try_pull`] 允许活跃连接在收到响应后继续补充在途请求。
//! 3. **定长环形在途槽表与重入安全析构**：`BatchDeliverer` 使用 2 的幂定长环跟踪在途槽位（稳态零堆分配），
//!    所有拒绝、取消与已取消响应丢弃路径均在释放内部 `RefCell` 借用之后才析构载荷或触发 `Waker`。
//! 4. **即时逐项交付**：单连接流水线收到某成员 `ReadyForQuery` 后立刻写回对应回复槽并唤醒调用方。

use std::{
    cell::{Cell, RefCell},
    fmt,
    future::poll_fn,
    mem::DropGuard,
    num::{NonZeroU32, NonZeroUsize},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use crate::{
    Error,
    client::{Connection, Executor, ReuseState},
    service::{
        QueueLimits, RejectReason, Rejected,
        pool::{LocalPoolBackend, PoolLease, SessionHygiene},
    },
    transport::{IoOwner, WireTransport},
};

/// 批式派发器限额配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchLimits {
    /// 排队队列容量与字节上限。
    pub queue: QueueLimits,
    /// 回复槽总容量（耗尽时返回 [`RejectReason::CompletionBackpressure`]）。
    pub max_reply_slots: NonZeroUsize,
    /// 单条连接 worker 允许同时在途的最大批深度；实际深度还受回复槽总数限制。
    pub max_batch_size: NonZeroUsize,
    /// 最大并发连接 worker 数（受限于底层连接池容量与回复槽总数）。
    pub max_workers: NonZeroUsize,
}

impl DispatchLimits {
    /// 按排队条数及各 worker 的在途上限预留回复槽。
    pub fn pipelined(
        max_workers: NonZeroUsize,
        max_batch_size: NonZeroUsize,
        queue_items: NonZeroUsize,
        queue_bytes: NonZeroUsize,
    ) -> Result<Self, Error> {
        let inflight_cap = max_workers
            .get()
            .checked_mul(max_batch_size.get())
            .ok_or_else(|| Error::Limit("dispatcher inflight capacity overflow"))?;
        let total_slots = queue_items
            .get()
            .checked_add(inflight_cap)
            .and_then(NonZeroUsize::new)
            .ok_or_else(|| Error::Limit("dispatcher reply slot capacity overflow"))?;
        let limits = Self {
            queue: QueueLimits {
                max_items: queue_items.get(),
                max_bytes: queue_bytes.get(),
            },
            max_reply_slots: total_slots,
            max_batch_size,
            max_workers,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// 校验全部限额参数。
    pub fn validate(&self) -> Result<(), Error> {
        self.queue.validate()?;
        if !u32::try_from(self.max_reply_slots.get()).is_ok_and(|n| n < u32::MAX) {
            return Err(Error::Limit("max_reply_slots exceeds u32::MAX - 1"));
        }
        if self
            .max_batch_size
            .get()
            .max(2)
            .checked_next_power_of_two()
            .is_none()
        {
            return Err(Error::Limit("max_batch_size capacity overflow"));
        }
        Ok(())
    }
}

/// 派发器实时占用统计。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DispatchOccupancy {
    /// 当前在侵入式 FIFO 中排队等待的请求数。
    pub queued_items: usize,
    /// 当前排队请求占用的估算字节数。
    pub queued_bytes: usize,
    /// 已分配但尚未被调用方取走的回复槽总数（排队 + 在途 + 待取回复）。
    pub used_reply_slots: usize,
    /// 回复槽总容量。
    pub max_reply_slots: usize,
    /// 当前已启动的 worker 任务数。
    pub spawned_workers: usize,
    /// 当前正在执行批次的活跃 worker 数。
    pub active_workers: usize,
}

/// 已接纳请求的派发或执行错误。
#[derive(Debug)]
pub enum DispatchError<E> {
    /// 执行线程与派发器所属 Compio runtime 不一致。
    WrongRuntime,
    /// 派发器关闭时请求仍在等待队列中。
    Closed,
    /// 请求已交给业务操作，但操作结束、取消或展开时仍未交付答复。
    MissingReply,
    /// 全部连接 worker 已退出，请求尚未交给业务操作。
    WorkerUnavailable,
    /// 底层数据库或业务操作返回错误。
    Operation(E),
}

impl<E: fmt::Display> fmt::Display for DispatchError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongRuntime => {
                f.write_str("dispatcher accessed from a different Compio runtime")
            }
            Self::Closed => f.write_str("batch dispatcher is closed"),
            Self::MissingReply => f.write_str("batch operation ended without delivering a reply"),
            Self::WorkerUnavailable => f.write_str("no connection worker is available"),
            Self::Operation(err) => err.fmt(f),
        }
    }
}

impl<E: fmt::Debug + fmt::Display + std::error::Error + 'static> std::error::Error
    for DispatchError<E>
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Operation(err) => Some(err),
            _ => None,
        }
    }
}

type SlotReply<Resp, E> = Result<Resp, DispatchError<E>>;
type SharedState<Req, Resp, E> = Rc<DispatcherShared<Req, Resp, E>>;
type InFlightSlots = Box<[Cell<(u32, u32)>]>;
type EnqueueOutcome<Req> = Result<(u32, u32), Rejected<Req>>;
type CancelledItems<Req, Resp, E> = (Option<Req>, Option<SlotReply<Resp, E>>, Option<Waker>);
type DeliverOutcome<Resp, E> = (Option<Waker>, Option<SlotReply<Resp, E>>);

/// 批处理执行器持续拉取请求并实时写回单条结果的流式交付句柄。
///
/// 内部以定长 2 的幂环形槽表记录当前在途请求的 `(slot_idx, generation)`：
/// - 在 [`crate::Executor::pipeline_window`] 的请求源回调中调用 [`Self::try_pull`]，为当前连接补充请求。
/// - 在成员完成回调中调用 [`Self::deliver`]，写回回复槽并唤醒等待方。
pub struct BatchDeliverer<Req, Resp, E> {
    shared: SharedState<Req, Resp, E>,
    max_batch_size: NonZeroUsize,
    in_flight_slots: InFlightSlots,
    pulled_count: Cell<usize>,
    delivered_head: Cell<usize>,
    in_flight_count: Cell<usize>,
}

impl<Req, Resp, E> fmt::Debug for BatchDeliverer<Req, Resp, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchDeliverer")
            .field("max_batch_size", &self.max_batch_size)
            .field("pulled_count", &self.pulled_count.get())
            .field("in_flight_count", &self.in_flight_count.get())
            .finish()
    }
}

impl<Req, Resp, E> BatchDeliverer<Req, Resp, E> {
    /// 单连接允许的最大并发在途批深度（适合直接传入 [`crate::PipelineOptions::per_statement`]）。
    #[inline]
    pub const fn max_batch_size(&self) -> NonZeroUsize {
        self.max_batch_size
    }

    /// 当前尚未交付的在途请求数。
    #[inline]
    pub fn in_flight_len(&self) -> usize {
        self.in_flight_count.get()
    }

    /// 本轮已拉取的累计请求条数。
    #[inline]
    pub fn pulled_count(&self) -> usize {
        self.pulled_count.get()
    }

    /// 按公平负载均衡策略从派发队列拉取下一条待执行请求（严格 O(1)、零堆分配，支持与 [`Self::deliver`] 同窗跨闭包共享 `&self`）。
    ///
    /// 返回的请求对应的交付下标依次为 `0, 1, 2, ...`，与 [`crate::Executor::pipeline_window`] 的成员下标完全一致。
    /// 若已达单连接在途上限、队列暂空或需要把剩余积压均分给其他活跃或可立即获取连接的 worker，则返回 `None`。
    /// 单轮已拉取 `usize::MAX` 项时停止接纳，后续请求留在队列，供下轮从零开始编号。
    #[inline]
    pub fn try_pull(&self) -> Option<Req> {
        let in_flight = self.in_flight_count.get();
        let pulled = self.pulled_count.get();
        if pulled == usize::MAX
            || in_flight >= self.max_batch_size.get()
            || pulled.saturating_sub(self.delivered_head.get()) >= self.in_flight_slots.len()
            || self.shared.closed.get()
            || self.shared.queued_items.get() == 0
        {
            return None;
        }
        let (popped, wake_peer, emptied) = {
            let mut inner = self.shared.inner.borrow_mut();
            if inner.queued_items == 0 {
                return None;
            }
            // 全局公平均衡：按当前全部活跃 worker 与池内可立即并行租借的空闲热连接总数均分活跃总需求
            //（在途 + 排队 + 刚被唤醒待取结果的回复槽）。
            // - 仅有一条可用连接时 `participants <= 1`，不限流当前唯一活跃 worker；
            // - 多连接并行且总并发低于 `C * max_batch_size` 时，防止先醒来的连接独占队列导致其余连接空窗退租或队列极化；
            // - 过载或高并发场景下 `fair_cap` 自然饱和到 `max_batch_size`，保持满窗流水线吞吐。
            let idle_workers = inner.spawned_workers.saturating_sub(inner.active_workers);
            let idle_available = idle_workers.min(self.shared.ready_conns_hint.get());
            let participants = inner.active_workers.saturating_add(idle_available);
            if participants > 1 && in_flight > 0 {
                let total_demand = inner
                    .in_flight_items
                    .saturating_add(inner.queued_items)
                    .saturating_add(inner.woken_ready_items);
                // 入口已确保 `in_flight < self.max_batch_size.get()`，
                // 故 `in_flight * participants >= total_demand` 与 `in_flight >= total_demand.div_ceil(participants).min(max_batch_size)` 严格等价，免去热路径整数除法。
                if in_flight.saturating_mul(participants) >= total_demand {
                    let need_wake = idle_available > 0 && self.shared.idle_unnotified.get() > 0;
                    drop(inner);
                    if need_wake {
                        self.shared.wake_one_idle_worker();
                    }
                    return None;
                }
            }
            let item = inner.pop_one_queued(&self.shared.queued_items);
            let wake = item.is_some()
                && inner.queued_items > 0
                && idle_available > 0
                && self.shared.idle_unnotified.get() > 0;
            let emptied = item.is_some() && inner.queued_items == 0;
            (item, wake, emptied)
        };
        if emptied {
            self.shared.wake_lease_waiters();
        }
        if wake_peer {
            self.shared.wake_one_idle_worker();
        }
        let (req, slot_idx, generation) = popped?;
        let ring_mask = self.in_flight_slots.len().wrapping_sub(1);
        let pos = pulled & ring_mask;
        if let Some(slot) = self.in_flight_slots.get(pos) {
            slot.set((slot_idx, generation));
        }
        self.pulled_count.set(pulled + 1);
        self.in_flight_count.set(in_flight.saturating_add(1));
        Some(req)
    }

    /// 交付当前批次的第 `batch_index` 项。首次交付返回 `true`，包括调用方已经放弃答复的情况。
    /// 下标未拉取或已交付时返回 `false`。
    #[inline]
    pub fn deliver(&self, batch_index: usize, outcome: Result<Resp, E>) -> bool {
        self.deliver_result(batch_index, outcome.map_err(DispatchError::Operation))
    }

    #[inline]
    fn deliver_result(&self, batch_index: usize, reply: SlotReply<Resp, E>) -> bool {
        if batch_index < self.delivered_head.get() || batch_index >= self.pulled_count.get() {
            return false;
        }
        let ring_mask = self.in_flight_slots.len().wrapping_sub(1);
        let pos = batch_index & ring_mask;
        let Some(entry) = self.in_flight_slots.get(pos) else {
            return false;
        };
        let (slot_idx, generation) = entry.replace((0, 0));
        if generation == 0 {
            return false;
        }
        self.in_flight_count
            .set(self.in_flight_count.get().saturating_sub(1));
        self.advance_delivered_head(batch_index);

        let (wake, deferred_drop) = {
            let mut inner = self.shared.inner.borrow_mut();
            inner.deliver_slot(slot_idx, generation, reply)
        };
        drop(deferred_drop);
        if let Some(waker) = wake {
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::dispatcher_reply_wake();
            waker.wake();
        }
        true
    }

    /// 把尚未交付的剩余项统一以连接/系统错误结束（防止调用方永久挂起）。
    pub fn fail_remaining(&self, mut make_error: impl FnMut() -> E) {
        self.finish_remaining(|| DispatchError::Operation(make_error()));
    }

    fn finish_remaining(&self, mut error: impl FnMut() -> DispatchError<E>) {
        if self.in_flight_count.get() == 0 {
            return;
        }
        let mask = self.in_flight_slots.len().wrapping_sub(1);
        for index in self.delivered_head.get()..self.pulled_count.get() {
            if self
                .in_flight_slots
                .get(index & mask)
                .is_some_and(|slot| slot.get().1 != 0)
            {
                // 先构造错误，若回调展开，本项仍由析构时的完成处理负责。
                self.deliver_result(index, Err(error()));
            }
        }
    }

    #[inline]
    fn advance_delivered_head(&self, delivered_index: usize) {
        let mut head = self.delivered_head.get();
        if delivered_index != head {
            return;
        }
        let pulled = self.pulled_count.get();
        let ring_mask = self.in_flight_slots.len().wrapping_sub(1);
        head = head.saturating_add(1);
        while head < pulled {
            let pos = head & ring_mask;
            if self
                .in_flight_slots
                .get(pos)
                .is_some_and(|cell| cell.get().1 == 0)
            {
                head = head.saturating_add(1);
            } else {
                break;
            }
        }
        self.delivered_head.set(head);
    }

    /// 批次结束时将未交付项标为缺少答复，并将定长在途表归还 worker。
    fn finish_and_recycle(mut self) -> (InFlightSlots, usize) {
        self.finish_remaining(|| DispatchError::MissingReply);
        let pulled = self.pulled_count.get();
        let slots = std::mem::take(&mut self.in_flight_slots);
        (slots, pulled)
    }
}

impl<Req, Resp, E> Drop for BatchDeliverer<Req, Resp, E> {
    fn drop(&mut self) {
        self.finish_remaining(|| DispatchError::MissingReply);
    }
}

/// 业务批执行操作契约：在单条连接上通过 [`BatchDeliverer`] 持续拉取请求、流水线化执行并逐项即时交付。
pub trait BatchOperation<T: WireTransport, S>: fmt::Debug + Clone + 'static {
    /// 单条请求类型。
    type Request: 'static;
    /// 单条成功响应类型。
    type Response: 'static;
    /// 业务或数据库错误类型。
    type Error: 'static;

    /// 估算单条请求在排队期占用的字节数（用于有界字节预算控制）。
    fn request_bytes(&self, request: &Self::Request) -> usize;

    /// 在已租借的连接上使用 `deliverer.try_pull()` 持续拉取请求并逐项调用 `deliverer.deliver(i, result)`。
    /// 返回连接使用后的 [`SessionHygiene`]。派发器复核协议空闲后才复用租约；
    /// 操作被取消或展开时以 [`SessionHygiene::Quarantine`] 归还。
    fn execute_batch(
        &self,
        connection: &mut Connection<T>,
        state: &mut S,
        deliverer: &BatchDeliverer<Self::Request, Self::Response, Self::Error>,
    ) -> impl Future<Output = SessionHygiene>;
}

// ============================================================================
// 侵入式双向链表 Slab FIFO 内部实现（O(1) 入队 / 出队 / 任意中段取消）
// ============================================================================

const WAKER_ARMED_BIT: u32 = 1 << 31;
const GENERATION_MASK: u32 = !WAKER_ARMED_BIT;

#[inline]
const fn next_generation(generation: u32) -> u32 {
    let next = generation.wrapping_add(1) & GENERATION_MASK;
    if next == 0 { 1 } else { next }
}

/// 1-based 槽位句柄（配合 `Option<NonZeroU32>` 仅占 4 字节）。
#[inline]
fn encode_slot(idx: usize) -> Option<NonZeroU32> {
    let val = u32::try_from(idx).ok()?.checked_add(1)?;
    NonZeroU32::new(val)
}

#[inline]
fn decode_slot(handle: NonZeroU32) -> usize {
    usize::try_from(handle.get().saturating_sub(1)).unwrap_or(0)
}

/// 回复槽外层结构：将 `generation` 与 `waker` 提升至枚举外，
/// 使 `Queued -> InFlight` 出队转换原地保留 `waker` 与 `generation`，零多余搬运且单槽严格落入单缓存行。
struct SlabSlot<Req, Resp, E> {
    generation: u32,
    waker: Option<Waker>,
    state: SlotState<Req, Resp, E>,
}

enum SlotState<Req, Resp, E> {
    Free {
        next_free: Option<NonZeroU32>,
    },
    Queued {
        prev: Option<NonZeroU32>,
        next: Option<NonZeroU32>,
        bytes: usize,
        req: Req,
    },
    InFlight,
    InFlightCancelled,
    Ready(SlotReply<Resp, E>),
    ReadyWoken(SlotReply<Resp, E>),
}

/// 槽号与 worker 身份固定。各槽的 `stack_id` 共同组成一块定长索引表：
/// 前缀保存休眠 worker，后缀保存尚未分配的 worker。两部分之间留给已运行的 worker。
struct WorkerWaiter {
    parked_at: Cell<Option<NonZeroUsize>>,
    stack_id: Cell<usize>,
    waker: RefCell<Option<Waker>>,
}

struct DispatcherShared<Req, Resp, E> {
    owner: IoOwner,
    inner: RefCell<DispatcherInner<Req, Resp, E>>,
    idle_workers: Box<[WorkerWaiter]>,
    idle_unnotified: Cell<usize>,
    lease_waiters: Cell<usize>,
    handles: Cell<usize>,
    /// 当前排队请求数镜像，直接以 `Cell` 维护以消除空队列 `try_pull` 与 worker 休眠判断的 `RefCell` 借用。
    queued_items: Cell<usize>,
    /// 最近观测到的连接池就绪热连接数，直接以 `Cell` 维护以避免热路径重复借用 `inner`。
    ready_conns_hint: Cell<usize>,
    /// 关闭标志位，直接以 `Cell` 维护以消除 `try_submit` 入口额外 `RefCell` 借用。
    closed: Cell<bool>,
}

impl<Req, Resp, E> DispatcherShared<Req, Resp, E> {
    fn finish_queued(&self, stop_if_worker_spawned: bool, error: impl Fn() -> DispatchError<E>) {
        // 逐项在 RefCell 借用内出队并写回错误，随后在借用外析构请求并唤醒调用方，零临时 Vec 分配且 OOM 安全。
        let mut remaining = self.queued_items.get();
        while remaining > 0 {
            remaining = remaining.saturating_sub(1);
            let popped = {
                let mut inner = self.inner.borrow_mut();
                if stop_if_worker_spawned && inner.spawned_workers > 0 {
                    break;
                }
                inner
                    .pop_one_queued(&self.queued_items)
                    .map(|(request, index, generation)| {
                        // pop_one_queued 弹出的槽位均处于未取消的 Queued 态，deliver_slot 不会返回待释放的旧 reply。
                        let (wake, _) = inner.deliver_slot(index, generation, Err(error()));
                        (request, wake)
                    })
            };
            let Some((request, wake)) = popped else {
                break;
            };
            drop(request);
            if let Some(waker) = wake {
                waker.wake();
            }
        }
    }

    fn close(&self) {
        if self.closed.replace(true) {
            return;
        }
        self.finish_queued(false, || DispatchError::Closed);
        self.idle_unnotified.set(0);
        for worker in &self.idle_workers {
            worker.parked_at.set(None);
            let waker = worker.waker.borrow_mut().take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    fn park(&self, worker_id: usize, waker: &Waker) {
        let Some(worker) = self.idle_workers.get(worker_id) else {
            return;
        };
        if worker.parked_at.get().is_none() {
            let position = self.idle_unnotified.get();
            let Some(entry) = self.idle_workers.get(position) else {
                return;
            };
            entry.stack_id.set(worker_id);
            let next = position + 1;
            worker.parked_at.set(NonZeroUsize::new(next));
            self.idle_unnotified.set(next);
        }
        let needs_replace = worker
            .waker
            .borrow()
            .as_ref()
            .is_none_or(|saved| !saved.will_wake(waker));
        if needs_replace {
            let cloned = waker.clone();
            let previous = worker.waker.borrow_mut().replace(cloned);
            drop(previous);
        }
    }

    /// 虚假唤醒或析构可撤回任意休眠槽；以栈顶填补空位并同步其反向位置。
    fn unpark(&self, worker_id: usize) {
        let Some(position) = self
            .idle_workers
            .get(worker_id)
            .and_then(|w| w.parked_at.take())
        else {
            return;
        };
        let Some(last) = self.idle_unnotified.get().checked_sub(1) else {
            return;
        };
        let index = position.get() - 1;
        if index != last
            && let (Some(source), Some(target)) =
                (self.idle_workers.get(last), self.idle_workers.get(index))
        {
            let moved = source.stack_id.get();
            target.stack_id.set(moved);
            if let Some(worker) = self.idle_workers.get(moved) {
                worker.parked_at.set(Some(position));
            }
        }
        self.idle_unnotified.set(last);
    }

    #[inline]
    fn wake_one_idle_worker(&self) {
        let Some(last) = self.idle_unnotified.get().checked_sub(1) else {
            return;
        };
        let Some(worker) = self
            .idle_workers
            .get(last)
            .and_then(|entry| self.idle_workers.get(entry.stack_id.get()))
        else {
            return;
        };
        worker.parked_at.set(None);
        self.idle_unnotified.set(last);
        let wake = worker.waker.borrow_mut().take();
        if let Some(waker) = wake {
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::dispatcher_worker_wake();
            waker.wake();
        }
    }

    /// 返回本批是否需要通过外部池刷新就绪提示；调用方在进入池回调前安装活跃计数守卫。
    fn begin_batch(&self, worker_cap: usize) -> Option<bool> {
        if self.closed.get() || self.queued_items.get() == 0 {
            return None;
        }
        let mut inner = self.inner.borrow_mut();
        if inner.queued_items == 0 {
            return None;
        }
        inner.active_workers = inner.active_workers.saturating_add(1);
        let refresh = inner.active_workers < worker_cap;
        if !refresh {
            self.ready_conns_hint.set(0);
        }
        Some(refresh)
    }

    fn update_ready_hint(&self, ready: usize) -> bool {
        self.ready_conns_hint.set(ready);
        !self.closed.get() && self.queued_items.get() != 0
    }

    fn wake_lease_waiters(&self) {
        if self.lease_waiters.get() == 0 {
            return;
        }
        for worker in &self.idle_workers {
            if worker.parked_at.get().is_none() {
                let wake = worker.waker.borrow_mut().take();
                if let Some(waker) = wake {
                    waker.wake();
                }
            }
        }
    }

    fn cancel(&self, index: u32, generation: u32) {
        let (deferred, emptied) = {
            let mut inner = self.inner.borrow_mut();
            let deferred = inner.cancel_slot(index, generation, &self.queued_items);
            let emptied = deferred.0.is_some() && inner.queued_items == 0;
            (deferred, emptied)
        };
        drop(deferred);
        if emptied {
            self.wake_lease_waiters();
        }
    }

    fn retire_worker(&self, worker_id: usize) {
        self.unpark(worker_id);
        if let Some(worker) = self.idle_workers.get(worker_id) {
            let waker = worker.waker.borrow_mut().take();
            drop(waker);
        }
        let (queued, last) = {
            let mut inner = self.inner.borrow_mut();
            inner.spawned_workers = inner.spawned_workers.saturating_sub(1);
            if let Some(free) = self.idle_workers.get(inner.spawned_workers) {
                free.stack_id.set(worker_id);
            }
            (inner.queued_items > 0, inner.spawned_workers == 0)
        };
        if queued {
            if last {
                self.finish_queued(true, || DispatchError::WorkerUnavailable);
            } else {
                self.wake_one_idle_worker();
            }
        }
    }
}

struct DispatcherInner<Req, Resp, E> {
    limits: DispatchLimits,
    slots: Box<[SlabSlot<Req, Resp, E>]>,
    free_head: Option<NonZeroU32>,
    used_slots: usize,
    sq_head: Option<NonZeroU32>,
    sq_tail: Option<NonZeroU32>,
    queued_items: usize,
    queued_bytes: usize,
    /// 当前已被各活跃 worker 拉取但尚未交付的全局在途请求总数。
    in_flight_items: usize,
    /// 刚完成交付并已唤醒等待协程、尚未被调用方取走的回复槽总数。
    woken_ready_items: usize,
    spawned_workers: usize,
    active_workers: usize,
}

impl<Req, Resp, E> fmt::Debug for DispatcherInner<Req, Resp, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatcherInner")
            .field("queued_items", &self.queued_items)
            .field("queued_bytes", &self.queued_bytes)
            .field("used_slots", &self.used_slots)
            .field("spawned_workers", &self.spawned_workers)
            .field("active_workers", &self.active_workers)
            .finish()
    }
}

impl<Req, Resp, E> DispatcherInner<Req, Resp, E> {
    fn new(limits: DispatchLimits) -> Result<Self, Error> {
        limits.validate()?;
        let cap = limits.max_reply_slots.get();
        let mut slots = Vec::new();
        slots.try_reserve_exact(cap)?;
        for idx in 0..cap {
            let next_free = if idx + 1 < cap {
                encode_slot(idx + 1)
            } else {
                None
            };
            slots.push(SlabSlot {
                generation: 1,
                waker: None,
                state: SlotState::Free { next_free },
            });
        }
        Ok(Self {
            limits,
            slots: slots.into_boxed_slice(),
            free_head: encode_slot(0),
            used_slots: 0,
            sq_head: None,
            sq_tail: None,
            queued_items: 0,
            queued_bytes: 0,
            in_flight_items: 0,
            woken_ready_items: 0,
            spawned_workers: 0,
            active_workers: 0,
        })
    }

    #[inline]
    fn occupancy(&self) -> DispatchOccupancy {
        DispatchOccupancy {
            queued_items: self.queued_items,
            queued_bytes: self.queued_bytes,
            used_reply_slots: self.used_slots,
            max_reply_slots: self.slots.len(),
            spawned_workers: self.spawned_workers,
            active_workers: self.active_workers,
        }
    }

    /// O(1) 将新请求压入 Slab 与侵入式链表尾。失败时原样退回请求，确保不在借用内析构。
    #[inline]
    fn enqueue(
        &mut self,
        req: Req,
        bytes: usize,
        queued_mirror: &Cell<usize>,
    ) -> EnqueueOutcome<Req> {
        if self.queued_items >= self.limits.queue.max_items {
            return Err(Rejected {
                reason: RejectReason::QueueFull,
                item: req,
            });
        }
        if self
            .queued_bytes
            .checked_add(bytes)
            .is_none_or(|b| b > self.limits.queue.max_bytes)
        {
            return Err(Rejected {
                reason: RejectReason::BytesExceeded,
                item: req,
            });
        }
        let Some(handle) = self.free_head else {
            return Err(Rejected {
                reason: RejectReason::CompletionBackpressure,
                item: req,
            });
        };

        let idx = decode_slot(handle);
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(Rejected {
                reason: RejectReason::CompletionBackpressure,
                item: req,
            });
        };
        let SlotState::Free { next_free } = slot.state else {
            return Err(Rejected {
                reason: RejectReason::CompletionBackpressure,
                item: req,
            });
        };
        let generation = slot.generation;
        self.free_head = next_free;
        self.used_slots = self.used_slots.saturating_add(1);

        let prev_tail = self.sq_tail;
        slot.state = SlotState::Queued {
            prev: prev_tail,
            next: None,
            bytes,
            req,
        };

        if let Some(tail_h) = prev_tail {
            if let Some(tail_slot) = self.slots.get_mut(decode_slot(tail_h))
                && let SlotState::Queued { next, .. } = &mut tail_slot.state
            {
                *next = Some(handle);
            }
        } else {
            self.sq_head = Some(handle);
        }
        self.sq_tail = Some(handle);
        self.queued_items = self.queued_items.saturating_add(1);
        queued_mirror.set(self.queued_items);
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);

        let idx_u32 = u32::try_from(idx).unwrap_or(0);
        Ok((idx_u32, generation))
    }

    /// O(1) 从侵入式链表头弹出单条排队请求并转为 `InFlight`（原地保留 `waker` 与 `generation`，零冗余移动）。
    #[inline]
    fn pop_one_queued(&mut self, queued_mirror: &Cell<usize>) -> Option<(Req, u32, u32)> {
        let head_h = self.sq_head?;
        let idx = decode_slot(head_h);
        let slot = self.slots.get_mut(idx)?;
        if !matches!(slot.state, SlotState::Queued { .. }) {
            return None;
        }
        let generation = slot.generation;
        let body = std::mem::replace(&mut slot.state, SlotState::InFlight);
        if let SlotState::Queued {
            req, bytes, next, ..
        } = body
        {
            self.sq_head = next;
            if let Some(next_h) = next {
                if let Some(next_slot) = self.slots.get_mut(decode_slot(next_h))
                    && let SlotState::Queued { prev, .. } = &mut next_slot.state
                {
                    *prev = None;
                }
            } else {
                self.sq_tail = None;
            }
            self.queued_items = self.queued_items.saturating_sub(1);
            queued_mirror.set(self.queued_items);
            self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
            self.in_flight_items = self.in_flight_items.saturating_add(1);
            Some((req, u32::try_from(idx).unwrap_or(0), generation))
        } else {
            None
        }
    }

    /// 立即交付单个槽位结果并返回 `(待唤醒 Waker, 延后到借用外析构的已取消响应)`（单次写入，零 `mem::replace`）。
    #[inline]
    fn deliver_slot(
        &mut self,
        slot_idx: u32,
        generation: u32,
        result: SlotReply<Resp, E>,
    ) -> DeliverOutcome<Resp, E> {
        let Ok(idx) = usize::try_from(slot_idx) else {
            return (None, Some(result));
        };
        let Some(slot) = self.slots.get_mut(idx) else {
            return (None, Some(result));
        };
        if slot.generation != generation {
            return (None, Some(result));
        }
        match slot.state {
            SlotState::InFlight => {
                self.in_flight_items = self.in_flight_items.saturating_sub(1);
                let w = slot.waker.take();
                slot.state = if w.is_some() {
                    self.woken_ready_items = self.woken_ready_items.saturating_add(1);
                    SlotState::ReadyWoken(result)
                } else {
                    SlotState::Ready(result)
                };
                (w, None)
            }
            SlotState::InFlightCancelled => {
                self.in_flight_items = self.in_flight_items.saturating_sub(1);
                slot.generation = next_generation(generation);
                slot.state = SlotState::Free {
                    next_free: self.free_head,
                };
                self.free_head = encode_slot(idx);
                self.used_slots = self.used_slots.saturating_sub(1);
                (None, Some(result))
            }
            _ => (None, Some(result)),
        }
    }

    /// O(1) 撤回任意位置（含队列中段）已取消的调用方槽位。
    /// 返回需要延后到释放 `RefCell` 借用后再析构的载荷与 Waker，防止重入借用冲突。
    #[inline]
    fn cancel_slot(
        &mut self,
        slot_idx: u32,
        generation: u32,
        queued_mirror: &Cell<usize>,
    ) -> CancelledItems<Req, Resp, E> {
        let Ok(idx) = usize::try_from(slot_idx) else {
            return (None, None, None);
        };
        let Some(slot) = self.slots.get_mut(idx) else {
            return (None, None, None);
        };
        if slot.generation != generation {
            return (None, None, None);
        }
        match slot.state {
            SlotState::InFlight => {
                slot.state = SlotState::InFlightCancelled;
                (None, None, slot.waker.take())
            }
            SlotState::Queued { .. } => {
                let waker = slot.waker.take();
                slot.generation = next_generation(generation);
                let body = std::mem::replace(
                    &mut slot.state,
                    SlotState::Free {
                        next_free: self.free_head,
                    },
                );
                self.free_head = encode_slot(idx);
                self.used_slots = self.used_slots.saturating_sub(1);
                if let SlotState::Queued {
                    req,
                    bytes,
                    prev,
                    next,
                } = body
                {
                    if let Some(prev_h) = prev {
                        if let Some(prev_slot) = self.slots.get_mut(decode_slot(prev_h))
                            && let SlotState::Queued { next: p_next, .. } = &mut prev_slot.state
                        {
                            *p_next = next;
                        }
                    } else {
                        self.sq_head = next;
                    }
                    if let Some(next_h) = next {
                        if let Some(next_slot) = self.slots.get_mut(decode_slot(next_h))
                            && let SlotState::Queued { prev: n_prev, .. } = &mut next_slot.state
                        {
                            *n_prev = prev;
                        }
                    } else {
                        self.sq_tail = prev;
                    }
                    self.queued_items = self.queued_items.saturating_sub(1);
                    queued_mirror.set(self.queued_items);
                    self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
                    (Some(req), None, waker)
                } else {
                    (None, None, waker)
                }
            }
            SlotState::Ready(_) | SlotState::ReadyWoken(_) => {
                slot.generation = next_generation(generation);
                let body = std::mem::replace(
                    &mut slot.state,
                    SlotState::Free {
                        next_free: self.free_head,
                    },
                );
                self.free_head = encode_slot(idx);
                self.used_slots = self.used_slots.saturating_sub(1);
                match body {
                    SlotState::Ready(result) => (None, Some(result), None),
                    SlotState::ReadyWoken(result) => {
                        self.woken_ready_items = self.woken_ready_items.saturating_sub(1);
                        (None, Some(result), None)
                    }
                    _ => (None, None, None),
                }
            }
            SlotState::Free { .. } | SlotState::InFlightCancelled => (None, None, None),
        }
    }

    #[inline]
    fn poll_slot(
        &mut self,
        slot_idx: u32,
        generation: u32,
        waker: &Waker,
        replacement: &mut Option<Waker>,
    ) -> ReplyPoll<Resp, E> {
        let Ok(idx) = usize::try_from(slot_idx) else {
            return ReplyPoll::Ready(Err(DispatchError::MissingReply));
        };
        let Some(slot) = self.slots.get_mut(idx) else {
            return ReplyPoll::Ready(Err(DispatchError::MissingReply));
        };
        if slot.generation != generation {
            return ReplyPoll::Ready(Err(DispatchError::MissingReply));
        }
        match slot.state {
            SlotState::Ready(_) | SlotState::ReadyWoken(_) => {
                slot.generation = next_generation(generation);
                let body = std::mem::replace(
                    &mut slot.state,
                    SlotState::Free {
                        next_free: self.free_head,
                    },
                );
                self.free_head = encode_slot(idx);
                self.used_slots = self.used_slots.saturating_sub(1);
                match body {
                    SlotState::Ready(result) => ReplyPoll::Ready(result),
                    SlotState::ReadyWoken(result) => {
                        self.woken_ready_items = self.woken_ready_items.saturating_sub(1);
                        ReplyPoll::Ready(result)
                    }
                    _ => ReplyPoll::Ready(Err(DispatchError::MissingReply)),
                }
            }
            SlotState::Queued { .. } | SlotState::InFlight => {
                if slot
                    .waker
                    .as_ref()
                    .is_none_or(|saved| !saved.will_wake(waker))
                {
                    if replacement.is_none() {
                        return ReplyPoll::CloneWaker;
                    }
                    std::mem::swap(&mut slot.waker, replacement);
                }
                ReplyPoll::Pending
            }
            SlotState::Free { .. } | SlotState::InFlightCancelled => {
                ReplyPoll::Ready(Err(DispatchError::MissingReply))
            }
        }
    }
}

enum ReplyPoll<Resp, E> {
    Ready(SlotReply<Resp, E>),
    Pending,
    CloneWaker,
}

/// 面向单线程 Compio worker 的公平持续流式批派发器。
pub struct BatchDispatcher<T, S, P, O>
where
    T: WireTransport,
    S: 'static,
    P: LocalPoolBackend<T, S>,
    O: BatchOperation<T, S>,
{
    pool: P,
    operation: O,
    shared: SharedState<O::Request, O::Response, O::Error>,
    _marker: std::marker::PhantomData<fn() -> (T, S)>,
}

impl<T, S, P, O> Clone for BatchDispatcher<T, S, P, O>
where
    T: WireTransport,
    S: 'static,
    P: LocalPoolBackend<T, S>,
    O: BatchOperation<T, S>,
{
    fn clone(&self) -> Self {
        let pool = self.pool.clone();
        let operation = self.operation.clone();
        self.shared
            .handles
            .set(self.shared.handles.get().saturating_add(1));
        Self {
            pool,
            operation,
            shared: Rc::clone(&self.shared),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<T, S, P, O> Drop for BatchDispatcher<T, S, P, O>
where
    T: WireTransport,
    S: 'static,
    P: LocalPoolBackend<T, S>,
    O: BatchOperation<T, S>,
{
    fn drop(&mut self) {
        let remaining = self.shared.handles.get().saturating_sub(1);
        self.shared.handles.set(remaining);
        if remaining == 0 {
            self.shared.close();
        }
    }
}

impl<T, S, P, O> fmt::Debug for BatchDispatcher<T, S, P, O>
where
    T: WireTransport,
    S: 'static,
    P: LocalPoolBackend<T, S>,
    O: BatchOperation<T, S>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchDispatcher")
            .field("pool", &self.pool)
            .field("operation", &self.operation)
            .field("occupancy", &self.occupancy())
            .finish()
    }
}

impl<T, S, P, O> BatchDispatcher<T, S, P, O>
where
    T: WireTransport,
    S: 'static,
    P: LocalPoolBackend<T, S>,
    O: BatchOperation<T, S>,
{
    /// 构造批式派发器并在构造期一次性预留定长侵入式回复槽表与 worker 休眠槽表。
    pub fn try_new(pool: P, operation: O, limits: DispatchLimits) -> Result<Self, Error> {
        let owner = IoOwner::current_bound()?;
        pool.check_owner()?;
        let inner = DispatcherInner::new(limits)?;
        let worker_cap = limits
            .max_workers
            .min(limits.max_reply_slots)
            .get()
            .min(pool.capacity());
        if worker_cap == 0 {
            return Err(Error::InvalidInput(
                "BatchDispatcher requires pool capacity >= 1",
            ));
        }
        let mut idle_workers = Vec::new();
        idle_workers.try_reserve_exact(worker_cap)?;
        for worker_id in 0..worker_cap {
            idle_workers.push(WorkerWaiter {
                parked_at: Cell::new(None),
                stack_id: Cell::new(worker_id),
                waker: RefCell::new(None),
            });
        }
        Ok(Self {
            pool,
            operation,
            shared: Rc::new(DispatcherShared {
                owner,
                inner: RefCell::new(inner),
                idle_workers: idle_workers.into_boxed_slice(),
                idle_unnotified: Cell::new(0),
                lease_waiters: Cell::new(0),
                handles: Cell::new(1),
                queued_items: Cell::new(0),
                ready_conns_hint: Cell::new(0),
                closed: Cell::new(false),
            }),
            _marker: std::marker::PhantomData,
        })
    }

    /// 返回当前排队、回复槽与 worker 占用统计。
    #[inline]
    pub fn occupancy(&self) -> DispatchOccupancy {
        self.shared.inner.borrow().occupancy()
    }

    /// 同步尝试接纳请求。成功时立即入队，必要时在所属 worker 唤醒或启动派发任务。
    /// 拒绝时将原请求与原因交还调用方；成功返回的 [`ReplyFuture`] 只用于等待该次答复。
    #[inline]
    pub fn try_submit(
        &self,
        request: O::Request,
    ) -> SubmitResult<O::Request, O::Response, O::Error> {
        if self.shared.owner.check().is_err() {
            return Err(Rejected {
                reason: RejectReason::WrongRuntime,
                item: request,
            });
        }
        if self.shared.closed.get() {
            return Err(Rejected {
                reason: RejectReason::Closed,
                item: request,
            });
        }
        let bytes = self.operation.request_bytes(&request);
        if self.shared.closed.get() {
            return Err(Rejected {
                reason: RejectReason::Closed,
                item: request,
            });
        }
        let (slot_idx, generation, need_wake, spawn_slot, refresh_hint) = {
            let mut inner = self.shared.inner.borrow_mut();
            let (slot_idx, generation) =
                inner.enqueue(request, bytes, &self.shared.queued_items)?;
            let need_wake = self.shared.idle_unnotified.get() > 0;
            let spawn_slot = if !need_wake
                && let Some(free) = self.shared.idle_workers.get(inner.spawned_workers)
            {
                inner.spawned_workers = inner.spawned_workers.saturating_add(1);
                Some(free.stack_id.get())
            } else {
                None
            };
            let worker_cap = self.shared.idle_workers.len();
            let refresh_hint = worker_cap > 1 && inner.active_workers < worker_cap;
            (slot_idx, generation, need_wake, spawn_slot, refresh_hint)
        };
        let reply = ReplyFuture {
            shared: Some(Rc::clone(&self.shared)),
            slot_idx,
            generation,
        };
        let reserved = spawn_slot.map(|id| {
            DropGuard::new((Rc::clone(&self.shared), id), |(shared, id)| {
                shared.retire_worker(id);
            })
        });
        // 自定义池可在占用查询期间关闭派发器；直接用 Cell 更新提示免除额外 inner 借用。
        if refresh_hint {
            self.shared
                .ready_conns_hint
                .set(self.pool.ready_connections());
            if self.shared.closed.get() {
                return Ok(reply);
            }
        }
        if need_wake {
            self.shared.wake_one_idle_worker();
        } else if let Some(reserved) = reserved {
            let pool = self.pool.clone();
            let op = self.operation.clone();
            compio::runtime::spawn(
                async move { run_worker(pool, op, &reserved.0, reserved.1).await },
            )
            .detach();
        }
        Ok(reply)
    }

    /// 校验归属 runtime 后关闭派发器并唤醒等待者。最后一个派发器句柄析构时也会执行关闭。
    /// 已交给业务操作的请求仍可完成，排队请求返回 [`DispatchError::Closed`]。
    pub fn close(&self) -> Result<(), Error> {
        self.shared.owner.check()?;
        self.shared.close();
        Ok(())
    }
}

/// 同步接纳结果。成功值是等待答复的句柄，失败值包含可重试的原请求。
pub type SubmitResult<Req, Resp, E = Error> = Result<ReplyFuture<Req, Resp, E>, Rejected<Req>>;

/// 已接纳请求的答复句柄。丢弃时撤回仍在队列中的请求；
/// 已经交给业务操作的请求可继续执行，其结果由派发器回收。
pub struct ReplyFuture<Req, Resp, E> {
    shared: Option<SharedState<Req, Resp, E>>,
    slot_idx: u32,
    generation: u32,
}

impl<Req, Resp, E> fmt::Debug for ReplyFuture<Req, Resp, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplyFuture").finish_non_exhaustive()
    }
}

impl<Req, Resp, E> Future for ReplyFuture<Req, Resp, E> {
    type Output = Result<Resp, DispatchError<E>>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let Some(shared) = &this.shared else {
            return Poll::Ready(Err(DispatchError::MissingReply));
        };
        let raw_gen = this.generation & GENERATION_MASK;
        if shared.owner.check().is_err() {
            shared.cancel(this.slot_idx, raw_gen);
            this.shared = None;
            return Poll::Ready(Err(DispatchError::WrongRuntime));
        }
        // 首次轮询（未标记已登记且派发器未关闭）预先在借用外克隆一次 Waker，
        // 单次 borrow_mut + poll_slot 即完成登记，避免首轮两次 RefCell 借用；
        // 唤醒后再次轮询（armed == true）直接单次借用取回结果，零 Waker 克隆。
        let armed = (this.generation & WAKER_ARMED_BIT) != 0;
        let mut replacement = if armed || shared.closed.get() {
            None
        } else {
            Some(cx.waker().clone())
        };
        loop {
            let outcome = shared.inner.borrow_mut().poll_slot(
                this.slot_idx,
                raw_gen,
                cx.waker(),
                &mut replacement,
            );
            match outcome {
                ReplyPoll::CloneWaker => replacement = Some(cx.waker().clone()),
                ReplyPoll::Pending => {
                    this.generation = raw_gen | WAKER_ARMED_BIT;
                    drop(replacement);
                    return Poll::Pending;
                }
                ReplyPoll::Ready(result) => {
                    this.shared = None;
                    drop(replacement);
                    return Poll::Ready(result);
                }
            }
        }
    }
}

impl<Req, Resp, E> Drop for ReplyFuture<Req, Resp, E> {
    #[inline]
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            shared.cancel(self.slot_idx, self.generation & GENERATION_MASK);
        }
    }
}

/// 单个常驻连接 worker 协程：保持租约以持续滑动窗口消化队列，队列空后才释放连接并保留休眠 Waker。
async fn run_worker<T, S, P, O>(
    pool: P,
    operation: O,
    shared: &SharedState<O::Request, O::Response, O::Error>,
    worker_slot: usize,
) where
    T: WireTransport,
    S: 'static,
    P: LocalPoolBackend<T, S>,
    O: BatchOperation<T, S>,
{
    let worker_cap = shared.idle_workers.len();
    let limits = shared.inner.borrow().limits;
    // 每个在途成员都持有一个全局回复槽，超出回复槽总数的映射表永远无法使用。
    let max_batch_size = limits.max_batch_size.min(limits.max_reply_slots);
    let ring_cap = max_batch_size.get().next_power_of_two();
    let mut in_flight_slots: InFlightSlots = Box::default();
    // 连接仅在业务操作确认洁净后才显式归还。操作被取消或展开时也通知自定义池隔离连接。
    let quarantine_on_drop = |lease: P::Lease| lease.release(SessionHygiene::Quarantine);
    let mut held_lease: Option<DropGuard<P::Lease, _>> = None;
    let mut consecutive_quarantines = 0_usize;
    let mut consecutive_zero_pulls = 0_usize;
    let max_quarantines = pool.capacity().max(1);

    loop {
        let active = held_lease
            .as_ref()
            .and_then(|_| shared.begin_batch(worker_cap));
        let refresh_hint = if let Some(refresh) = active {
            refresh
        } else {
            if let Some(lease) = held_lease.take() {
                DropGuard::dismiss(lease).release(SessionHygiene::Verified);
            }
            let has_work = shared.queued_items.get() > 0;
            let closed = shared.closed.get();
            if !has_work {
                if closed {
                    break;
                }
                // 等待新任务唤醒（驻留期间重复轮询复核 will_wake 免克隆；醒来后取出释放以防重入，并直接向下获取租约）。
                let should_exit = poll_fn(|cx| {
                    let queued = shared.queued_items.get() > 0;
                    let is_closed = shared.closed.get();
                    if queued || is_closed {
                        let exit = !queued && is_closed;
                        shared.unpark(worker_slot);
                        if let Some(slot) = shared.idle_workers.get(worker_slot) {
                            let previous = slot.waker.borrow_mut().take();
                            drop(previous);
                        }
                        return Poll::Ready(exit);
                    }
                    shared.park(worker_slot, cx.waker());
                    Poll::Pending
                })
                .await;
                if should_exit {
                    break;
                }
            }

            // 确保持有连接租约：优先非阻塞 try_acquire 快路径，池满时先清零过期提示再挂起等待。
            match pool.try_acquire() {
                Ok(Some(lease)) => held_lease = Some(DropGuard::new(lease, quarantine_on_drop)),
                Ok(None) => {
                    shared.ready_conns_hint.set(0);
                    let mut acquire = std::pin::pin!(pool.acquire());
                    shared
                        .lease_waiters
                        .set(shared.lease_waiters.get().saturating_add(1));
                    let waiting = DropGuard::new(shared, |state| {
                        state
                            .lease_waiters
                            .set(state.lease_waiters.get().saturating_sub(1));
                        if let Some(slot) = state.idle_workers.get(worker_slot) {
                            let previous = slot.waker.borrow_mut().take();
                            drop(previous);
                        }
                    });
                    let result = poll_fn(|cx| {
                        if shared.closed.get() || shared.queued_items.get() == 0 {
                            return Poll::Ready(None);
                        }
                        if let Poll::Ready(result) = acquire.as_mut().poll(cx) {
                            return Poll::Ready(Some(result));
                        }
                        if let Some(slot) = shared.idle_workers.get(worker_slot) {
                            let needs_replace = slot
                                .waker
                                .borrow()
                                .as_ref()
                                .is_none_or(|w| !w.will_wake(cx.waker()));
                            if needs_replace {
                                let cloned = cx.waker().clone();
                                let previous = slot.waker.borrow_mut().replace(cloned);
                                drop(previous);
                            }
                        }
                        // 外部池的 poll 可能已关闭派发器或撤回最后的请求，此时没有后续唤醒。
                        if shared.closed.get() || shared.queued_items.get() == 0 {
                            Poll::Ready(None)
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    drop(waiting);
                    match result {
                        Some(Ok(lease)) => {
                            held_lease = Some(DropGuard::new(lease, quarantine_on_drop));
                        }
                        Some(Err(_)) => break,
                        None => continue,
                    }
                }
                Err(_) => break,
            }

            let Some(refresh) = shared.begin_batch(worker_cap) else {
                continue;
            };
            refresh
        };

        let active_guard = DropGuard::new(shared, |sh| {
            let mut guard = sh.inner.borrow_mut();
            guard.active_workers = guard.active_workers.saturating_sub(1);
        });

        if refresh_hint && !shared.update_ready_hint(pool.ready_connections()) {
            continue;
        }

        if in_flight_slots.is_empty() {
            // 等到实际得到连接且确有待处理请求才准备在途表；空池上的等待只占等待槽。
            let mut slots = Vec::new();
            if slots.try_reserve_exact(ring_cap).is_err() {
                break;
            }
            slots.resize_with(ring_cap, || Cell::new((0_u32, 0_u32)));
            in_flight_slots = slots.into_boxed_slice();
        }

        let deliverer = BatchDeliverer {
            shared: Rc::clone(shared),
            max_batch_size,
            in_flight_slots: std::mem::take(&mut in_flight_slots),
            pulled_count: Cell::new(0),
            delivered_head: Cell::new(0),
            in_flight_count: Cell::new(0),
        };

        let hygiene = if let Some(lease) = held_lease.as_mut() {
            let (conn, state) = lease.connection_and_state();
            let reported = operation.execute_batch(conn, state, &deliverer).await;
            // 租约可连续服务下一批；此处和回池时都必须确认协议已经空闲。
            if reported == SessionHygiene::Verified
                && conn.reuse_state() != ReuseState::ProtocolIdle
            {
                SessionHygiene::Quarantine
            } else {
                reported
            }
        } else {
            SessionHygiene::Quarantine
        };

        let (recycled_slots, pulled) = deliverer.finish_and_recycle();
        in_flight_slots = recycled_slots;
        drop(active_guard);

        if hygiene != SessionHygiene::Verified
            && let Some(lease) = held_lease.take()
        {
            DropGuard::dismiss(lease).release(SessionHygiene::Quarantine);
        }

        if pulled > 0 {
            consecutive_quarantines = 0;
            consecutive_zero_pulls = 0;
        } else if hygiene == SessionHygiene::Verified {
            // 若队列在并发竞争中已被其余 worker 消化为空则回顶部休眠；仅当队列仍有积压且连续未拉取时才防御性退出。
            let still_queued = shared.queued_items.get() > 0;
            if !still_queued {
                consecutive_zero_pulls = 0;
            } else {
                consecutive_zero_pulls = consecutive_zero_pulls.saturating_add(1);
                if consecutive_zero_pulls > 1 {
                    break;
                }
            }
        } else {
            // 隔离坏连接后继续尝试租借其余健康连接消化队列，上限按池总容量设定以允许穿透全部坏连接。
            consecutive_quarantines = consecutive_quarantines.saturating_add(1);
            if consecutive_quarantines > max_quarantines {
                break;
            }
        }
    }

    if let Some(lease) = held_lease.take() {
        DropGuard::dismiss(lease).release(SessionHygiene::Verified);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::unwrap_used,
        reason = "断言容量充足时两个请求依次入队并匹配回复槽"
    )]
    fn exhausted_member_numbers_leave_next_request_queued() {
        let one = NonZeroUsize::MIN;
        let two = NonZeroUsize::new(2).unwrap();
        let limits = DispatchLimits::pipelined(one, one, two, two).unwrap();
        let mut inner = DispatcherInner::<u32, u32, Error>::new(limits).unwrap();
        let queued = Cell::new(0);
        let (slot, generation) = inner.enqueue(1, 1, &queued).unwrap();
        inner.enqueue(2, 1, &queued).unwrap();
        let shared = Rc::new(DispatcherShared {
            owner: IoOwner::Unbound,
            inner: RefCell::new(inner),
            idle_workers: Box::default(),
            idle_unnotified: Cell::new(0),
            lease_waiters: Cell::new(0),
            handles: Cell::new(1),
            queued_items: queued,
            ready_conns_hint: Cell::new(0),
            closed: Cell::new(false),
        });
        let deliverer = BatchDeliverer {
            shared: Rc::clone(&shared),
            max_batch_size: one,
            in_flight_slots: Box::new([Cell::new((0, 0)); 1]),
            pulled_count: Cell::new(usize::MAX - 1),
            delivered_head: Cell::new(usize::MAX - 1),
            in_flight_count: Cell::new(0),
        };
        assert_eq!(deliverer.try_pull(), Some(1));
        assert!(!deliverer.deliver(usize::MAX, Ok(0)));
        assert!(deliverer.deliver(usize::MAX - 1, Ok(9)));
        assert!(!deliverer.deliver(usize::MAX - 1, Ok(0)));
        assert_eq!(deliverer.try_pull(), None);
        assert_eq!(deliverer.finish_and_recycle().1, usize::MAX);
        assert_eq!(shared.inner.borrow().queued_items, 1);
        assert!(matches!(
            shared
                .inner
                .borrow_mut()
                .poll_slot(slot, generation, Waker::noop(), &mut None),
            ReplyPoll::Ready(Ok(9))
        ));
    }

    #[test]
    #[expect(
        clippy::unwrap_used,
        reason = "测试需要已初始化的 runtime 与有效的固定容量夹具"
    )]
    fn parked_indices_survive_middle_removal_and_slot_recycling() {
        let runtime = compio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let cap = NonZeroUsize::new(4).unwrap();
            let limits = DispatchLimits::pipelined(cap, NonZeroUsize::MIN, cap, cap).unwrap();
            let shared = DispatcherShared::<u32, u32, Error> {
                owner: IoOwner::current_bound().unwrap(),
                inner: RefCell::new(DispatcherInner::new(limits).unwrap()),
                idle_workers: (0..4)
                    .map(|idx| WorkerWaiter {
                        parked_at: Cell::new(None),
                        stack_id: Cell::new(idx),
                        waker: RefCell::new(None),
                    })
                    .collect(),
                idle_unnotified: Cell::new(0),
                lease_waiters: Cell::new(0),
                handles: Cell::new(1),
                queued_items: Cell::new(0),
                ready_conns_hint: Cell::new(0),
                closed: Cell::new(false),
            };
            shared.inner.borrow_mut().spawned_workers = 4;
            for id in [1, 0, 2, 3] {
                shared.park(id, Waker::noop());
            }
            shared.unpark(0);
            shared.park(1, Waker::noop());
            assert_eq!(shared.idle_unnotified.get(), 3);
            shared.wake_one_idle_worker();
            assert!(
                shared
                    .idle_workers
                    .get(2)
                    .is_some_and(|w| w.parked_at.get().is_none())
            );
            shared.retire_worker(1);
            assert_eq!(shared.inner.borrow().spawned_workers, 3);
            assert!(
                shared
                    .idle_workers
                    .get(3)
                    .is_some_and(|entry| entry.stack_id.get() == 1)
            );
            shared.wake_one_idle_worker();
            assert_eq!(shared.idle_unnotified.get(), 0);
            assert!(
                shared
                    .idle_workers
                    .iter()
                    .all(|w| w.parked_at.get().is_none())
            );
        });
    }

    #[test]
    #[expect(clippy::unwrap_used, reason = "模拟连接与定容池在测试中必须成功建立")]
    fn worker_releases_custom_lease_with_checked_hygiene() {
        use crate::{
            service::{Lease, LocalPool, PoolEntry, PoolReuse},
            test_support::{
                MockPeer, complete_pg19_startup, msg_command_complete, msg_ready,
                read_frontend_msg, run_local,
            },
            transport::TcpTransport,
        };
        use std::io::Write;

        #[derive(Clone, Debug)]
        struct RecordingPool {
            pool: LocalPool<TcpTransport>,
            decision: Rc<Cell<Option<SessionHygiene>>>,
        }
        struct RecordingLease(Lease<TcpTransport>, Rc<Cell<Option<SessionHygiene>>>);
        impl PoolLease<TcpTransport, ()> for RecordingLease {
            fn connection_and_state(&mut self) -> (&mut Connection<TcpTransport>, &mut ()) {
                self.0.connection_and_state()
            }
            fn release(self, hygiene: SessionHygiene) {
                self.1.set(Some(hygiene));
                self.0.release(hygiene);
            }
        }
        impl LocalPoolBackend<TcpTransport, ()> for RecordingPool {
            type Lease = RecordingLease;
            fn capacity(&self) -> usize {
                self.pool.capacity()
            }
            fn ready_connections(&self) -> usize {
                self.pool.occupancy().ready
            }
            fn check_owner(&self) -> Result<(), Error> {
                self.pool.check_owner()
            }
            fn try_acquire(&self) -> Result<Option<Self::Lease>, Error> {
                Ok(self
                    .pool
                    .try_acquire()?
                    .map(|l| RecordingLease(l, self.decision.clone())))
            }
            async fn acquire(&self) -> Result<Self::Lease, Error> {
                Ok(RecordingLease(
                    self.pool.acquire().await?,
                    self.decision.clone(),
                ))
            }
        }

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum End {
            Verified,
            OpenTransaction,
            Omitted,
            Cancelled,
            FailedThenCancelled,
            Unwound,
        }
        impl BatchOperation<TcpTransport, ()> for End {
            type Request = ();
            type Response = ();
            type Error = Error;
            fn request_bytes(&self, _: &()) -> usize {
                0
            }
            async fn execute_batch(
                &self,
                connection: &mut Connection<TcpTransport>,
                _: &mut (),
                deliverer: &BatchDeliverer<(), (), Error>,
            ) -> SessionHygiene {
                assert!(deliverer.try_pull().is_some());
                match self {
                    Self::Verified => {}
                    Self::OpenTransaction => {
                        connection.simple_execute("BEGIN").await.unwrap();
                    }
                    Self::Omitted => return SessionHygiene::Verified,
                    Self::Cancelled => std::future::pending().await,
                    Self::FailedThenCancelled => {
                        deliverer.fail_remaining(|| Error::Broken);
                        assert!(!deliverer.deliver(0, Ok(())));
                        std::future::pending::<()>().await;
                    }
                    Self::Unwound => std::panic::resume_unwind(Box::new(())),
                }
                assert!(deliverer.deliver(0, Ok(())));
                SessionHygiene::Verified
            }
        }

        for end in [
            End::Verified,
            End::OpenTransaction,
            End::Omitted,
            End::Cancelled,
            End::FailedThenCancelled,
            End::Unwound,
        ] {
            if end == End::Unwound && !cfg!(panic = "unwind") {
                continue;
            }
            run_local(async {
                let peer = MockPeer::start(move |socket| {
                    complete_pg19_startup(socket)?;
                    if end == End::OpenTransaction {
                        assert_eq!(read_frontend_msg(socket)?.0, b'Q');
                        socket.write_all(
                            &[msg_command_complete("BEGIN"), msg_ready(b'T')].concat(),
                        )?;
                    }
                    drop(read_frontend_msg(socket));
                    Ok(())
                });
                let one = NonZeroUsize::MIN;
                let pool = RecordingPool {
                    pool: LocalPool::try_new(one, 0, PoolReuse::IdleOnly).unwrap(),
                    decision: Rc::new(Cell::new(None)),
                };
                pool.pool
                    .install(PoolEntry::new(
                        Connection::connect_tcp(peer.config()).await.unwrap(),
                        (),
                    ))
                    .unwrap();
                let limits = DispatchLimits::pipelined(one, one, one, one).unwrap();
                let dispatcher = BatchDispatcher::try_new(pool.clone(), end, limits).unwrap();
                let (slot, generation) = dispatcher
                    .shared
                    .inner
                    .borrow_mut()
                    .enqueue((), 0, &dispatcher.shared.queued_items)
                    .unwrap();
                let mut worker = Box::pin(run_worker(pool.clone(), end, &dispatcher.shared, 0));
                match end {
                    End::Unwound => {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            worker
                                .as_mut()
                                .poll(&mut Context::from_waker(Waker::noop()))
                        }));
                        assert!(result.is_err());
                    }
                    End::Cancelled | End::FailedThenCancelled => {
                        assert!(
                            worker
                                .as_mut()
                                .poll(&mut Context::from_waker(Waker::noop()))
                                .is_pending()
                        );
                        assert_eq!(pool.pool.occupancy().leased, 1);
                    }
                    End::Verified | End::OpenTransaction | End::Omitted => {
                        poll_fn(|cx| {
                            assert!(worker.as_mut().poll(cx).is_pending());
                            if pool.decision.get().is_some() {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        })
                        .await;
                    }
                }
                drop(worker);
                let reply = dispatcher.shared.inner.borrow_mut().poll_slot(
                    slot,
                    generation,
                    Waker::noop(),
                    &mut None,
                );
                match end {
                    End::Verified | End::OpenTransaction => {
                        assert!(matches!(reply, ReplyPoll::Ready(Ok(()))));
                    }
                    End::FailedThenCancelled => assert!(matches!(
                        reply,
                        ReplyPoll::Ready(Err(DispatchError::Operation(Error::Broken)))
                    )),
                    _ => assert!(matches!(
                        reply,
                        ReplyPoll::Ready(Err(DispatchError::MissingReply))
                    )),
                }
                let verified = matches!(end, End::Verified | End::Omitted);
                assert_eq!(
                    pool.decision.get(),
                    Some(if verified {
                        SessionHygiene::Verified
                    } else {
                        SessionHygiene::Quarantine
                    })
                );
                assert_eq!(pool.pool.occupancy().quarantined, usize::from(!verified));
                dispatcher.close().unwrap();
                pool.pool.close().await.unwrap();
                peer.join();
            });
        }
    }

    #[test]
    fn slab_slot_and_reply_future_layout_contracts() {
        assert!(size_of::<SlabSlot<u64, u64, Error>>() <= 64);
        assert_eq!(
            size_of::<ReplyFuture<u64, u64, Error>>(),
            size_of::<usize>() + 2 * size_of::<u32>()
        );
    }

    #[test]
    #[expect(
        clippy::unwrap_used,
        reason = "断言多活跃 worker 均衡切分与在途/已唤醒回复计数精确归零"
    )]
    fn active_worker_fair_cap_tracks_inflight_and_woken_ready_exact() {
        let two = NonZeroUsize::new(2).unwrap();
        let eight = NonZeroUsize::new(8).unwrap();
        let limits = DispatchLimits::pipelined(two, eight, eight, eight).unwrap();
        let mut inner = DispatcherInner::<u32, u32, Error>::new(limits).unwrap();
        inner.active_workers = 2;

        let queued = Cell::new(0);
        let mut handles = Vec::new();
        for req in 0..6_u32 {
            let (slot, generation) = inner.enqueue(req, 1, &queued).unwrap();
            let mut waker = Some(Waker::noop().clone());
            assert!(matches!(
                inner.poll_slot(slot, generation, Waker::noop(), &mut waker),
                ReplyPoll::Pending
            ));
            handles.push((slot, generation));
        }

        let shared = Rc::new(DispatcherShared {
            owner: IoOwner::Unbound,
            inner: RefCell::new(inner),
            idle_workers: Box::default(),
            idle_unnotified: Cell::new(0),
            lease_waiters: Cell::new(0),
            handles: Cell::new(1),
            queued_items: queued,
            ready_conns_hint: Cell::new(0),
            closed: Cell::new(false),
        });
        let make_deliverer = || BatchDeliverer {
            shared: shared.clone(),
            max_batch_size: eight,
            in_flight_slots: vec![Cell::new((0, 0)); 8].into_boxed_slice(),
            pulled_count: Cell::new(0),
            delivered_head: Cell::new(0),
            in_flight_count: Cell::new(0),
        };
        let d0 = make_deliverer();
        let d1 = make_deliverer();

        // 2 个活跃 worker 均分 6 条请求：即使 idle_available == 0，先拉取的 worker 也会在 fair_cap = 3 处停手。
        assert_eq!(d0.try_pull(), Some(0));
        assert_eq!(d0.try_pull(), Some(1));
        assert_eq!(d0.try_pull(), Some(2));
        assert_eq!(d0.try_pull(), None);
        assert_eq!(d1.try_pull(), Some(3));
        assert_eq!(d1.try_pull(), Some(4));
        assert_eq!(d1.try_pull(), Some(5));
        assert_eq!(d1.try_pull(), None);
        assert_eq!(shared.inner.borrow().in_flight_items, 6);
        assert_eq!(shared.inner.borrow().woken_ready_items, 0);

        // d1 先交付 3 条已注册 waker 的请求（进入 woken_ready_items），d0 同步交付并续投 3 条新请求：
        // 总活跃需求仍为 6，d0 恢复后可一次性拉满 3 条而不致滞留。
        for i in 0..3 {
            assert!(d1.deliver(i, Ok(10 + u32::try_from(i).unwrap())));
            assert!(d0.deliver(i, Ok(u32::try_from(i).unwrap())));
        }
        assert_eq!(shared.inner.borrow().in_flight_items, 0);
        assert_eq!(shared.inner.borrow().woken_ready_items, 6);

        // 模拟前 3 个调用方取走结果并重新提交 3 条，同时后 3 个调用方仍在 runnable 队列等待取结果。
        let mut next_handles = Vec::new();
        for &(slot, generation) in handles.iter().take(3) {
            assert!(matches!(
                shared
                    .inner
                    .borrow_mut()
                    .poll_slot(slot, generation, Waker::noop(), &mut None),
                ReplyPoll::Ready(Ok(_))
            ));
            next_handles.push(
                shared
                    .inner
                    .borrow_mut()
                    .enqueue(100, 1, &shared.queued_items)
                    .unwrap(),
            );
        }
        assert_eq!(shared.inner.borrow().woken_ready_items, 3);
        assert_eq!(shared.inner.borrow().queued_items, 3);
        // total_demand = 0 + 3 + 3 = 6，fair_cap = 3，d0 可一次拉完自己的 3 条。
        assert_eq!(d0.try_pull(), Some(100));
        assert_eq!(d0.try_pull(), Some(100));
        assert_eq!(d0.try_pull(), Some(100));
        assert_eq!(d0.try_pull(), None);

        // 取消一个在途槽和一个已唤醒未取走槽，确认计数与释放严格对称归零。
        let &(c_inflight_slot, c_inflight_gen) = next_handles.first().unwrap();
        shared.cancel(c_inflight_slot, c_inflight_gen);
        assert_eq!(shared.inner.borrow().in_flight_items, 3);
        let &(c_ready_slot, c_ready_gen) = handles.get(3).unwrap();
        shared.cancel(c_ready_slot, c_ready_gen);
        assert_eq!(shared.inner.borrow().woken_ready_items, 2);

        drop(d0.finish_and_recycle());
        drop(d1.finish_and_recycle());
        for &(slot, generation) in handles.iter().skip(4) {
            drop(
                shared
                    .inner
                    .borrow_mut()
                    .poll_slot(slot, generation, Waker::noop(), &mut None),
            );
        }
        for &(slot, generation) in next_handles.iter().skip(1) {
            drop(
                shared
                    .inner
                    .borrow_mut()
                    .poll_slot(slot, generation, Waker::noop(), &mut None),
            );
        }
        let guard = shared.inner.borrow();
        assert_eq!(guard.in_flight_items, 0);
        assert_eq!(guard.woken_ready_items, 0);
        assert_eq!(guard.queued_items, 0);
        assert_eq!(guard.used_slots, 0);
    }

    #[test]
    #[expect(
        clippy::unwrap_used,
        reason = "单测校验未启动的 worker 上限不会误压低唯一活跃 worker 的公平配额"
    )]
    fn try_pull_ignores_unspawned_workers_when_computing_fair_cap() {
        let eight = NonZeroUsize::new(8).unwrap();
        let limits = DispatchLimits::pipelined(
            NonZeroUsize::new(4).unwrap(),
            eight,
            NonZeroUsize::new(16).unwrap(),
            NonZeroUsize::new(1024).unwrap(),
        )
        .unwrap();
        let mut inner: DispatcherInner<u32, u32, u32> = DispatcherInner::new(limits).unwrap();
        // 仅 1 个已启动活跃 worker，即使 ready_conns_hint == 3 也不得按未启动的 worker_cap=4 限流当前唯一活跃 worker。
        inner.spawned_workers = 1;
        inner.active_workers = 1;
        let queued = Cell::new(0);
        let _ = inner.enqueue(10, 1, &queued).unwrap();
        let _ = inner.enqueue(20, 1, &queued).unwrap();
        let shared = Rc::new(DispatcherShared {
            owner: IoOwner::Unbound,
            inner: RefCell::new(inner),
            idle_workers: Box::default(),
            idle_unnotified: Cell::new(0),
            lease_waiters: Cell::new(0),
            handles: Cell::new(1),
            queued_items: queued,
            ready_conns_hint: Cell::new(3),
            closed: Cell::new(false),
        });
        let deliverer = BatchDeliverer {
            shared,
            max_batch_size: eight,
            in_flight_slots: vec![Cell::new((0, 0)); 8].into_boxed_slice(),
            pulled_count: Cell::new(0),
            delivered_head: Cell::new(0),
            in_flight_count: Cell::new(0),
        };
        assert_eq!(deliverer.try_pull(), Some(10));
        assert_eq!(deliverer.try_pull(), Some(20));
        assert_eq!(deliverer.try_pull(), None);
        drop(deliverer.finish_and_recycle());
    }
}
