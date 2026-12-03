//! 面向事件循环网关的双环形（SQ/CQ）有界批处理队列，每个请求无需独立的 Future 或 Waker。
//!
//! 采用结构数组（SoA）提交环（SQ）与完成环（CQ）双环设计：
//! - SQ 请求环、关联标识环与 CQ 完成环按配置容量一次性预留，入队与出队开销均为 O(1)，请求槽紧凑排列无对齐填充浪费。
//! - 网关主循环通过 [`BatchRing::try_push`] / [`BatchRing::push_batch`] 同步批量压入 `(user_data, req)`，
//!   无需为每条请求创建 Rust `Future` 状态机或克隆 `Waker`。
//! - 提供两种零拷贝、零稳态分配驱动入口：
//!   1. [`BatchRing::drive_once`]：按单批上限通过 [`SqBatch`] 零拷贝原地借用 SQ（含跨越物理环尾的双段切片，无暂存搬移）
//!      并经具体类型 [`BatchRingCompleter`] 原地查表写回 CQ，随后由调用方经 [`BatchRing::try_pop`] /
//!      [`BatchRing::drain_completions`] 批量收割。
//!   2. [`BatchRing::drive_streaming`]：通过内部零 `RefCell` 的 [`PipelineVisitor`] 直接对接连接流水线，
//!      原地借用 SQ 请求槽且仅在 `Submitted` 发布时弹出请求载荷、保留在途关联标识于同一 FIFO 环内，每个成员完成后
//!      立即弹出关联标识触发交付回调，并通过 [`BatchRingSubmitter`] 当场补推新请求入 SQ，全程零动态分配。
//! - 接纳请求时为每个提交项预留一个完成名额，未收割结果占用的名额不能用于新请求。

use std::{
    collections::VecDeque, fmt, iter::FusedIterator, marker::PhantomData, mem::DropGuard,
    num::NonZeroUsize,
};

use crate::{
    Error,
    client::{
        Connection, PipelineControl, PipelineMemberEvent, PipelineOptions, PipelineStage,
        PipelineSupply, PipelineVisitor,
    },
    result::RowView,
    service::{RejectReason, Rejected},
    transport::WireTransport,
};

/// 双环提交与完成队列的容量上限。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchRingLimits {
    /// 提交环最多保存的待提交条目数。
    pub sq_capacity: NonZeroUsize,
    /// 完成环最多保存的条目数，须不小于提交环上限。
    pub cq_capacity: NonZeroUsize,
    /// 单次 [`BatchRing::drive_once`] 从 SQ 摘取并流水线提交的最大批量。
    pub max_batch_size: NonZeroUsize,
}

impl BatchRingLimits {
    /// 显式指定 SQ 容量、CQ 容量与单批上限并立即校验。
    pub fn new(
        sq_capacity: NonZeroUsize,
        cq_capacity: NonZeroUsize,
        max_batch_size: NonZeroUsize,
    ) -> Result<Self, Error> {
        let limits = Self {
            sq_capacity,
            cq_capacity,
            max_batch_size,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// 面向仅使用 [`BatchRing::drive_streaming`] 持续流式窗口驱动的配置构造器。
    ///
    /// 流式驱动的在途窗口由每次传入的 [`PipelineOptions::max_inflight`] 与 `cq_capacity` 共同界定，
    /// 此处将仅服务于 [`BatchRing::drive_once`] 的 `max_batch_size` 设为 `1`。
    pub fn streaming(sq_capacity: NonZeroUsize, cq_capacity: NonZeroUsize) -> Result<Self, Error> {
        Self::new(sq_capacity, cq_capacity, NonZeroUsize::MIN)
    }

    /// 常用高吞吐网关预设（SQ=256、CQ=512、单批上限=64）。
    #[must_use]
    pub const fn high_throughput() -> Self {
        const fn nz(value: usize) -> NonZeroUsize {
            match NonZeroUsize::new(value) {
                Some(n) => n,
                None => NonZeroUsize::MIN,
            }
        }
        Self {
            sq_capacity: nz(256),
            cq_capacity: nz(512),
            max_batch_size: nz(64),
        }
    }

    /// 校验双环容量配置。
    pub fn validate(&self) -> Result<(), Error> {
        let max_cap = self.cq_capacity.max(self.sq_capacity).get();
        // 关联标识环与完成环均须落在可寻址内存范围内。
        if std::alloc::Layout::array::<u64>(max_cap).is_err() {
            return Err(Error::Limit(
                "BatchRing capacity exceeds addressable memory",
            ));
        }
        if self.cq_capacity < self.sq_capacity {
            return Err(Error::InvalidInput(
                "BatchRing cq_capacity must be >= sq_capacity",
            ));
        }
        if self.max_batch_size > self.sq_capacity {
            return Err(Error::InvalidInput(
                "BatchRing max_batch_size must be <= sq_capacity",
            ));
        }
        Ok(())
    }
}

/// 提交环单条输入项（调用方使用 `user_data` 关联请求上下文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqEntry<Req> {
    /// 调用方不透明关联标识（例如网关连接号或请求流水号）。
    pub user_data: u64,
    /// 请求载荷。
    pub request: Req,
}

/// 完成环单条输出项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CqEntry<Resp, E = Error> {
    /// 对应提交项的 `user_data`。
    pub user_data: u64,
    /// 该请求的执行结果。
    pub result: Result<Resp, E>,
}

#[inline]
fn prefix_slices<'a, T>(first: &'a [T], second: &'a [T], len: usize) -> (&'a [T], &'a [T]) {
    if let Some(head) = first.get(..len) {
        (head, &[])
    } else {
        let rem = len.saturating_sub(first.len());
        (first, second.get(..rem).unwrap_or(second))
    }
}

#[inline]
fn prefix_mut_slices<'a, T>(
    first: &'a mut [T],
    second: &'a mut [T],
    len: usize,
) -> (&'a mut [T], &'a mut [T]) {
    let first_len = first.len();
    if first_len >= len {
        (first.get_mut(..len).unwrap_or(&mut []), &mut [])
    } else {
        let rem = (len - first_len).min(second.len());
        (first, second.get_mut(..rem).unwrap_or(&mut []))
    }
}

#[inline]
fn two_slice_u64(head: &[u64], tail: &[u64], index: usize) -> Option<u64> {
    if let Some(&value) = head.get(index) {
        Some(value)
    } else {
        index
            .checked_sub(head.len())
            .and_then(|tail_idx| tail.get(tail_idx).copied())
    }
}

/// 原地借用提交环单批条目的零拷贝双段视图（跨越物理环尾时无需搬移或重排）。
pub struct SqBatch<'a, Req> {
    ids_head: &'a [u64],
    ids_tail: &'a [u64],
    reqs_head: &'a mut [Req],
    reqs_tail: &'a mut [Req],
    len: usize,
}

impl<Req: fmt::Debug> fmt::Debug for SqBatch<'_, Req> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqBatch")
            .field("len", &self.len)
            .field("reqs_head", &self.reqs_head)
            .field("reqs_tail", &self.reqs_tail)
            .finish()
    }
}

impl<Req> SqBatch<'_, Req> {
    /// 当前批次内请求总数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// 当前批次是否为空。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 读取第 `index` 项的 `user_data` 关联标识。
    #[must_use]
    #[inline]
    pub fn user_data(&self, index: usize) -> Option<u64> {
        two_slice_u64(self.ids_head, self.ids_tail, index)
    }

    /// 借用第 `index` 项的请求载荷。
    #[must_use]
    #[inline]
    pub fn request(&self, index: usize) -> Option<&Req> {
        if let Some(req) = self.reqs_head.get(index) {
            Some(req)
        } else {
            index
                .checked_sub(self.reqs_head.len())
                .and_then(|tail_idx| self.reqs_tail.get(tail_idx))
        }
    }

    /// 可变借用第 `index` 项的请求载荷（例如使用 `std::mem::take` 零克隆移出所有权）。
    #[must_use]
    #[inline]
    pub fn request_mut(&mut self, index: usize) -> Option<&mut Req> {
        let head_len = self.reqs_head.len();
        if let Some(req) = self.reqs_head.get_mut(index) {
            Some(req)
        } else {
            index
                .checked_sub(head_len)
                .and_then(|tail_idx| self.reqs_tail.get_mut(tail_idx))
        }
    }

    /// 同时获取第 `index` 项的 `(user_data, &Req)`。
    #[must_use]
    #[inline]
    pub fn get(&self, index: usize) -> Option<(u64, &Req)> {
        Some((self.user_data(index)?, self.request(index)?))
    }

    /// 同时获取第 `index` 项的 `(user_data, &mut Req)`。
    #[must_use]
    #[inline]
    pub fn get_mut(&mut self, index: usize) -> Option<(u64, &mut Req)> {
        let id = self.user_data(index)?;
        let req = self.request_mut(index)?;
        Some((id, req))
    }

    /// 返回请求载荷的底层双段只读切片（未跨物理环尾时第二段为空）。
    #[must_use]
    #[inline]
    pub const fn as_slices(&self) -> (&[Req], &[Req]) {
        (self.reqs_head, self.reqs_tail)
    }

    /// 返回请求载荷的底层双段可变切片（未跨物理环尾时第二段为空）。
    #[must_use]
    #[inline]
    pub const fn as_mut_slices(&mut self) -> (&mut [Req], &mut [Req]) {
        (self.reqs_head, self.reqs_tail)
    }

    /// 按入队顺序迭代 `(user_data, &Req)`。
    #[must_use]
    #[inline]
    pub fn iter(&self) -> SqBatchIter<'_, Req> {
        SqBatchIter {
            ids: self.ids_head.iter().chain(self.ids_tail.iter()),
            reqs: self.reqs_head.iter().chain(self.reqs_tail.iter()),
            remaining: self.len,
        }
    }

    /// 按入队顺序可变迭代 `(user_data, &mut Req)`。
    #[must_use]
    #[inline]
    pub fn iter_mut(&mut self) -> SqBatchIterMut<'_, Req> {
        SqBatchIterMut {
            ids: self.ids_head.iter().chain(self.ids_tail.iter()),
            reqs: self.reqs_head.iter_mut().chain(self.reqs_tail.iter_mut()),
            remaining: self.len,
        }
    }
}

impl<'a, Req> IntoIterator for &'a SqBatch<'_, Req> {
    type Item = (u64, &'a Req);
    type IntoIter = SqBatchIter<'a, Req>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, Req> IntoIterator for &'a mut SqBatch<'_, Req> {
    type Item = (u64, &'a mut Req);
    type IntoIter = SqBatchIterMut<'a, Req>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

/// [`SqBatch`] 的只读双端定长迭代器。
pub struct SqBatchIter<'a, Req> {
    ids: std::iter::Chain<std::slice::Iter<'a, u64>, std::slice::Iter<'a, u64>>,
    reqs: std::iter::Chain<std::slice::Iter<'a, Req>, std::slice::Iter<'a, Req>>,
    remaining: usize,
}

impl<Req> fmt::Debug for SqBatchIter<'_, Req> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqBatchIter")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, Req> Iterator for SqBatchIter<'a, Req> {
    type Item = (u64, &'a Req);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let item = (*self.ids.next()?, self.reqs.next()?);
        self.remaining = self.remaining.saturating_sub(1);
        Some(item)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<Req> DoubleEndedIterator for SqBatchIter<'_, Req> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let item = (*self.ids.next_back()?, self.reqs.next_back()?);
        self.remaining = self.remaining.saturating_sub(1);
        Some(item)
    }
}

impl<Req> ExactSizeIterator for SqBatchIter<'_, Req> {}
impl<Req> FusedIterator for SqBatchIter<'_, Req> {}

/// [`SqBatch`] 的可变双端定长迭代器。
pub struct SqBatchIterMut<'a, Req> {
    ids: std::iter::Chain<std::slice::Iter<'a, u64>, std::slice::Iter<'a, u64>>,
    reqs: std::iter::Chain<std::slice::IterMut<'a, Req>, std::slice::IterMut<'a, Req>>,
    remaining: usize,
}

impl<Req> fmt::Debug for SqBatchIterMut<'_, Req> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqBatchIterMut")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, Req> Iterator for SqBatchIterMut<'a, Req> {
    type Item = (u64, &'a mut Req);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let item = (*self.ids.next()?, self.reqs.next()?);
        self.remaining = self.remaining.saturating_sub(1);
        Some(item)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<Req> DoubleEndedIterator for SqBatchIterMut<'_, Req> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let item = (*self.ids.next_back()?, self.reqs.next_back()?);
        self.remaining = self.remaining.saturating_sub(1);
        Some(item)
    }
}

impl<Req> ExactSizeIterator for SqBatchIterMut<'_, Req> {}
impl<Req> FusedIterator for SqBatchIterMut<'_, Req> {}

/// 向 [`BatchRing`] 完成环零动态分发、防重复写回单条结果的交付句柄。
///
/// 原地借用提交环双段关联标识切片，无需每批复制 `user_data`；
/// 对不超过 64 条的常规批次使用内联 `u64` 位图去重，超长批次使用预分配紧凑 `u64` 位图切片。
pub struct BatchRingCompleter<'a, Resp, E = Error> {
    ids_head: &'a [u64],
    ids_tail: &'a [u64],
    batch_len: usize,
    delivered_mask: u64,
    delivered_overflow: &'a mut [u64],
    cq: &'a mut VecDeque<CqEntry<Resp, E>>,
    cq_capacity: usize,
    in_flight: usize,
}

impl<Resp, E> fmt::Debug for BatchRingCompleter<'_, Resp, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchRingCompleter")
            .field("batch_len", &self.batch_len)
            .field("in_flight", &self.in_flight)
            .finish()
    }
}

impl<Resp, E> BatchRingCompleter<'_, Resp, E> {
    /// 当前批次内请求总数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.batch_len
    }

    /// 当前批次是否为空。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.batch_len == 0
    }

    /// 立即将第 `batch_index` 项的执行结果写入完成环；重复交付同一项或下标越界时忽略并返回 `false`。
    #[inline]
    pub fn complete(&mut self, batch_index: usize, result: Result<Resp, E>) -> bool {
        let Some(user_data) = two_slice_u64(self.ids_head, self.ids_tail, batch_index) else {
            return false;
        };
        if self.cq.len() >= self.cq_capacity {
            return false;
        }
        if batch_index < 64 {
            let bit = 1_u64 << batch_index;
            if (self.delivered_mask & bit) != 0 {
                return false;
            }
            self.delivered_mask |= bit;
        } else {
            let extra = batch_index - 64;
            let word_idx = extra >> 6;
            let bit = 1_u64 << (extra & 63);
            let Some(word) = self.delivered_overflow.get_mut(word_idx) else {
                return false;
            };
            if (*word & bit) != 0 {
                return false;
            }
            *word |= bit;
        }
        self.cq.push_back(CqEntry { user_data, result });
        self.in_flight = self.in_flight.saturating_sub(1);
        true
    }
}

/// 在 [`BatchRing::drive_streaming`] 完成回调内向提交环同步补推新请求的补充提交句柄。
pub struct BatchRingSubmitter<'a, Req> {
    sq_ids: &'a mut VecDeque<u64>,
    sq_reqs: &'a mut VecDeque<Req>,
    sq_capacity: usize,
    cq_free_for_sq: usize,
}

impl<Req> fmt::Debug for BatchRingSubmitter<'_, Req> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchRingSubmitter")
            .field("sq_len", &self.sq_reqs.len())
            .field("sq_capacity", &self.sq_capacity)
            .finish()
    }
}

impl<Req> BatchRingSubmitter<'_, Req> {
    /// 当前提交环待发条目数。
    #[must_use]
    #[inline]
    pub fn sq_len(&self) -> usize {
        self.sq_reqs.len()
    }

    /// 在持续流式驱动的完成回调内同步补推一条 `(user_data, request)` 入 SQ，保持滑动窗口满载。
    #[inline]
    pub fn try_push(&mut self, user_data: u64, request: Req) -> Result<(), Rejected<SqEntry<Req>>> {
        let sq_len = self.sq_reqs.len();
        if sq_len >= self.sq_capacity {
            return Err(Rejected {
                reason: RejectReason::QueueFull,
                item: SqEntry { user_data, request },
            });
        }
        if sq_len >= self.cq_free_for_sq {
            return Err(Rejected {
                reason: RejectReason::CompletionBackpressure,
                item: SqEntry { user_data, request },
            });
        }
        self.sq_ids.push_back(user_data);
        self.sq_reqs.push_back(request);
        Ok(())
    }
}

/// 驱动 [`BatchRing`] 在单条连接上执行一个 SQ 批次的操作契约。
pub trait BatchRingOp<T: WireTransport, S> {
    /// 提交环请求类型。
    type Request;
    /// 完成环成功响应类型。
    type Response;
    /// 完成环单条错误类型。
    type Error;

    /// 在连接上以流水线方式执行 `batch`，并每完成一项即刻调用 `completer.complete(batch_idx, result)` 写入 CQ。
    fn execute_ring_batch(
        &mut self,
        connection: &mut Connection<T>,
        state: &mut S,
        batch: &mut SqBatch<'_, Self::Request>,
        completer: &mut BatchRingCompleter<'_, Self::Response, Self::Error>,
    ) -> impl Future<Output = Result<(), Error>>;
}

/// 双环形有界提交/完成批处理队列，每个请求无需独立的 Future 或 Waker。
pub struct BatchRing<Req, Resp, E = Error> {
    /// 关联标识 FIFO 环（容量 `cq_capacity`）：正常空闲时与 `sq_reqs` 等长；
    /// `drive_streaming` 期间头部容纳在途 `in_flight` 项的 `user_data`，其后紧跟未发布请求的 `user_data`。
    sq_ids: VecDeque<u64>,
    /// 待发布请求载荷环（容量 `sq_capacity`），紧凑存储无 `u64` 对齐填充开销。
    sq_reqs: VecDeque<Req>,
    sq_capacity: usize,

    cq: VecDeque<CqEntry<Resp, E>>,
    cq_capacity: usize,

    max_batch_size: usize,
    /// 仅当 `max_batch_size > 64` 时预留超出内联 64 位位图的去重字（`<= 64` 时为零分配空切片）。
    delivered_overflow: Box<[u64]>,
}

impl<Req, Resp, E> fmt::Debug for BatchRing<Req, Resp, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchRing")
            .field("sq_len", &self.sq_reqs.len())
            .field("sq_capacity", &self.sq_capacity)
            .field("cq_len", &self.cq.len())
            .field("cq_capacity", &self.cq_capacity)
            .finish()
    }
}

impl<Req, Resp, E> BatchRing<Req, Resp, E> {
    /// 按给定上限一次性预留固定容量 SQ、CQ 及超长批次去重位图。
    pub fn try_new(limits: BatchRingLimits) -> Result<Self, Error> {
        limits.validate()?;
        let sq_cap = limits.sq_capacity.get();
        let cq_cap = limits.cq_capacity.get();
        let batch_cap = limits.max_batch_size.get();

        let mut sq_ids = VecDeque::new();
        sq_ids.try_reserve_exact(cq_cap)?;
        let mut sq_reqs = VecDeque::new();
        sq_reqs.try_reserve_exact(sq_cap)?;
        let mut cq = VecDeque::new();
        cq.try_reserve_exact(cq_cap)?;

        let overflow_words = batch_cap.saturating_sub(64).div_ceil(64);
        let delivered_overflow = if overflow_words == 0 {
            Box::default()
        } else {
            let mut words = Vec::new();
            words.try_reserve_exact(overflow_words)?;
            words.resize(overflow_words, 0);
            words.into_boxed_slice()
        };

        Ok(Self {
            sq_ids,
            sq_reqs,
            sq_capacity: sq_cap,
            cq,
            cq_capacity: cq_cap,
            max_batch_size: batch_cap,
            delivered_overflow,
        })
    }

    /// 提交环配置的条目上限。
    #[must_use]
    #[inline]
    pub const fn sq_capacity(&self) -> usize {
        self.sq_capacity
    }

    /// 完成环配置的条目上限。
    #[must_use]
    #[inline]
    pub const fn cq_capacity(&self) -> usize {
        self.cq_capacity
    }

    /// 单次 [`Self::drive_once`] 允许批量摘取的最大提交条目数。
    #[must_use]
    #[inline]
    pub const fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    /// 当前提交环中待驱动的请求数。
    #[must_use]
    #[inline]
    pub fn sq_len(&self) -> usize {
        self.sq_reqs.len()
    }

    /// 当前完成环中待收割的响应数。
    #[must_use]
    #[inline]
    pub fn cq_len(&self) -> usize {
        self.cq.len()
    }

    /// 还能安全压入 SQ 的最大条目数（同时受 SQ 余量与 CQ 防溢出背压约束）。
    #[must_use]
    #[inline]
    pub fn sq_available(&self) -> usize {
        let sq_len = self.sq_reqs.len();
        let sq_free = self.sq_capacity.saturating_sub(sq_len);
        let cq_reserved = sq_len.saturating_add(self.cq.len());
        let cq_free = self.cq_capacity.saturating_sub(cq_reserved);
        sq_free.min(cq_free)
    }

    /// 同步零分配向提交环压入一条 `(user_data, request)`。
    #[inline]
    pub fn try_push(&mut self, user_data: u64, request: Req) -> Result<(), Rejected<SqEntry<Req>>> {
        let sq_len = self.sq_reqs.len();
        if sq_len >= self.sq_capacity {
            return Err(Rejected {
                reason: RejectReason::QueueFull,
                item: SqEntry { user_data, request },
            });
        }
        let cq_reserved = sq_len.saturating_add(self.cq.len());
        if cq_reserved >= self.cq_capacity {
            return Err(Rejected {
                reason: RejectReason::CompletionBackpressure,
                item: SqEntry { user_data, request },
            });
        }
        self.sq_ids.push_back(user_data);
        self.sq_reqs.push_back(request);
        Ok(())
    }

    /// 按当前可用容量从迭代器接纳请求，返回实际接纳条数。剩余项留在调用方的迭代器中。
    #[inline]
    pub fn push_batch(
        &mut self,
        entries: &mut (impl Iterator<Item = SqEntry<Req>> + ?Sized),
    ) -> usize {
        let budget = self.sq_available();
        if budget == 0 {
            return 0;
        }
        let mut pushed = 0_usize;
        for entry in entries.take(budget) {
            self.sq_ids.push_back(entry.user_data);
            self.sq_reqs.push_back(entry.request);
            pushed += 1;
        }
        pushed
    }

    /// 从完成环同步弹出一条完成结果（零拷贝、零原子操作）。
    #[inline]
    pub fn try_pop(&mut self) -> Option<CqEntry<Resp, E>> {
        self.cq.pop_front()
    }

    /// 将所有完成项追加至调用方缓冲并返回条数。预留空间失败时，完成项仍在队列中。
    #[inline]
    pub fn drain_completions(&mut self, out: &mut Vec<CqEntry<Resp, E>>) -> Result<usize, Error> {
        let count = self.cq.len();
        out.try_reserve(count)?;
        out.extend(self.cq.drain(..));
        Ok(count)
    }

    /// 原地借用 SQ 中至多 `max_batch_size` 条请求，在单连接上以流水线执行并将完成项写入 CQ。
    ///
    /// 连接归属或协议状态不允许执行时，所有请求保留在 SQ 中。成功时返回全部已交付的条数。
    /// 业务操作失败、遗漏完成项或被取消时，本批请求统一从 SQ 弹出，已交付的结果仍可收割；
    /// 调用方须处理尚未交付的请求，避免重复执行非幂等写入。
    pub async fn drive_once<T, S, O>(
        &mut self,
        connection: &mut Connection<T>,
        state: &mut S,
        op: &mut O,
    ) -> Result<usize, Error>
    where
        T: WireTransport,
        O: BatchRingOp<T, S, Request = Req, Response = Resp, Error = E>,
    {
        connection.check_pipeline_ready()?;
        let batch_len = self.sq_reqs.len().min(self.max_batch_size);
        if batch_len == 0 {
            return Ok(0);
        }

        let mut guard = DropGuard::new(self, move |ring| {
            drop(ring.sq_ids.drain(..batch_len));
            drop(ring.sq_reqs.drain(..batch_len));
        });

        let Self {
            sq_ids,
            sq_reqs,
            cq,
            cq_capacity,
            delivered_overflow,
            ..
        } = &mut **guard;

        let (ids_a, ids_b) = sq_ids.as_slices();
        let (ids_head, ids_tail) = prefix_slices(ids_a, ids_b, batch_len);

        let (reqs_a, reqs_b) = sq_reqs.as_mut_slices();
        let (reqs_head, reqs_tail) = prefix_mut_slices(reqs_a, reqs_b, batch_len);

        if batch_len > 64 {
            let overflow_words = (batch_len - 64).div_ceil(64);
            if let Some(words) = delivered_overflow.get_mut(..overflow_words) {
                words.fill(0);
            }
        }

        let mut batch = SqBatch {
            ids_head,
            ids_tail,
            reqs_head,
            reqs_tail,
            len: batch_len,
        };

        let mut completer = BatchRingCompleter {
            ids_head,
            ids_tail,
            batch_len,
            delivered_mask: 0,
            delivered_overflow,
            cq,
            cq_capacity: *cq_capacity,
            in_flight: batch_len,
        };

        let run_res = op
            .execute_ring_batch(connection, state, &mut batch, &mut completer)
            .await;

        run_res?;
        if completer.in_flight != 0 {
            return Err(Error::InvalidInput(
                "batch operation omitted one or more completions",
            ));
        }
        drop(guard);
        Ok(batch_len)
    }

    /// 持续流式驱动双环，尚有可提交请求及在途额度时在同一流水线窗口内持续补充发送。
    ///
    /// 原地借用 SQ 请求经 `encode` 写入连接暂存区，在真正发布到发送环时弹出已编码的请求载荷，
    /// 并将在途关联标识直接保留在预分配的 `sq_ids` 头部（全程零动态分配、零二次幂取整膨胀；
    /// `StopAdmission`/`Pending`/编码错误绝不丢请求，在途异常或取消时自动清理已发布项关联标识以维持双环对齐）。
    /// 每当服务端完成一条请求即刻回调 `on_cq`，允许调用方在 `on_cq` 内直接收割结果并通过
    /// [`BatchRingSubmitter::try_push`] 同步补推新请求。单次驱动遵循 [`crate::Executor::pipeline_window`] 的成员数上限，
    /// 返回累计完成条数；达到上限时留在 SQ 中的请求可继续驱动。
    #[expect(
        clippy::too_many_arguments,
        reason = "流式双环驱动直接展开回调闭包以实现零动态分发与零中间堆分配"
    )]
    pub async fn drive_streaming<T, S, Encode, OnRow, OnDone, OnCq>(
        &mut self,
        connection: &mut Connection<T>,
        state: &mut S,
        options: PipelineOptions,
        encode: Encode,
        on_row: OnRow,
        on_done: OnDone,
        on_cq: OnCq,
    ) -> Result<usize, Error>
    where
        T: WireTransport,
        Encode: FnMut(&mut S, &Req, &mut PipelineStage<'_>) -> Result<PipelineSupply, Error>,
        OnRow: FnMut(&mut S, usize, RowView<'_>) -> Result<PipelineControl, Error>,
        OnDone: FnMut(&mut S, usize, PipelineMemberEvent) -> Result<Result<Resp, E>, Error>,
        OnCq: FnMut(&mut BatchRingSubmitter<'_, Req>, CqEntry<Resp, E>) -> PipelineControl,
    {
        connection.check_pipeline_ready()?;
        options.member_limits.validate()?;
        if self.sq_reqs.is_empty() {
            return Ok(0);
        }
        let cq_avail_base = self.cq_capacity.saturating_sub(self.cq.len());
        let available = NonZeroUsize::new(cq_avail_base)
            .ok_or_else(|| Error::Limit("no completion capacity for submitted requests"))?;
        let options = PipelineOptions {
            max_inflight: options.max_inflight.min(available),
            ..options
        };
        options.validate()?;
        let sq_capacity = self.sq_capacity;

        struct StreamingVisitor<'a, Req, Resp, E, S, Encode, OnRow, OnDone, OnCq> {
            sq_ids: &'a mut VecDeque<u64>,
            sq_reqs: &'a mut VecDeque<Req>,
            sq_capacity: usize,
            cq_avail_base: usize,
            staged: usize,
            in_flight: usize,
            completed: usize,
            state: &'a mut S,
            encode: Encode,
            on_row: OnRow,
            on_done: OnDone,
            on_cq: OnCq,
            _marker: PhantomData<fn() -> (Resp, E)>,
        }

        impl<Req, Resp, E, S, Encode, OnRow, OnDone, OnCq> PipelineVisitor
            for StreamingVisitor<'_, Req, Resp, E, S, Encode, OnRow, OnDone, OnCq>
        where
            Encode: FnMut(&mut S, &Req, &mut PipelineStage<'_>) -> Result<PipelineSupply, Error>,
            OnRow: FnMut(&mut S, usize, RowView<'_>) -> Result<PipelineControl, Error>,
            OnDone: FnMut(&mut S, usize, PipelineMemberEvent) -> Result<Result<Resp, E>, Error>,
            OnCq: FnMut(&mut BatchRingSubmitter<'_, Req>, CqEntry<Resp, E>) -> PipelineControl,
        {
            #[inline]
            fn supply(&mut self, stage: &mut PipelineStage<'_>) -> Result<PipelineSupply, Error> {
                // 请求发布后才弹出载荷槽，暂停接纳或编码失败时仍保留在 SQ 中供下次驱动。
                let Some(request) = self.sq_reqs.get(self.staged) else {
                    return Ok(PipelineSupply::Pending);
                };
                let res = (self.encode)(self.state, request, stage)?;
                if res == PipelineSupply::Submitted {
                    self.staged = self.staged.saturating_add(1);
                }
                Ok(res)
            }

            #[inline]
            fn on_publish_staged(&mut self, count: usize) {
                let actual = count.min(self.staged).min(self.sq_reqs.len());
                if actual > 0 {
                    // 仅弹出已写入连接发送环的请求载荷；其关联标识原地留在 sq_ids 头部充当 FIFO 在途表。
                    drop(self.sq_reqs.drain(..actual));
                    self.in_flight = self.in_flight.saturating_add(actual);
                    self.staged = self.staged.saturating_sub(actual);
                }
            }

            #[inline]
            fn on_discard_staged(&mut self, count: usize) {
                self.staged = self.staged.saturating_sub(count);
            }

            #[inline]
            fn on_row(
                &mut self,
                item_idx: usize,
                row: RowView<'_>,
            ) -> Result<PipelineControl, Error> {
                (self.on_row)(self.state, item_idx, row)
            }

            #[inline]
            fn on_member_done(
                &mut self,
                item_idx: usize,
                event: PipelineMemberEvent,
            ) -> Result<PipelineControl, Error> {
                let result = (self.on_done)(self.state, item_idx, event)?;
                if self.in_flight == 0 {
                    return Err(Error::InvalidInput(
                        "completion without a published request",
                    ));
                }
                let user_data = self
                    .sq_ids
                    .pop_front()
                    .ok_or_else(|| Error::InvalidInput("missing correlation slot"))?;
                self.in_flight -= 1;
                self.completed = self.completed.saturating_add(1);
                let cq_free_for_sq = self.cq_avail_base.saturating_sub(self.in_flight);
                let mut submitter = BatchRingSubmitter {
                    sq_ids: self.sq_ids,
                    sq_reqs: self.sq_reqs,
                    sq_capacity: self.sq_capacity,
                    cq_free_for_sq,
                };
                Ok((self.on_cq)(&mut submitter, CqEntry { user_data, result }))
            }
        }

        let mut visitor = DropGuard::new(
            StreamingVisitor {
                sq_ids: &mut self.sq_ids,
                sq_reqs: &mut self.sq_reqs,
                sq_capacity,
                cq_avail_base,
                staged: 0,
                in_flight: 0,
                completed: 0,
                state,
                encode,
                on_row,
                on_done,
                on_cq,
                _marker: PhantomData,
            },
            |v| {
                // 若流水线中途报错、取消或展开，清除已发布在途项的头部关联标识，保持未发布项与 sq_reqs 一一对齐。
                if v.in_flight > 0 {
                    drop(v.sq_ids.drain(..v.in_flight));
                }
            },
        );

        let res = connection
            .pipeline_window_visitor(options, &mut *visitor)
            .await;

        let completed = visitor.completed;
        drop(visitor);
        res?;
        Ok(completed)
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "单元测试允许使用 unwrap 校验固定环不变量"
)]
mod tests {
    use super::*;

    #[test]
    fn non_power_of_two_capacity_preserves_backpressure() {
        let capacity = NonZeroUsize::new(3).unwrap();
        let limits = BatchRingLimits::new(capacity, capacity, capacity).unwrap();
        let mut ring = BatchRing::<u32, u32>::try_new(limits).unwrap();
        let mut entries = (0_u32..5).map(|request| SqEntry {
            user_data: u64::from(request),
            request,
        });
        assert_eq!(ring.push_batch(&mut entries), 3);
        assert_eq!(entries.next().unwrap().request, 3);
        assert_eq!(
            ring.try_push(4, 4).unwrap_err().reason,
            RejectReason::QueueFull
        );
        assert_eq!(ring.sq_available(), 0);
    }

    #[test]
    fn sq_batch_handles_independent_id_and_request_wrap_points() {
        let ids_head = [100_u64, 101];
        let ids_tail = [102_u64, 103, 104];
        let mut reqs_head = [10_i32, 11, 12, 13];
        let mut reqs_tail = [14_i32];
        let mut batch = SqBatch {
            ids_head: &ids_head,
            ids_tail: &ids_tail,
            reqs_head: &mut reqs_head,
            reqs_tail: &mut reqs_tail,
            len: 5,
        };
        assert_eq!(batch.len(), 5);
        assert!(!batch.is_empty());
        for idx in 0..5 {
            let expected_id = 100 + u64::try_from(idx).unwrap();
            let expected_req = 10 + i32::try_from(idx).unwrap();
            assert_eq!(batch.user_data(idx), Some(expected_id));
            assert_eq!(batch.request(idx), Some(&expected_req));
            assert_eq!(batch.get(idx), Some((expected_id, &expected_req)));
            if let Some((id, req)) = batch.get_mut(idx) {
                assert_eq!(id, expected_id);
                *req += 100;
            }
        }
        assert_eq!(batch.get(5), None);
        assert_eq!(batch.get_mut(5), None);
        let forward: Vec<_> = batch.iter().map(|(id, &req)| (id, req)).collect();
        assert_eq!(
            forward,
            vec![(100, 110), (101, 111), (102, 112), (103, 113), (104, 114)]
        );
        let backward: Vec<_> = batch.iter().rev().map(|(id, &req)| (id, req)).collect();
        assert_eq!(
            backward,
            vec![(104, 114), (103, 113), (102, 112), (101, 111), (100, 110)]
        );
    }

    #[test]
    fn reversed_completions_cross_bitmap_words_and_split_id_slices() {
        let mut overflow = [0; 2];
        for count in [1_usize, 63, 64, 65, 127, 128, 129] {
            let ids: Vec<_> = (0_u64..).map(|id| u64::MAX - id).take(count).collect();
            let split = count / 3;
            let (ids_head, ids_tail) = ids.split_at(split);
            overflow.fill(0);
            let mut cq = VecDeque::with_capacity(count);
            let mut handle = BatchRingCompleter {
                ids_head,
                ids_tail,
                batch_len: count,
                delivered_mask: 0,
                delivered_overflow: &mut overflow,
                cq: &mut cq,
                cq_capacity: count,
                in_flight: count,
            };
            assert!(!handle.complete(count, Ok::<_, ()>(0)));
            for index in (0..count).rev() {
                assert!(handle.complete(index, Ok(index)));
                assert!(!handle.complete(index, Ok(index)));
            }
            assert_eq!(handle.in_flight, 0);
            assert_eq!(cq.len(), count);
            for expected in ids.iter().take(count).rev() {
                let item = cq.pop_front().unwrap();
                assert_eq!(item.user_data, *expected);
            }
        }
    }

    #[test]
    fn completer_enforces_configured_non_power_of_two_cq_capacity() {
        let ids = [10_u64, 20, 30, 40, 50, 60];
        let mut overflow = [];
        let mut cq = VecDeque::new();
        // 模拟底层 VecDeque 容量大于逻辑 cq_capacity 配置上限（8 > 5）的场景，校验严格执行配置上限。
        cq.try_reserve_exact(8).unwrap();
        assert!(cq.capacity() > 5);
        let (ids_head, ids_tail) = ids.split_at(2);
        let mut handle = BatchRingCompleter {
            ids_head,
            ids_tail,
            batch_len: ids.len(),
            delivered_mask: 0,
            delivered_overflow: &mut overflow,
            cq: &mut cq,
            cq_capacity: 5,
            in_flight: 6,
        };
        for index in 0..5 {
            assert!(handle.complete(index, Ok::<_, ()>(index)));
        }
        assert!(!handle.complete(5, Ok(5)));
        assert_eq!(handle.in_flight, 1);
        assert_eq!(cq.len(), 5);
    }

    #[test]
    fn batch_ring_submitter_layout_and_overflow_guard() {
        assert_eq!(
            size_of::<BatchRingSubmitter<'_, i32>>(),
            4 * size_of::<usize>()
        );
        let cap = NonZeroUsize::new(8).unwrap();
        let streaming = BatchRingLimits::streaming(cap, cap).unwrap();
        assert_eq!(streaming.max_batch_size, NonZeroUsize::MIN);
        assert!(matches!(
            BatchRingLimits::new(NonZeroUsize::MAX, NonZeroUsize::MAX, NonZeroUsize::MIN),
            Err(Error::Limit(_))
        ));
    }
}
