//! 单个 Compio worker 内的连接池与请求派发组件（启用 `service` 特性时可用）。
//!
//! 本模块提供三套互补且均可独立替换的 worker 本地组件：
//! 1. [`LocalPool`]：索引槽指针级热连接池，提供零拷贝 `try_acquire`、原生异步 [`LocalPool::acquire`]
//!    与并发的 [`LocalPool::prewarm`]；通过 [`LocalPoolBackend`] 契约支持替换为自定义池实现。
//! 2. [`BatchDispatcher`]：将同 worker 上的高并发异步请求自动聚合并流水线化的批式派发器，
//!    使用侵入式 Slab FIFO，以 O(1) 完成入队、出队和排队项取消；已独立确认的结果可提前交付。
//! 3. [`BatchRing`]：通过有界提交环和完成环同步提交与收割，每个请求无需独立的 `Future` 或 `Waker`。

pub(crate) mod batch_dispatcher;
pub(crate) mod batch_ring;
pub(crate) mod pool;

use std::fmt;

pub use batch_dispatcher::{
    BatchDeliverer, BatchDispatcher, BatchOperation, DispatchError, DispatchLimits,
    DispatchOccupancy, ReplyFuture, SubmitResult,
};
pub use batch_ring::{
    BatchRing, BatchRingCompleter, BatchRingLimits, BatchRingOp, BatchRingSubmitter, CqEntry,
    SqBatch, SqBatchIter, SqBatchIterMut, SqEntry,
};
pub use pool::{
    AcquireFuture, InstallOutcome, Lease, LocalPool, LocalPoolBackend, MaintenanceId, Occupancy,
    PendingMaintenance, PoolEntry, PoolLease, PoolReuse, PrewarmError, PrewarmFailure,
    ReleaseOutcome, Replacement, SessionHygiene,
};

/// 有界队列或环的容量与字节预算限制。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLimits {
    /// 最大排队条目数。
    pub max_items: usize,
    /// 允许保留在队列中的最大估算字节数。
    pub max_bytes: usize,
}

impl QueueLimits {
    /// 校验队列的条数上限与字节上限均为正数。
    pub fn validate(&self) -> Result<(), crate::Error> {
        if self.max_items == 0 {
            return Err(crate::Error::InvalidInput(
                "queue max_items must be greater than zero",
            ));
        }
        if self.max_bytes == 0 {
            return Err(crate::Error::InvalidInput(
                "queue max_bytes must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// 有界队列或双环拒绝接纳新请求的具体原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectReason {
    /// 当前排队条目数已达上限。
    QueueFull,
    /// 当前排队字节数超过预算上限。
    BytesExceeded,
    /// 完成环或回复槽表已满（触发背压防止响应溢出）。
    CompletionBackpressure,
    /// 当前 runtime 与派发器的所有者不同。
    WrongRuntime,
    /// 派发器已关闭。
    Closed,
}

/// 被有界队列或双环拒绝的原始请求载荷与拒绝原因（不丢弃调用方数据）。
#[derive(PartialEq, Eq)]
pub struct Rejected<T> {
    /// 拒绝原因。
    pub reason: RejectReason,
    /// 退还给调用方的原始请求。
    pub item: T,
}

impl<T> fmt::Debug for Rejected<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rejected")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl<T> fmt::Display for Rejected<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "request rejected: {:?}", self.reason)
    }
}

impl<T> std::error::Error for Rejected<T> {}
