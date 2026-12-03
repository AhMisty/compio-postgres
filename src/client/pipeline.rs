//! 预备查询流水线的接纳、发布与有序交付。
//!
//! 在途环为每个成员保存一个 2 字节的布局索引。`head` 至 `published` 已提交给发送环，
//! 实际写入由传输驱动推进。`published` 至 `tail` 对应发送尾缓冲中仍可撤回的字节。
//! [`PipelineStage`] 在回调期间编码绑定参数，参数切片只需存活到本次调用返回。
//! 停止接纳时一起回退未发布的索引和字节，已发布的成员仍按协议顺序收尾。
//!
//! 单个 [`ActiveMember`] 处理队首响应，流水线内的成员共用布局表。
//! 已缓冲的响应允许暂存请求合并发布，等待网络或达到合并水位时推进发送。
//! 组同步遇到 SQL 错误时标记后续跳过的成员，并以组尾报告的事务状态决定后续可执行的操作。

use std::{fmt, mem::DropGuard, num::NonZeroUsize};

use crate::{
    Error, OnError,
    client::{
        boundary::{
            GroupPhase, PerStmtPhase, ProtocolCore, drain_to_ready, flush_trailing_sends,
            flush_trailing_sends_with_error,
        },
        query::{CommandTagText, QueryCompletion},
        statement::{PreparedStatement, PreparedStatementStorage, StatementRegistry},
    },
    config::{QueryLimits, SendPolicy},
    error::DatabaseError,
    result::{AllocationPolicy, OwnedBatch, ResultFormats, RowLayout, RowView},
    scheduler::{ExecutionQuantum, ExecutionScheduling},
    transport::{DrainAction, WireTransport, tx_ring::TxRing},
    types::Parameter,
    wire::{
        BackendMessage, ProtocolError, encode_prepared_bind_execute_staged, encode_sync,
        parse_backend, parse_command_complete, parse_data_row, parse_ready_for_query,
        parse_single_column_data_row,
    },
};

/// 流水线同步边界模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncMode {
    /// 每条请求各自附带一条 `Sync`。在隐式事务中，后续成员可继续执行；
    /// 显式事务失败后，普通语句会收到 `25P02`，直至回滚事务或回到保存点。
    PerStatement,
    /// 严格单组模式：整次调用最多拉取 `max_inflight` 条请求并共享唯一一条尾部 `Sync`。
    /// 组内 SQL 错误使服务器跳过同组剩余请求，绝不静默拆分发送第二组；
    /// 在 [`crate::Executor::pipeline_collect`] 中若请求数大于 `max_inflight`，直接返回 [`Error::InvalidInput`]。
    Group,
    /// 显式连续流式组批模式：每凑满 `max_inflight` 条（或请求源返回 `Pending`）发送一条组尾 `Sync`，
    /// 收完该组后继续在同一次 `pipeline_window` 中复用 `LayoutCache` 处理下一组；
    /// 若希望在某组发生 SQL 错误后立即停止后续组，可在 `on_member_done` 中返回 [`PipelineControl::StopAdmission`]。
    GroupStream,
}

/// 流水线执行配置（无隐含默认，显式表达同步模式、在途深度、限额与调度）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineOptions {
    /// 同步边界模式（单条独立 Sync、严格单组共享 Sync 或连续流式组批）。
    pub sync: SyncMode,
    /// 最大在途请求深度（背压边界，也是 `InflightRing` 有界容量基础）。
    pub max_inflight: NonZeroUsize,
    /// 单成员结果限额。
    pub member_limits: QueryLimits,
    /// 协作调度策略。
    pub scheduling: ExecutionScheduling,
    /// 本地错误恢复策略。
    pub on_error: OnError,
}

impl PipelineOptions {
    /// 面向高吞吐互联网批式读写的显式预设（单条独立 Sync）。
    #[must_use]
    pub const fn per_statement(
        max_inflight: NonZeroUsize,
        scheduling: ExecutionScheduling,
    ) -> Self {
        Self {
            sync: SyncMode::PerStatement,
            max_inflight,
            member_limits: QueryLimits::short_queries(),
            scheduling,
            on_error: OnError::DrainToReady,
        }
    }

    /// 面向原子多语句合并的严格单组预设（整次调用共享唯一一条尾部 Sync，绝不静默拆批）。
    #[must_use]
    pub const fn group(max_inflight: NonZeroUsize, scheduling: ExecutionScheduling) -> Self {
        Self {
            sync: SyncMode::Group,
            max_inflight,
            member_limits: QueryLimits::short_queries(),
            scheduling,
            on_error: OnError::DrainToReady,
        }
    }

    /// 面向持续流式高吞吐组批的显式预设（按每组最多 `max_inflight` 条循环发组并复用列布局缓存）。
    #[must_use]
    pub const fn group_stream(max_inflight: NonZeroUsize, scheduling: ExecutionScheduling) -> Self {
        Self {
            sync: SyncMode::GroupStream,
            max_inflight,
            member_limits: QueryLimits::short_queries(),
            scheduling,
            on_error: OnError::DrainToReady,
        }
    }

    /// 覆盖同步边界模式。
    #[must_use]
    pub const fn with_sync(mut self, sync: SyncMode) -> Self {
        self.sync = sync;
        self
    }

    /// 覆盖最大在途请求数。
    #[must_use]
    pub const fn with_max_inflight(mut self, max_inflight: NonZeroUsize) -> Self {
        self.max_inflight = max_inflight;
        self
    }

    /// 覆盖协作调度策略。
    #[must_use]
    pub const fn with_scheduling(mut self, scheduling: ExecutionScheduling) -> Self {
        self.scheduling = scheduling;
        self
    }

    /// 覆盖单成员查询限额。
    #[must_use]
    pub const fn with_member_limits(mut self, limits: QueryLimits) -> Self {
        self.member_limits = limits;
        self
    }

    /// 覆盖本地错误恢复策略。
    #[must_use]
    pub const fn with_on_error(mut self, on_error: OnError) -> Self {
        self.on_error = on_error;
        self
    }

    /// 校验单成员限额与在途环容量上限。
    pub fn validate(&self) -> Result<(), Error> {
        self.member_limits.validate()?;
        if self
            .max_inflight
            .get()
            .max(2)
            .checked_next_power_of_two()
            .is_none()
        {
            return Err(Error::Limit("pipeline max_inflight capacity overflow"));
        }
        Ok(())
    }
}

/// 流水线单条请求描述（供 [`crate::Executor::pipeline_collect`] 切片入口使用）。
#[derive(Debug, Clone, Copy)]
pub struct PipelineRequest<'a> {
    /// 目标预备语句。
    pub statement: &'a PreparedStatement,
    /// 绑定参数切片。
    pub params: &'a [Parameter<'a>],
}

impl<'a> PipelineRequest<'a> {
    /// 构造单条流水线请求。
    #[must_use]
    #[inline]
    pub const fn new(statement: &'a PreparedStatement, params: &'a [Parameter<'a>]) -> Self {
        Self { statement, params }
    }
}

/// 流水线单项完成结果。
#[derive(Debug)]
pub enum PipelineItemOutcome {
    /// 查询或命令成功完成，附带收集的行与完成摘要。
    Success {
        /// 收集到的拥有型结果行（无行命令为空批）。
        rows: OwnedBatch,
        /// 完成摘要（受影响行数与交付行数）。
        completion: QueryCompletion,
    },
    /// 该请求触发了服务端非致命 SQL 错误（例如唯一键冲突 `23505`），连接仍健康可复用。
    DatabaseError(DatabaseError),
    /// 在 [`SyncMode::Group`] 或 [`SyncMode::GroupStream`] 模式下，因组内前序语句出错被 PostgreSQL 跳过执行。
    Skipped,
}

/// 流式窗口访客控制指令。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineControl {
    /// 继续接纳并处理后续请求。
    Continue,
    /// 立即停止接纳新请求并丢弃未发布暂存，但排空交付所有已发布在途请求。
    StopAdmission,
}

/// 流水线请求源单次拉取状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineSupply {
    /// 本次已通过 [`PipelineStage::push`] 推入一条请求，若窗口仍有余量可继续拉取。
    Submitted,
    /// 当前暂无新请求，但源尚未关闭；推进在途响应或恢复 I/O 后继续尝试拉取（用于持续滑动窗口消除批间 RTT 气泡）。
    Pending,
    /// 请求源已永久耗尽，不再拉取新请求，排空全部已发布在途请求后结束。
    Exhausted,
}

/// 流水线请求编码暂存句柄：在 `pipeline_window` 的请求源回调内同步编码参数，零参数切片堆分配。
pub struct PipelineStage<'a> {
    tx: &'a mut TxRing,
    ring: &'a mut InflightRing,
    registry: &'a mut StatementRegistry,
    layouts: &'a mut Vec<Option<RowLayout>>,
    layout_cache: &'a mut LayoutCache,
    max_columns: usize,
    encode_limit: usize,
    with_sync: bool,
    pushed: bool,
    auto_published: usize,
    transaction_ended: bool,
}

impl fmt::Debug for PipelineStage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineStage")
            .field("staged_len", &self.ring.staged_len())
            .field("inflight_len", &self.ring.inflight_len())
            .field("with_sync", &self.with_sync)
            .finish()
    }
}

impl PipelineStage<'_> {
    /// 将单条预备语句与参数切片直接编码入流水线私有暂存区（参数切片仅需存活于本次调用内）。
    ///
    /// 在 `SyncMode::PerStatement` 下若当前 `staging` 剩余空间不足容纳本条，自动先将已暂存请求原子发布到发送环再重试，
    /// 仅在单条请求自身超过 `max_request_len` 时返回 [`Error::Limit`]。
    #[inline]
    pub fn push(
        &mut self,
        statement: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<PipelineSupply, Error> {
        if self.transaction_ended {
            return Err(super::transaction::transaction_ended_error());
        }
        if self.pushed {
            return Err(Error::InvalidInput(
                "PipelineStage::push may only be called once per source invocation",
            ));
        }
        let layout_idx =
            self.layout_cache
                .resolve(self.registry, statement, self.layouts, self.max_columns)?;
        statement.validate_parameters(params)?;

        let can_auto_publish =
            self.with_sync && (self.ring.staged_len() > 0 || self.tx.has_committed_tail());
        if !encode_pipeline_request(
            self.tx,
            statement,
            params,
            self.with_sync,
            self.encode_limit,
            can_auto_publish,
        )? {
            self.seal_and_retry_encode(statement, params)?;
        }

        self.ring.push_staged(layout_idx)?;
        self.pushed = true;
        Ok(PipelineSupply::Submitted)
    }

    /// 单条请求本身合法，仅因当前尾缓冲已有前序字节而超限：先原子发布暂存部分并封入 ready 槽，再重编码本条请求。
    #[cold]
    #[inline(never)]
    fn seal_and_retry_encode(
        &mut self,
        statement: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<(), Error> {
        if self.ring.staged_len() > 0 {
            let _ = self.tx.commit_staged()?;
            let newly_published = self.ring.publish_all_staged();
            self.auto_published = self.auto_published.saturating_add(newly_published);
        }
        self.tx.seal_committed_tail()?;
        let _ = encode_pipeline_request(
            self.tx,
            statement,
            params,
            self.with_sync,
            self.encode_limit,
            false,
        )?;
        Ok(())
    }
}

/// 紧凑 2 字节/槽三游标定长 2 的幂在途追踪环：`head <= published <= tail`。
///
/// 每槽仅保存 `u16` 布局驻留表下标（无 `Drop`），使 `reset_empty` 与 `discard_staged` 均为 O(1) 指针复位，
/// 256 个槽的索引共占 512 字节，布局元数据单独复用；掩码直接由 `slots.len().wrapping_sub(1)` 派生以利 LLVM 消除下标边界检查。
#[derive(Debug)]
pub(crate) struct InflightRing {
    slots: Box<[u16]>,
    head: usize,
    published: usize,
    tail: usize,
}

impl InflightRing {
    pub(crate) fn empty() -> Self {
        Self {
            slots: Box::new([]),
            head: 0,
            published: 0,
            tail: 0,
        }
    }

    /// 按需确保容量不小于 `min_capacity.max(2).checked_next_power_of_two()`，稳态复用零分配。
    pub(crate) fn ensure_capacity(&mut self, min_capacity: usize) -> Result<(), Error> {
        self.reset_empty();
        let cap = min_capacity
            .max(2)
            .checked_next_power_of_two()
            .ok_or_else(|| Error::Limit("pipeline max_inflight capacity overflow"))?;
        if self.slots.len() >= cap {
            return Ok(());
        }
        let mut vec = Vec::new();
        vec.try_reserve_exact(cap)?;
        vec.resize(cap, 0);
        self.slots = vec.into_boxed_slice();
        Ok(())
    }

    /// O(1) 复位全部游标，保留底层数组供后续流水线调用零分配复用。
    #[inline]
    pub(crate) fn reset_empty(&mut self) {
        self.head = 0;
        self.published = 0;
        self.tail = 0;
    }

    /// 环内总成员数（已发布在途 + 私有暂存）。
    #[inline]
    pub(crate) fn total_len(&self) -> usize {
        self.tail.wrapping_sub(self.head)
    }

    /// 已发布在线路飞行的成员数（严格等于 `[head..published)`）。
    #[inline]
    pub(crate) fn inflight_len(&self) -> usize {
        self.published.wrapping_sub(self.head)
    }

    /// 私有暂存尚未发布的成员数（严格等于 `[published..tail)`）。
    #[inline]
    pub(crate) fn staged_len(&self) -> usize {
        self.tail.wrapping_sub(self.published)
    }

    /// 推入一个私有暂存成员的布局下标（不触碰已发布区）。
    #[inline]
    pub(crate) fn push_staged(&mut self, layout_idx: u16) -> Result<(), Error> {
        let cap = self.slots.len();
        if self.total_len() >= cap {
            return Err(Error::Busy);
        }
        let idx = self.tail & cap.wrapping_sub(1);
        if let Some(slot) = self.slots.get_mut(idx) {
            *slot = layout_idx;
        }
        self.tail = self.tail.wrapping_add(1);
        Ok(())
    }

    /// 把全部 `[published..tail)` 原子晋升为已发布在途成员，返回本次晋升数量。
    #[inline]
    pub(crate) fn publish_all_staged(&mut self) -> usize {
        let count = self.staged_len();
        self.published = self.tail;
        count
    }

    /// O(1) 丢弃全部私有暂存 `[published..tail)`，绝不触碰已发布在途成员。
    #[inline]
    pub(crate) fn discard_staged(&mut self) -> usize {
        let dropped = self.staged_len();
        self.tail = self.published;
        dropped
    }

    /// 查看队首已发布在途成员的布局下标。
    #[inline]
    pub(crate) fn front_inflight(&self) -> Option<u16> {
        if self.head == self.published {
            return None;
        }
        let idx = self.head & self.slots.len().wrapping_sub(1);
        self.slots.get(idx).copied()
    }

    /// O(1) 推进队首游标并标记一个在途成员完成（无需回读布局下标）。
    #[inline]
    pub(crate) fn advance_head(&mut self) -> bool {
        if self.head == self.published {
            return false;
        }
        self.head = self.head.wrapping_add(1);
        true
    }
}

/// 栈上驻留的当前 FIFO 队首活跃成员累计状态（常见静态命令标签无 `Drop` 判别开销，仅非常规标签写入 `dynamic_tag`）。
#[derive(Debug, Default)]
struct ActiveMember {
    rows_returned: usize,
    row_bytes: usize,
    static_tag: Option<&'static str>,
    dynamic_tag: Option<CommandTagText>,
    rows_affected: Option<u64>,
    db_error: Option<DatabaseError>,
    controls: usize,
}

/// 单次流水线复用的八个已校验命名语句及对应布局索引。注册表代次改变时须重新校验句柄。
#[derive(Default)]
struct LayoutCache {
    stmt_ids: [u64; 8],
    registry_gen: u64,
    layout_indices: [u16; 8],
    next_evict: u8,
}

impl LayoutCache {
    #[inline(always)]
    fn resolve(
        &mut self,
        registry: &mut StatementRegistry,
        stmt: &PreparedStatement,
        layouts: &mut Vec<Option<RowLayout>>,
        max_columns: usize,
    ) -> Result<u16, Error> {
        if stmt.storage == PreparedStatementStorage::Named
            && stmt.conn_id == registry.conn_id
            && stmt.id != 0
        {
            let registry_gen = registry.generation();
            if self.registry_gen == registry_gen {
                let [id0, id1, id2, id3, id4, id5, id6, id7] = self.stmt_ids;
                let [l0, l1, l2, l3, l4, l5, l6, l7] = self.layout_indices;
                if id0 == stmt.id {
                    return Ok(l0);
                }
                if id1 == stmt.id {
                    return Ok(l1);
                }
                if id2 == stmt.id {
                    return Ok(l2);
                }
                if id3 == stmt.id {
                    return Ok(l3);
                }
                if id4 == stmt.id {
                    return Ok(l4);
                }
                if id5 == stmt.id {
                    return Ok(l5);
                }
                if id6 == stmt.id {
                    return Ok(l6);
                }
                if id7 == stmt.id {
                    return Ok(l7);
                }
            } else {
                self.stmt_ids = [0; 8];
                self.registry_gen = registry_gen;
            }
            stmt.check_column_limit(max_columns)?;
            registry.check_owner(stmt)?;
            let expected = stmt.has_rows().then_some(&stmt.layout);
            let budget = registry.limits.max_layout_hint_slots;
            let idx = if let Some(slot) =
                usize::try_from(stmt.slot_idx).ok().filter(|&s| s < budget)
            {
                if let Some(&hint) = registry.layout_hints.get(slot)
                    && layouts
                        .get(usize::from(hint))
                        .is_some_and(|entry| same_description(entry.as_ref(), expected))
                {
                    hint
                } else {
                    let before = layouts.len();
                    let idx = intern_layout(layouts, expected)?;
                    if before >= self.stmt_ids.len() && before == layouts.len() {
                        remember_layout_hint(&mut registry.layout_hints, slot, idx, before, budget);
                    }
                    idx
                }
            } else {
                intern_layout(layouts, expected)?
            };
            let evict = usize::from(self.next_evict & 7);
            if let (Some(id_slot), Some(layout_slot)) = (
                self.stmt_ids.get_mut(evict),
                self.layout_indices.get_mut(evict),
            ) {
                *id_slot = stmt.id;
                *layout_slot = idx;
            }
            self.next_evict = self.next_evict.wrapping_add(1);
            return Ok(idx);
        }
        stmt.check_column_limit(max_columns)?;
        registry.check_owner(stmt)?;
        let expected = stmt.has_rows().then_some(&stmt.layout);
        intern_layout(layouts, expected)
    }
}

// 八槽未命中且已驻留的布局再次出现时才记录提示。冷启动和单次出现的语句无需分配。
// 较高的稀疏槽号沿用布局表，避免按历史最高语句槽号划分空间。
#[inline(never)]
fn remember_layout_hint(
    hints: &mut Vec<u16>,
    slot: usize,
    index: u16,
    layouts: usize,
    budget: usize,
) {
    if slot >= hints.len() {
        if slot >= layouts.saturating_mul(2) {
            return;
        }
        let Some(target) = slot
            .checked_add(1)
            .and_then(usize::checked_next_power_of_two)
        else {
            return;
        };
        let target = target.min(budget);
        if hints.try_reserve_exact(target - hints.len()).is_err() {
            return;
        }
        hints.resize(target, 0);
    }
    if let Some(hint) = hints.get_mut(slot) {
        *hint = index;
    }
}

#[inline]
fn same_description(a: Option<&RowLayout>, b: Option<&RowLayout>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.ptr_eq(b),
        (None, None) => true,
        _ => false,
    }
}

/// `NoData` 在布局表中占独立条目；空 `RowDescription` 仍能描述合法的零列行。
fn intern_layout(
    layouts: &mut Vec<Option<RowLayout>>,
    layout: Option<&RowLayout>,
) -> Result<u16, Error> {
    if let Some(pos) = layouts
        .iter()
        .position(|existing| same_description(existing.as_ref(), layout))
    {
        return u16::try_from(pos)
            .map_err(|_| Error::Limit("too many distinct statement layouts in pipeline"));
    }
    let idx = u16::try_from(layouts.len())
        .map_err(|_| Error::Limit("too many distinct statement layouts in pipeline"))?;
    layouts.try_reserve(1)?;
    layouts.push(layout.cloned());
    Ok(idx)
}

/// 内部零 `RefCell` 单一所有权流水线访客契约。
///
/// 由 [`execute_pipeline_collect`]、`BatchRing::drive_streaming` 及公开闭包适配层共用，
/// 使请求拉取、行回调与成员完成回调直接共享同一 `&mut self` 状态。
pub(crate) trait PipelineVisitor {
    fn supply(&mut self, stage: &mut PipelineStage<'_>) -> Result<PipelineSupply, Error>;
    #[inline]
    fn on_publish_staged(&mut self, _count: usize) {}
    #[inline]
    fn on_discard_staged(&mut self, _count: usize) {}
    fn on_row(&mut self, item_idx: usize, row: RowView<'_>) -> Result<PipelineControl, Error>;
    fn on_member_done(
        &mut self,
        item_idx: usize,
        event: PipelineMemberEvent,
    ) -> Result<PipelineControl, Error>;
}

struct ClosureVisitor<S, R, C> {
    source: S,
    on_row: R,
    on_member_done: C,
}

impl<S, R, C> PipelineVisitor for ClosureVisitor<S, R, C>
where
    S: FnMut(&mut PipelineStage<'_>) -> Result<PipelineSupply, Error>,
    R: FnMut(usize, RowView<'_>) -> Result<PipelineControl, Error>,
    C: FnMut(usize, PipelineMemberEvent) -> Result<PipelineControl, Error>,
{
    #[inline]
    fn supply(&mut self, stage: &mut PipelineStage<'_>) -> Result<PipelineSupply, Error> {
        (self.source)(stage)
    }

    #[inline]
    fn on_row(&mut self, item_idx: usize, row: RowView<'_>) -> Result<PipelineControl, Error> {
        (self.on_row)(item_idx, row)
    }

    #[inline]
    fn on_member_done(
        &mut self,
        item_idx: usize,
        event: PipelineMemberEvent,
    ) -> Result<PipelineControl, Error> {
        (self.on_member_done)(item_idx, event)
    }
}

/// 将固定切片中的请求通过统一流水线引擎执行并收集全部结果（直接实现 [`PipelineVisitor`]，零 `RefCell`）。
pub(crate) async fn execute_pipeline_collect<const MANAGED: bool, T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    requests: &[PipelineRequest<'_>],
    options: PipelineOptions,
    max_result_bytes_per_member: usize,
) -> Result<Vec<PipelineItemOutcome>, Error> {
    transport.as_transport().check_owner()?;
    if core.broken || core.discard_only || transport.as_transport().is_broken() {
        return Err(Error::Broken);
    }
    if core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    options.member_limits.validate()?;
    let Some(request_count) = NonZeroUsize::new(requests.len()) else {
        return Ok(Vec::new());
    };
    if options.sync == SyncMode::Group && requests.len() > options.max_inflight.get() {
        return Err(Error::InvalidInput(
            "SyncMode::Group request count exceeds max_inflight (use larger max_inflight or SyncMode::GroupStream)",
        ));
    }
    // 固定切片可提前确定实际需要的最大深度，流式未知长度仍使用调用方给出的上限。
    let options = PipelineOptions {
        max_inflight: options.max_inflight.min(request_count),
        ..options
    };
    options.validate()?;

    let mut outcomes: Vec<PipelineItemOutcome> = Vec::new();
    outcomes.try_reserve_exact(requests.len())?;

    struct CollectVisitor<'req, 'b> {
        requests: &'req [PipelineRequest<'b>],
        next_idx: usize,
        max_result_bytes_per_member: usize,
        active_batch: Option<OwnedBatch>,
        outcomes: Vec<PipelineItemOutcome>,
    }

    impl PipelineVisitor for CollectVisitor<'_, '_> {
        #[inline]
        fn supply(&mut self, stage: &mut PipelineStage<'_>) -> Result<PipelineSupply, Error> {
            if let Some(req) = self.requests.get(self.next_idx) {
                self.next_idx = self.next_idx.saturating_add(1);
                stage.push(req.statement, req.params)
            } else {
                Ok(PipelineSupply::Exhausted)
            }
        }

        #[inline]
        fn on_row(&mut self, _: usize, row: RowView<'_>) -> Result<PipelineControl, Error> {
            // 行和完成事件按成员顺序到达，当前成员独占这一批结果。
            let batch = self.active_batch.get_or_insert_with(|| {
                let mut batch =
                    OwnedBatch::new(self.max_result_bytes_per_member, AllocationPolicy::Grow);
                batch.set_layout(row.layout().clone());
                batch
            });
            batch.push_row_view(row)?;
            Ok(PipelineControl::Continue)
        }

        #[inline]
        fn on_member_done(
            &mut self,
            item_idx: usize,
            result: PipelineMemberEvent,
        ) -> Result<PipelineControl, Error> {
            let active_batch = self.active_batch.take();
            let outcome = match result {
                PipelineMemberEvent::Completed(completion) => {
                    let rows = if let Some(batch) = active_batch {
                        batch
                    } else {
                        // 服务端不为零行结果发送 DataRow，使用预备语句已协商的列定义。
                        let request = self
                            .requests
                            .get(item_idx)
                            .ok_or_else(|| Error::InvalidInput("unknown pipeline result index"))?;
                        let mut batch = OwnedBatch::new(
                            self.max_result_bytes_per_member,
                            AllocationPolicy::Grow,
                        );
                        batch.set_layout(request.statement.layout().clone());
                        batch
                    };
                    PipelineItemOutcome::Success { rows, completion }
                }
                PipelineMemberEvent::DatabaseError(err) => PipelineItemOutcome::DatabaseError(err),
                PipelineMemberEvent::Skipped => PipelineItemOutcome::Skipped,
            };
            // execute_pipeline_visitor 严格按 FIFO 0..N 交付成员完成事件，直接顺序追加免除二次分配与搬移。
            self.outcomes.push(outcome);
            Ok(PipelineControl::Continue)
        }
    }

    let mut visitor = CollectVisitor {
        requests,
        next_idx: 0,
        max_result_bytes_per_member,
        active_batch: None,
        outcomes,
    };

    execute_pipeline_visitor::<MANAGED, _, _>(transport, core, registry, options, &mut visitor)
        .await?;

    Ok(visitor.outcomes)
}

/// 窗口流水线单项完成事件（行到达与项结束分离，支持零拷贝流式消费与即时唤醒）。
#[derive(Debug)]
pub enum PipelineMemberEvent {
    /// 服务端已执行该项。在共享 Sync 的组内，提交结果须等整组运行结束；显式事务仍须等待 COMMIT。
    Completed(QueryCompletion),
    /// 该项返回服务端非致命 SQL 错误。
    DatabaseError(DatabaseError),
    /// 组模式下因前序项出错被服务端跳过。
    Skipped,
}

/// 核心双环窗口流水线驱动：支持零参数分配 [`PipelineStage`]、持续滑动窗口、有界背压与即时逐项交付。
pub(crate) async fn execute_pipeline_window<const MANAGED: bool, T, S, R, C>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    options: PipelineOptions,
    source: S,
    on_row: R,
    on_member_done: C,
) -> Result<(), Error>
where
    T: WireTransport,
    S: FnMut(&mut PipelineStage<'_>) -> Result<PipelineSupply, Error>,
    R: FnMut(usize, RowView<'_>) -> Result<PipelineControl, Error>,
    C: FnMut(usize, PipelineMemberEvent) -> Result<PipelineControl, Error>,
{
    let mut visitor = ClosureVisitor {
        source,
        on_row,
        on_member_done,
    };
    execute_pipeline_visitor::<MANAGED, _, _>(transport, core, registry, options, &mut visitor)
        .await
}

/// 内部零 `RefCell` 单一访客核心流水线入口。
pub(crate) async fn execute_pipeline_visitor<const MANAGED: bool, T, V>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    options: PipelineOptions,
    visitor: &mut V,
) -> Result<(), Error>
where
    T: WireTransport,
    V: PipelineVisitor,
{
    transport.as_transport().check_owner()?;
    if core.broken || core.discard_only || transport.as_transport().is_broken() {
        return Err(Error::Broken);
    }
    if core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    options.validate()?;

    core.sync_statements(registry);
    let max_inflight = options.max_inflight.get();
    let (ring, layouts) = core.take_pipeline_caches(registry.generation());

    let mut state_guard = DropGuard::new(
        (transport, core, ring, layouts),
        |(transport, core, ring, layouts)| {
            transport.as_transport_mut().discard_staged();
            core.restore_pipeline_caches(ring, layouts);
        },
    );

    let (transport_ref, core_ref, ring_ref, layouts_ref) = &mut *state_guard;
    let res = match ring_ref.ensure_capacity(max_inflight) {
        Ok(()) => match options.sync {
            SyncMode::PerStatement => {
                run_per_statement_window_inner::<MANAGED, _, _>(
                    *transport_ref,
                    core_ref,
                    registry,
                    ring_ref,
                    layouts_ref,
                    options,
                    visitor,
                )
                .await
            }
            SyncMode::Group => {
                run_group_window_inner::<MANAGED, false, _, _>(
                    *transport_ref,
                    core_ref,
                    registry,
                    ring_ref,
                    layouts_ref,
                    options,
                    visitor,
                )
                .await
            }
            SyncMode::GroupStream => {
                run_group_window_inner::<MANAGED, true, _, _>(
                    *transport_ref,
                    core_ref,
                    registry,
                    ring_ref,
                    layouts_ref,
                    options,
                    visitor,
                )
                .await
            }
        },
        Err(err) => Err(err),
    };

    drop(state_guard);
    res
}

#[inline(always)]
fn charge_control(limit: usize, controls: &mut usize) -> Option<Error> {
    if *controls >= limit {
        return Some(Error::Limit(crate::config::CONTROL_LIMIT));
    }
    *controls += 1;
    None
}

enum PerStmtDrainStop {
    None,
    StopAdmission,
    Broken(Error),
    Immediate(Error),
    LocalErr(Error),
}

/// 逐条流水线冷路径后端帧处理（异步消息、空查询、数据库错误与非法帧），非泛型外置以缩减主循环指令体积。
#[cold]
#[inline(never)]
fn handle_cold_per_statement_frame(
    core: &mut ProtocolCore,
    frame: crate::wire::Frame<'_>,
    active: &mut ActiveMember,
    max_controls: usize,
) -> PerStmtDrainStop {
    let had_db_error = active.db_error.is_some();
    let msg = match parse_backend(frame) {
        Err(err) => return PerStmtDrainStop::Broken(Error::protocol(err)),
        Ok(msg) => msg,
    };
    match core.handle_async_message(&msg) {
        Err(err) => {
            return if core.broken {
                PerStmtDrainStop::Broken(err)
            } else {
                PerStmtDrainStop::Immediate(err)
            };
        }
        Ok(true) => {}
        Ok(false) => match msg {
            BackendMessage::EmptyQueryResponse => {}
            BackendMessage::ErrorResponse(err) => {
                let dbe = DatabaseError::from_response(err);
                if dbe.is_fatal() {
                    return PerStmtDrainStop::Broken(Error::Database(dbe));
                }
                let _ = active.db_error.get_or_insert(dbe);
                if !had_db_error {
                    return PerStmtDrainStop::None;
                }
            }
            _ => {
                return PerStmtDrainStop::Broken(Error::protocol(ProtocolError::InvalidField(
                    "unexpected backend message in pipeline",
                )));
            }
        },
    }
    if let Some(err) = charge_control(max_controls, &mut active.controls) {
        PerStmtDrainStop::LocalErr(err)
    } else {
        PerStmtDrainStop::None
    }
}

#[inline]
fn discard_staged_with_visitor<T: WireTransport, V: PipelineVisitor>(
    transport: &mut T,
    ring: &mut InflightRing,
    visitor: &mut V,
) {
    let dropped = ring.discard_staged();
    transport.as_transport_mut().discard_staged();
    if dropped > 0 {
        visitor.on_discard_staged(dropped);
    }
}

async fn run_per_statement_window_inner<const MANAGED: bool, T, V>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    ring: &mut InflightRing,
    layouts: &mut Vec<Option<RowLayout>>,
    options: PipelineOptions,
    visitor: &mut V,
) -> Result<(), Error>
where
    T: WireTransport,
    V: PipelineVisitor,
{
    let PipelineOptions {
        max_inflight,
        member_limits,
        scheduling,
        on_error,
        ..
    } = options;
    let max_inflight = max_inflight.get();
    let is_cooperative = matches!(scheduling, ExecutionScheduling::Cooperative { .. });
    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut source_exhausted = false;
    let mut source_paused = false;
    let mut admission_stopped = false;
    let mut delivered_since_yield = 0_usize;
    let mut head_index = 0_usize;
    let mut active = ActiveMember::default();
    let mut layout_cache = LayoutCache::default();
    let record_coalesce = transport.as_transport().prefers_record_coalescing();
    let flush_before_wait =
        transport.as_transport().send_policy() == SendPolicy::BeforeBufferedRead;
    // 连续流水线在明文与 TLS 下统一按四分之一窗口（D>=8 时 2..=32，短窗口半窗）合并发布：
    // 始终保持 75% 以上在途深度以消除低连接数下服务端等待空泡，同时将高深度 send SQE、
    // TCP 小包与 TLS AEAD 加密频率压缩一个数量级；TLS 在单条明文记录达 16 KiB 时提前封批。
    let coalesce_target = if max_inflight >= 8 {
        (max_inflight / 4).clamp(2, 32)
    } else {
        (max_inflight / 2).max(1)
    };

    let max_req = transport.as_transport().max_request_len();
    transport.as_transport_mut().discard_staged();

    while head_index < usize::MAX {
        // 已发布的成员仍属本次在途请求，未发布的暂存不能越过事务结束边界。
        if MANAGED && core.transaction_ended && ring.staged_len() > 0 {
            discard_staged_with_visitor(transport, ring, visitor);
            return Err(Box::pin(abort_pipeline(
                transport,
                core,
                ring,
                super::transaction::transaction_ended_error(),
                member_limits,
                on_error,
                &mut quantum,
            ))
            .await);
        }
        let max_inflight = max_inflight.min(usize::MAX - head_index);
        // 尽量将新请求编码到私有 staging 区与 InflightRing 的 [published..tail)；
        // 将展开守卫提升至整批接纳循环外，减少逐条请求的 unwind 落点与结构重建开销。
        let mut published_in_turn = false;
        let supply_err: Option<Error> = {
            let mut unwind_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            let mut err_out = None;
            while !source_exhausted
                && !source_paused
                && !admission_stopped
                && ring.total_len() < max_inflight
            {
                // 若尾缓冲已有数据且发送环无空封存槽，暂停接纳等待发送或响应推进，确保 stage.push 遇满必能封存发布。
                if (ring.staged_len() > 0 || transport.as_transport().has_committed_tail())
                    && !transport.as_transport().has_ready_slot()
                {
                    break;
                }
                let transaction_ended = MANAGED && unwind_guard.transaction_ended;
                let mut stage = PipelineStage {
                    tx: transport.as_transport_mut().tx_mut(),
                    ring,
                    registry,
                    layouts,
                    layout_cache: &mut layout_cache,
                    max_columns: member_limits.max_columns,
                    encode_limit: max_req,
                    with_sync: true,
                    pushed: false,
                    auto_published: 0,
                    transaction_ended,
                };
                let res = visitor.supply(&mut stage);
                let auto_published = stage.auto_published;
                let pushed = stage.pushed;
                let supply = match res {
                    Ok(PipelineSupply::Submitted) if !pushed => Err(Error::InvalidInput(
                        "pipeline source returned Submitted without calling PipelineStage::push",
                    )),
                    Ok(PipelineSupply::Pending | PipelineSupply::Exhausted) if pushed => {
                        Err(Error::InvalidInput(
                            "pipeline source called PipelineStage::push but did not return Submitted",
                        ))
                    }
                    other => other,
                };
                if auto_published > 0 {
                    published_in_turn = true;
                    unwind_guard.published_query_cycles(auto_published);
                    visitor.on_publish_staged(auto_published);
                }
                match supply {
                    Ok(PipelineSupply::Submitted) => {
                        if (ring.staged_len() >= coalesce_target
                            || (record_coalesce
                                && transport.as_transport().tx_staged_bytes() >= 16 * 1024))
                            && (transport.as_transport().has_ready_slot()
                                || transport.as_transport().has_committed_tail())
                        {
                            match publish_per_statement_staged(transport, &mut unwind_guard, ring) {
                                Ok(published) => {
                                    if published > 0 {
                                        published_in_turn = true;
                                        visitor.on_publish_staged(published);
                                    }
                                }
                                Err(err) => {
                                    err_out = Some(err);
                                    break;
                                }
                            }
                        }
                    }
                    Ok(PipelineSupply::Pending) => {
                        source_paused = true;
                        break;
                    }
                    Ok(PipelineSupply::Exhausted) => {
                        source_exhausted = true;
                        break;
                    }
                    Err(err) => {
                        err_out = Some(err);
                        break;
                    }
                }
            }
            let _ = DropGuard::dismiss(unwind_guard);
            err_out
        };
        if let Some(err) = supply_err {
            discard_staged_with_visitor(transport, ring, visitor);
            return Err(Box::pin(abort_pipeline(
                transport,
                core,
                ring,
                err,
                member_limits,
                on_error,
                &mut quantum,
            ))
            .await);
        }

        // 若已停止接纳则 O(1) 丢弃私有暂存；
        // 协作模式下若刚交付完成（唤醒同 worker 调用协程）且在途非空或暂存为空、暂存尚未攒满合并批，
        // 先让出一轮事件循环接纳新续投，避免把零星暂存拆碎为多余的 sendto，同时消除连接排空成零在途空泡。
        let mut buffered_frame: Option<bool> = None;
        if admission_stopped {
            discard_staged_with_visitor(transport, ring, visitor);
        } else {
            let tls_record_full =
                record_coalesce && transport.as_transport().tx_staged_bytes() >= 16 * 1024;
            if is_cooperative
                && delivered_since_yield > 0
                && source_paused
                && !source_exhausted
                && ring.total_len() < max_inflight
                && ring.staged_len() < coalesce_target
                && !tls_record_full
                && (ring.inflight_len() > 0 || ring.staged_len() == 0)
            {
                let should_yield =
                    if ring.inflight_len() == 0 || delivered_since_yield >= coalesce_target {
                        true
                    } else {
                        let has_frame =
                            match transport.as_transport_mut().has_complete_frame_buffered() {
                                Ok(v) => v,
                                Err(err) => {
                                    discard_staged_with_visitor(transport, ring, visitor);
                                    core.mark_broken();
                                    return Err(err);
                                }
                            };
                        buffered_frame = Some(has_frame);
                        !has_frame
                    };
                if should_yield {
                    if published_in_turn
                        && let Err(err) = transport.as_transport_mut().drive_sends_once().await
                    {
                        discard_staged_with_visitor(transport, ring, visitor);
                        core.mark_broken();
                        return Err(err);
                    }
                    delivered_since_yield = 0;
                    source_paused = false;
                    quantum
                        .yield_now_on_worker(transport.as_transport().owner())
                        .await?;
                    continue;
                }
            }

            if ring.staged_len() > 0
                && (transport.as_transport().has_ready_slot()
                    || transport.as_transport().has_committed_tail())
            {
                let need_initial_or_empty = ring.inflight_len() == 0
                    || (head_index == 0 && ring.total_len() >= max_inflight);
                let mut should_publish = ring.staged_len() >= coalesce_target
                    || need_initial_or_empty
                    || tls_record_full
                    || source_exhausted;
                if !should_publish && (source_paused || flush_before_wait) {
                    let has_frame = match buffered_frame {
                        Some(v) => v,
                        None => match transport.as_transport_mut().has_complete_frame_buffered() {
                            Ok(v) => v,
                            Err(err) => {
                                discard_staged_with_visitor(transport, ring, visitor);
                                core.mark_broken();
                                return Err(err);
                            }
                        },
                    };
                    if !has_frame {
                        should_publish = true;
                    }
                }
                if should_publish {
                    let published = publish_per_statement_staged(transport, core, ring)?;
                    if published > 0 {
                        published_in_turn = true;
                        {
                            let unwind_guard =
                                DropGuard::new(&mut *core, ProtocolCore::mark_broken);
                            visitor.on_publish_staged(published);
                            let _ = DropGuard::dismiss(unwind_guard);
                        }
                    }
                }
            }

            // CoalesceBuffered 下若接收缓冲仍有未排空帧，next_frame 会直接返回而不推发；
            // 无论合并批次是在接纳循环内满批封存还是在循环尾封存，均立即非阻塞推入套接字/TLS，保持全双工高在途深度。
            if published_in_turn
                && !flush_before_wait
                && transport.as_transport().has_buffered_rx()
                && let Err(err) = transport.as_transport_mut().drive_sends_once().await
            {
                discard_staged_with_visitor(transport, ring, visitor);
                core.mark_broken();
                return Err(err);
            }
        }

        if ring.inflight_len() == 0 {
            if ring.staged_len() == 0 && (source_exhausted || source_paused || admission_stopped) {
                break;
            }
            // 发送环满导致尚未发布：先刷发后继续循环发布。
            transport
                .as_transport_mut()
                .flush_sends_after_owner_check()
                .await?;
            continue;
        }

        // 等待并驱动至少一个服务端帧，随后在内层紧凑同步循环中连续排空缓冲内就绪帧。
        if quantum.is_exhausted() {
            delivered_since_yield = 0;
            quantum
                .yield_on_worker(transport.as_transport().owner())
                .await?;
            // 协作让渡期间同 worker 上其他任务可能已入队新请求；若窗口仍有空位，立即回外层补满深度再收帧。
            if !source_exhausted && !admission_stopped && ring.total_len() < max_inflight {
                source_paused = false;
                continue;
            }
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await?;
        quantum.refill_if(suspended);
        if suspended {
            // I/O 挂起期间同 worker 上其他任务可能已推入新请求，解除暂空标记立即续拉。
            delivered_since_yield = 0;
            source_paused = false;
        }

        let uniform_layout: Option<(&RowLayout, bool)> = if layouts.len() == 1 {
            layouts
                .first()
                .and_then(|entry| entry.as_ref())
                .map(|l| (l, l.len() == 1))
        } else {
            None
        };

        let mut drained_members = 0_usize;
        while ring.inflight_len() > 0 && !quantum.is_exhausted() {
            let mut stop = PerStmtDrainStop::None;
            // 将 16 变体协议相位、剩余边界数与协作额度快照至寄存器局部量，消除每帧通过 DropGuard 访存。
            let mut phase_opt = core.per_stmt_phase();
            let mut remaining_boundaries = core.remaining_boundaries;
            let mut coop_remaining = quantum.cooperative_remaining();
            let drain_res = {
                let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
                let mut cached_layout: Option<(&RowLayout, bool)> = None;
                let res = transport.as_transport_mut().drain_buffered_frames(|frame| {
                    let tag = frame.tag;
                    let quantum_exhausted = if let Some(rem) = coop_remaining.as_mut() {
                        let units = crate::scheduler::byte_work_units(
                            frame.payload.len().saturating_add(5),
                        );
                        *rem = rem.saturating_sub(units);
                        *rem == 0
                    } else {
                        false
                    };

                    match (tag, phase_opt) {
                        (b'D', Some(PerStmtPhase::Execute | PerStmtPhase::Inactive)) => {
                            let (layout, is_single_col) = if let Some(u) = uniform_layout {
                                u
                            } else if let Some(c) = cached_layout {
                                c
                            } else {
                                let Some(layout_idx) = ring.front_inflight() else {
                                    stop = PerStmtDrainStop::Broken(Error::protocol(
                                        ProtocolError::InvalidField(
                                            "received DataRow with empty inflight ring",
                                        ),
                                    ));
                                    return DrainAction::KeepAndStop;
                                };
                                let Some(Some(l)) = layouts.get(usize::from(layout_idx)) else {
                                    stop = PerStmtDrainStop::Broken(Error::protocol(
                                        ProtocolError::InvalidField(
                                            "DataRow without pipeline RowDescription",
                                        ),
                                    ));
                                    return DrainAction::KeepAndStop;
                                };
                                let pair = (l, l.len() == 1);
                                cached_layout = Some(pair);
                                pair
                            };
                            let parsed_row = if is_single_col {
                                parse_single_column_data_row(frame.payload)
                            } else {
                                parse_data_row(frame.payload).and_then(|r| {
                                    if r.len() == layout.len() {
                                        Ok(r)
                                    } else {
                                        Err(ProtocolError::InvalidField(
                                            "pipeline DataRow column count mismatch",
                                        ))
                                    }
                                })
                            };
                            match parsed_row {
                                Err(err) => {
                                    stop = PerStmtDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Ok(data_row) => {
                                    active.rows_returned = active.rows_returned.saturating_add(1);
                                    active.row_bytes =
                                        active.row_bytes.saturating_add(frame.payload.len());
                                    if active.rows_returned > member_limits.max_rows {
                                        stop = PerStmtDrainStop::LocalErr(Error::Limit(
                                            "pipeline member exceeded max_rows",
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    if active.row_bytes > member_limits.max_row_bytes {
                                        stop = PerStmtDrainStop::LocalErr(Error::Limit(
                                            "pipeline member exceeded max_row_bytes",
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    match visitor.on_row(head_index, RowView::new(layout, data_row))
                                    {
                                        Ok(PipelineControl::Continue) => {}
                                        Ok(PipelineControl::StopAdmission) => {
                                            stop = PerStmtDrainStop::StopAdmission;
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        Err(err) => {
                                            stop = PerStmtDrainStop::LocalErr(err);
                                            return DrainAction::ConsumeAndStop;
                                        }
                                    }
                                }
                            }
                            if quantum_exhausted {
                                DrainAction::ConsumeAndStop
                            } else {
                                DrainAction::Continue
                            }
                        }
                        (b'2', Some(PerStmtPhase::Bind | PerStmtPhase::Inactive)) => {
                            if phase_opt == Some(PerStmtPhase::Bind) {
                                phase_opt = Some(PerStmtPhase::Execute);
                            }
                            if !frame.payload.is_empty() {
                                stop = PerStmtDrainStop::Broken(Error::protocol(
                                    ProtocolError::TrailingBytes("BindComplete"),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if let Some(err) = charge_control(
                                member_limits.max_control_messages,
                                &mut active.controls,
                            ) {
                                stop = PerStmtDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            if quantum_exhausted {
                                DrainAction::ConsumeAndStop
                            } else {
                                DrainAction::Continue
                            }
                        }
                        (b'C', Some(PerStmtPhase::Execute | PerStmtPhase::Inactive)) => {
                            if phase_opt == Some(PerStmtPhase::Execute) {
                                phase_opt = Some(PerStmtPhase::Ready);
                            }
                            match parse_command_complete(frame.payload) {
                                Err(err) => {
                                    stop = PerStmtDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Ok(cc) => {
                                    if let Some(s) = cc.static_tag {
                                        active.static_tag = Some(s);
                                        if active.dynamic_tag.is_some() {
                                            active.dynamic_tag = None;
                                        }
                                    } else {
                                        if cc.tag.invalidates_statements() {
                                            registry.clear_all();
                                        }
                                        active.static_tag = None;
                                        active.dynamic_tag =
                                            Some(CommandTagText::from_static_or_str(None, cc.raw));
                                    }
                                    active.rows_affected = cc.tag.rows_affected();
                                }
                            }
                            if let Some(err) = charge_control(
                                member_limits.max_control_messages,
                                &mut active.controls,
                            ) {
                                stop = PerStmtDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            if quantum_exhausted {
                                DrainAction::ConsumeAndStop
                            } else {
                                DrainAction::Continue
                            }
                        }
                        (b'Z', Some(PerStmtPhase::Ready | PerStmtPhase::Inactive)) => {
                            if phase_opt == Some(PerStmtPhase::Ready) {
                                phase_opt = if remaining_boundaries > 1 {
                                    Some(PerStmtPhase::Bind)
                                } else {
                                    Some(PerStmtPhase::Inactive)
                                };
                            }
                            let status = match parse_ready_for_query(frame.payload) {
                                Err(err) => {
                                    stop = PerStmtDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Ok(status) => status,
                            };
                            core_guard.observe_ready(status);
                            remaining_boundaries = remaining_boundaries.saturating_sub(1);
                            if !ring.advance_head() {
                                stop = PerStmtDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "unexpected ReadyForQuery with empty inflight ring",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            cached_layout = None;
                            source_paused = false;
                            delivered_since_yield = delivered_since_yield.saturating_add(1);
                            drained_members = drained_members.saturating_add(1);
                            let item_idx = head_index;
                            head_index = head_index.saturating_add(1);
                            let rows_returned = active.rows_returned;
                            active.rows_returned = 0;
                            active.row_bytes = 0;
                            active.controls = 0;
                            let event = if let Some(dbe) = active.db_error.take() {
                                active.static_tag = None;
                                if active.dynamic_tag.is_some() {
                                    active.dynamic_tag = None;
                                }
                                active.rows_affected = None;
                                PipelineMemberEvent::DatabaseError(dbe)
                            } else {
                                let tag = if let Some(s) = active.static_tag.take() {
                                    Some(CommandTagText::from_static(s))
                                } else {
                                    active.dynamic_tag.take()
                                };
                                PipelineMemberEvent::Completed(QueryCompletion {
                                    tag,
                                    rows_affected: active.rows_affected.take(),
                                    rows_returned,
                                })
                            };
                            match visitor.on_member_done(item_idx, event) {
                                Ok(PipelineControl::Continue) => {
                                    if ring.inflight_len() == 0
                                        || quantum_exhausted
                                        || (drained_members >= coalesce_target
                                            && !source_exhausted
                                            && !admission_stopped)
                                    {
                                        DrainAction::ConsumeAndStop
                                    } else {
                                        DrainAction::Continue
                                    }
                                }
                                Ok(PipelineControl::StopAdmission) => {
                                    stop = PerStmtDrainStop::StopAdmission;
                                    DrainAction::ConsumeAndStop
                                }
                                Err(err) => {
                                    stop = PerStmtDrainStop::LocalErr(err);
                                    DrainAction::ConsumeAndStop
                                }
                            }
                        }
                        _ => {
                            if let Some(phase) = phase_opt {
                                core_guard.set_per_stmt_phase(phase);
                            }
                            core_guard.remaining_boundaries = remaining_boundaries;
                            if !core_guard.advance_query_response(tag) {
                                stop = PerStmtDrainStop::Broken(
                                    core_guard.unexpected_query_response(),
                                );
                                return DrainAction::KeepAndStop;
                            }
                            phase_opt = core_guard.per_stmt_phase();
                            let cold_stop = handle_cold_per_statement_frame(
                                &mut core_guard,
                                frame,
                                &mut active,
                                member_limits.max_control_messages,
                            );
                            if !matches!(cold_stop, PerStmtDrainStop::None) {
                                stop = cold_stop;
                                return DrainAction::ConsumeAndStop;
                            }
                            if quantum_exhausted {
                                DrainAction::ConsumeAndStop
                            } else {
                                DrainAction::Continue
                            }
                        }
                    }
                });
                if let Some(phase) = phase_opt {
                    core_guard.set_per_stmt_phase(phase);
                }
                core_guard.remaining_boundaries = remaining_boundaries;
                let _ = DropGuard::dismiss(core_guard);
                res
            };
            if let Some(rem) = coop_remaining {
                quantum.set_cooperative_remaining(rem);
            }
            if let Err(err) = drain_res {
                discard_staged_with_visitor(transport, ring, visitor);
                core.mark_broken();
                return Err(err);
            }
            match stop {
                PerStmtDrainStop::None => break,
                PerStmtDrainStop::StopAdmission => {
                    admission_stopped = true;
                    discard_staged_with_visitor(transport, ring, visitor);
                    // 若缓冲仍有已发布在途响应且本轮额度未耗尽，继续排空而不必重新经外层等待。
                    continue;
                }
                PerStmtDrainStop::Broken(err) => {
                    discard_staged_with_visitor(transport, ring, visitor);
                    core.mark_broken();
                    transport.as_transport_mut().break_connection();
                    return Err(err);
                }
                PerStmtDrainStop::Immediate(err) => {
                    discard_staged_with_visitor(transport, ring, visitor);
                    return Err(err);
                }
                PerStmtDrainStop::LocalErr(err) => {
                    discard_staged_with_visitor(transport, ring, visitor);
                    return Err(Box::pin(abort_pipeline(
                        transport,
                        core,
                        ring,
                        err,
                        member_limits,
                        on_error,
                        &mut quantum,
                    ))
                    .await);
                }
            }
        }
    }

    flush_trailing_sends(transport, core, None).await
}

/// 组级流水线模式（每组共享单条尾部 `Sync`；`REPEAT = false` 对应严格单组 [`SyncMode::Group`]，
/// `REPEAT = true` 对应显式连续流式组批 [`SyncMode::GroupStream`]）：
/// 1. 组内常规 SQL 错误后自动跳过同组剩余成员并排空至组尾 `ReadyForQuery`，保持连接可复用；
/// 2. 先 `parse_backend` 与 `is_fatal()` 再核算控制帧预算；
/// 3. 以组尾的 `ReadyForQuery` 为实际事务状态。
async fn run_group_window_inner<const MANAGED: bool, const REPEAT: bool, T, V>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    ring: &mut InflightRing,
    layouts: &mut Vec<Option<RowLayout>>,
    options: PipelineOptions,
    visitor: &mut V,
) -> Result<(), Error>
where
    T: WireTransport,
    V: PipelineVisitor,
{
    let PipelineOptions {
        max_inflight,
        member_limits,
        scheduling,
        on_error,
        ..
    } = options;
    let max_group = max_inflight.get();
    let is_cooperative = matches!(scheduling, ExecutionScheduling::Cooperative { .. });
    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut head_index = 0_usize;
    let mut source_exhausted = false;
    let mut admission_stopped = false;
    let mut delivered_since_yield = false;
    let max_req = transport.as_transport().max_request_len();
    let group_encode_limit = max_req.saturating_sub(5);
    let mut layout_cache = LayoutCache::default();

    while !admission_stopped && !source_exhausted && head_index < usize::MAX {
        let max_group = max_group.min(usize::MAX - head_index);
        transport.as_transport_mut().discard_staged();

        let mut source_paused = false;
        let group_supply_err: Option<Error> = {
            let transaction_ended = MANAGED && core.transaction_ended;
            let unwind_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            let mut stage = PipelineStage {
                tx: transport.as_transport_mut().tx_mut(),
                ring,
                registry,
                layouts,
                layout_cache: &mut layout_cache,
                max_columns: member_limits.max_columns,
                encode_limit: group_encode_limit,
                with_sync: false,
                pushed: false,
                auto_published: 0,
                transaction_ended,
            };
            let mut err_out = None;
            while stage.ring.staged_len() < max_group {
                stage.pushed = false;
                stage.auto_published = 0;
                let res = visitor.supply(&mut stage);
                let pushed = stage.pushed;
                let supply = match res {
                    Ok(PipelineSupply::Submitted) if !pushed => Err(Error::InvalidInput(
                        "pipeline source returned Submitted without calling PipelineStage::push",
                    )),
                    Ok(PipelineSupply::Pending | PipelineSupply::Exhausted) if pushed => {
                        Err(Error::InvalidInput(
                            "pipeline source called PipelineStage::push but did not return Submitted",
                        ))
                    }
                    other => other,
                };
                match supply {
                    Ok(PipelineSupply::Submitted) => {}
                    Ok(PipelineSupply::Pending) => {
                        source_paused = true;
                        break;
                    }
                    Ok(PipelineSupply::Exhausted) => {
                        source_exhausted = true;
                        break;
                    }
                    Err(err) => {
                        err_out = Some(err);
                        break;
                    }
                }
            }
            let _ = DropGuard::dismiss(unwind_guard);
            err_out
        };
        if let Some(err) = group_supply_err {
            discard_staged_with_visitor(transport, ring, visitor);
            return Err(flush_trailing_sends_with_error(transport, core, err).await);
        }

        if ring.staged_len() == 0 {
            if is_cooperative && delivered_since_yield && source_paused && !source_exhausted {
                delivered_since_yield = false;
                quantum
                    .yield_now_on_worker(transport.as_transport().owner())
                    .await?;
                continue;
            }
            if source_exhausted || source_paused {
                break;
            }
            continue;
        }

        // 追加整组唯一的一条 Sync 报文并原子发布。
        if let Err(err) = encode_sync(transport.as_transport_mut().stage_mut(), max_req) {
            discard_staged_with_visitor(transport, ring, visitor);
            return Err(flush_trailing_sends_with_error(transport, core, err).await);
        }
        if let Err(err) = transport.as_transport_mut().commit_staged() {
            discard_staged_with_visitor(transport, ring, visitor);
            return Err(flush_trailing_sends_with_error(transport, core, err).await);
        }
        let newly_published = ring.publish_all_staged();
        core.published_query_group(newly_published);
        if newly_published > 0 {
            let unwind_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            visitor.on_publish_staged(newly_published);
            let _ = DropGuard::dismiss(unwind_guard);
        }

        let mut active_rows_returned = 0_usize;
        let mut active_row_bytes = 0_usize;
        let mut controls = 0;
        let mut group_failed = false;
        let mut sync_error = None;

        let uniform_layout: Option<(&RowLayout, bool)> = if layouts.len() == 1 {
            layouts
                .first()
                .and_then(|entry| entry.as_ref())
                .map(|l| (l, l.len() == 1))
        } else {
            None
        };

        while core.remaining_boundaries > 0 {
            if quantum.is_exhausted() {
                delivered_since_yield = false;
                quantum
                    .yield_on_worker(transport.as_transport().owner())
                    .await?;
            }
            let suspended = transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await?;
            quantum.refill_if(suspended);
            if suspended {
                delivered_since_yield = false;
            }

            enum GroupDrainStop {
                None,
                Broken(Error),
                Immediate(Error),
                LocalErr(Error),
            }

            let mut stop = GroupDrainStop::None;
            // 将组相位、剩余成员数、剩余边界与协作额度快照至寄存器局部量。
            let mut phase_opt = core.group_phase();
            let mut remaining_boundaries = core.remaining_boundaries;
            let mut coop_remaining = quantum.cooperative_remaining();
            let drain_res = {
                let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
                let mut cached_layout: Option<(&RowLayout, bool)> = None;
                let res = transport.as_transport_mut().drain_buffered_frames(|frame| {
                    let tag = frame.tag;
                    let quantum_exhausted = if let Some(rem) = coop_remaining.as_mut() {
                        let units =
                            crate::scheduler::byte_work_units(frame.payload.len().saturating_add(5));
                        *rem = rem.saturating_sub(units);
                        *rem == 0
                    } else {
                        false
                    };

                    match (tag, phase_opt) {
                        (b'D', Some((GroupPhase::Execute | GroupPhase::Inactive, _))) => {
                            let (layout, is_single_col) = if let Some(u) = uniform_layout {
                                u
                            } else if let Some(c) = cached_layout {
                                c
                            } else {
                                let Some(layout_idx) = ring.front_inflight() else {
                                    stop = GroupDrainStop::Broken(Error::protocol(
                                        ProtocolError::InvalidField(
                                            "group DataRow with no active member",
                                        ),
                                    ));
                                    return DrainAction::KeepAndStop;
                                };
                                let Some(Some(l)) = layouts.get(usize::from(layout_idx)) else {
                                    stop = GroupDrainStop::Broken(Error::protocol(
                                        ProtocolError::InvalidField(
                                            "DataRow without group pipeline RowDescription",
                                        ),
                                    ));
                                    return DrainAction::KeepAndStop;
                                };
                                let pair = (l, l.len() == 1);
                                cached_layout = Some(pair);
                                pair
                            };
                            let parsed_row = if is_single_col {
                                parse_single_column_data_row(frame.payload)
                            } else {
                                parse_data_row(frame.payload).and_then(|r| {
                                    if r.len() == layout.len() {
                                        Ok(r)
                                    } else {
                                        Err(ProtocolError::InvalidField(
                                            "group DataRow column count mismatch",
                                        ))
                                    }
                                })
                            };
                            match parsed_row {
                                Err(err) => {
                                    stop = GroupDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Ok(data_row) => {
                                    active_rows_returned = active_rows_returned.saturating_add(1);
                                    active_row_bytes =
                                        active_row_bytes.saturating_add(frame.payload.len());
                                    if active_rows_returned > member_limits.max_rows {
                                        stop = GroupDrainStop::LocalErr(Error::Limit(
                                            "group member exceeded max_rows",
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    if active_row_bytes > member_limits.max_row_bytes {
                                        stop = GroupDrainStop::LocalErr(Error::Limit(
                                            "group member exceeded max_row_bytes",
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    match visitor.on_row(head_index, RowView::new(layout, data_row))
                                    {
                                        Ok(PipelineControl::Continue) => {}
                                        Ok(PipelineControl::StopAdmission) => {
                                            admission_stopped = true;
                                        }
                                        Err(err) => {
                                            stop = GroupDrainStop::LocalErr(err);
                                            return DrainAction::ConsumeAndStop;
                                        }
                                    }
                                }
                            }
                            if quantum_exhausted {
                                DrainAction::ConsumeAndStop
                            } else {
                                DrainAction::Continue
                            }
                        }
                        (b'2', Some((GroupPhase::Bind | GroupPhase::Inactive, n))) => {
                            if let Some((GroupPhase::Bind, _)) = phase_opt {
                                phase_opt = Some((GroupPhase::Execute, n));
                            }
                            if !frame.payload.is_empty() {
                                stop = GroupDrainStop::Broken(Error::protocol(
                                    ProtocolError::TrailingBytes("BindComplete"),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if let Some(err) =
                                charge_control(member_limits.max_control_messages, &mut controls)
                            {
                                stop = GroupDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            if quantum_exhausted {
                                DrainAction::ConsumeAndStop
                            } else {
                                DrainAction::Continue
                            }
                        }
                        (b'C', Some((GroupPhase::Execute, n))) if n >= 1 => {
                            phase_opt = if n > 1 {
                                Some((GroupPhase::Bind, n - 1))
                            } else {
                                Some((GroupPhase::Ready, 0))
                            };
                            let cc = match parse_command_complete(frame.payload) {
                                Err(err) => {
                                    stop = GroupDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Ok(cc) => cc,
                            };
                            if cc.static_tag.is_none() && cc.tag.invalidates_statements() {
                                registry.clear_all();
                            }
                            if !ring.advance_head() {
                                stop = GroupDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField("unexpected group CommandComplete"),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            cached_layout = None;
                            let rows_returned = active_rows_returned;
                            active_rows_returned = 0;
                            active_row_bytes = 0;
                            let item_idx = head_index;
                            head_index = head_index.saturating_add(1);
                            if let Some(err) =
                                charge_control(member_limits.max_control_messages, &mut controls)
                            {
                                stop = GroupDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            delivered_since_yield = true;
                            controls = 0;
                            let tag = if let Some(s) = cc.static_tag {
                                Some(CommandTagText::from_static(s))
                            } else {
                                Some(CommandTagText::from_static_or_str(None, cc.raw))
                            };
                            let event = PipelineMemberEvent::Completed(QueryCompletion {
                                tag,
                                rows_affected: cc.tag.rows_affected(),
                                rows_returned,
                            });
                            match visitor.on_member_done(item_idx, event) {
                                Ok(PipelineControl::Continue) => {}
                                Ok(PipelineControl::StopAdmission) => {
                                    admission_stopped = true;
                                }
                                Err(err) => {
                                    stop = GroupDrainStop::LocalErr(err);
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                            if quantum_exhausted {
                                DrainAction::ConsumeAndStop
                            } else {
                                DrainAction::Continue
                            }
                        }
                        (b'Z', Some((GroupPhase::Ready | GroupPhase::Inactive, _))) => {
                            if let Some((GroupPhase::Ready, _)) = phase_opt {
                                phase_opt = if remaining_boundaries > 1 {
                                    Some((GroupPhase::Bind, 1))
                                } else {
                                    Some((GroupPhase::Inactive, 0))
                                };
                            }
                            let status = match parse_ready_for_query(frame.payload) {
                                Err(err) => {
                                    stop = GroupDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Ok(status) => status,
                            };
                            if ring.inflight_len() != 0 {
                                stop = GroupDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "premature ReadyForQuery before all group members completed",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            core_guard.observe_ready(status);
                            remaining_boundaries = remaining_boundaries.saturating_sub(1);
                            DrainAction::ConsumeAndStop
                        }
                        _ => {
                            if let Some((phase, n)) = phase_opt {
                                core_guard.set_group_phase(phase, n);
                            }
                            core_guard.remaining_boundaries = remaining_boundaries;
                            if !core_guard.advance_query_response(tag) {
                                stop =
                                    GroupDrainStop::Broken(core_guard.unexpected_query_response());
                                return DrainAction::KeepAndStop;
                            }
                            phase_opt = core_guard.group_phase();
                            let msg = match parse_backend(frame) {
                                Err(err) => {
                                    stop = GroupDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Ok(msg) => msg,
                            };
                            match core_guard.handle_async_message(&msg) {
                                Err(err) => {
                                    stop = if core_guard.broken {
                                        GroupDrainStop::Broken(err)
                                    } else {
                                        GroupDrainStop::Immediate(err)
                                    };
                                    DrainAction::ConsumeAndStop
                                }
                                Ok(true) => {
                                    if let Some(err) = charge_control(
                                        member_limits.max_control_messages,
                                        &mut controls,
                                    ) {
                                        stop = GroupDrainStop::LocalErr(err);
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    if quantum_exhausted {
                                        DrainAction::ConsumeAndStop
                                    } else {
                                        DrainAction::Continue
                                    }
                                }
                                Ok(false) => match msg {
                                    BackendMessage::ErrorResponse(err) => {
                                        let dbe = DatabaseError::from_response(err);
                                        if dbe.is_fatal() {
                                            stop = GroupDrainStop::Broken(Error::Database(dbe));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        if ring.advance_head() {
                                            cached_layout = None;
                                            group_failed = true;
                                            active_rows_returned = 0;
                                            active_row_bytes = 0;
                                            let failed_idx = head_index;
                                            head_index = head_index.saturating_add(1);
                                            delivered_since_yield = true;
                                            controls = 0;
                                            match visitor.on_member_done(
                                                failed_idx,
                                                PipelineMemberEvent::DatabaseError(dbe),
                                            ) {
                                                Err(err) => {
                                                    stop = GroupDrainStop::LocalErr(err);
                                                    return DrainAction::ConsumeAndStop;
                                                }
                                                Ok(ctrl) => {
                                                    if ctrl == PipelineControl::StopAdmission {
                                                        admission_stopped = true;
                                                    }
                                                    while ring.advance_head() {
                                                        let skipped_idx = head_index;
                                                        head_index = head_index.saturating_add(1);
                                                        match visitor.on_member_done(
                                                            skipped_idx,
                                                            PipelineMemberEvent::Skipped,
                                                        ) {
                                                            Ok(PipelineControl::Continue) => {}
                                                            Ok(PipelineControl::StopAdmission) => {
                                                                admission_stopped = true;
                                                            }
                                                            Err(err) => {
                                                                stop =
                                                                    GroupDrainStop::LocalErr(err);
                                                                return DrainAction::ConsumeAndStop;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if quantum_exhausted {
                                                DrainAction::ConsumeAndStop
                                            } else {
                                                DrainAction::Continue
                                            }
                                        } else if group_failed || sync_error.is_some() {
                                            let reason = if group_failed {
                                                "unexpected ErrorResponse after group failure"
                                            } else {
                                                "multiple errors at group Sync"
                                            };
                                            stop = GroupDrainStop::Broken(Error::protocol(
                                                ProtocolError::InvalidField(reason),
                                            ));
                                            DrainAction::ConsumeAndStop
                                        } else {
                                            // 隐式事务在 Sync 处提交，延迟约束可在最后一个 CommandComplete 后报错。
                                            sync_error = Some(dbe);
                                            if quantum_exhausted {
                                                DrainAction::ConsumeAndStop
                                            } else {
                                                DrainAction::Continue
                                            }
                                        }
                                    }
                                    BackendMessage::EmptyQueryResponse => {
                                        if !ring.advance_head() {
                                            stop = GroupDrainStop::Broken(Error::protocol(
                                                ProtocolError::InvalidField(
                                                    "unexpected group EmptyQueryResponse",
                                                ),
                                            ));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        cached_layout = None;
                                        let rows_returned = active_rows_returned;
                                        active_rows_returned = 0;
                                        active_row_bytes = 0;
                                        let item_idx = head_index;
                                        head_index = head_index.saturating_add(1);
                                        if let Some(err) = charge_control(
                                            member_limits.max_control_messages,
                                            &mut controls,
                                        ) {
                                            stop = GroupDrainStop::LocalErr(err);
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        delivered_since_yield = true;
                                        controls = 0;
                                        let event =
                                            PipelineMemberEvent::Completed(QueryCompletion {
                                                tag: None,
                                                rows_affected: None,
                                                rows_returned,
                                            });
                                        match visitor.on_member_done(item_idx, event) {
                                            Ok(PipelineControl::Continue) => {}
                                            Ok(PipelineControl::StopAdmission) => {
                                                admission_stopped = true;
                                            }
                                            Err(err) => {
                                                stop = GroupDrainStop::LocalErr(err);
                                                return DrainAction::ConsumeAndStop;
                                            }
                                        }
                                        if quantum_exhausted {
                                            DrainAction::ConsumeAndStop
                                        } else {
                                            DrainAction::Continue
                                        }
                                    }
                                    _ => {
                                        stop = GroupDrainStop::Broken(Error::protocol(
                                            ProtocolError::InvalidField(
                                                "unexpected message in group pipeline",
                                            ),
                                        ));
                                        DrainAction::ConsumeAndStop
                                    }
                                },
                            }
                        }
                    }
                });
                if let Some((phase, n)) = phase_opt {
                    core_guard.set_group_phase(phase, n);
                }
                core_guard.remaining_boundaries = remaining_boundaries;
                let _ = DropGuard::dismiss(core_guard);
                res
            };
            if let Some(rem) = coop_remaining {
                quantum.set_cooperative_remaining(rem);
            }
            if let Err(err) = drain_res {
                core.mark_broken();
                return Err(err);
            }
            match stop {
                GroupDrainStop::None => {}
                GroupDrainStop::Broken(err) => {
                    core.mark_broken();
                    transport.as_transport_mut().break_connection();
                    return Err(err);
                }
                GroupDrainStop::Immediate(err) => return Err(err),
                GroupDrainStop::LocalErr(err) => {
                    return Err(Box::pin(abort_pipeline(
                        transport,
                        core,
                        ring,
                        err,
                        member_limits,
                        on_error,
                        &mut quantum,
                    ))
                    .await);
                }
            }
        }
        if let Some(err) = sync_error {
            return flush_trailing_sends(transport, core, Some(err)).await;
        }
        if !REPEAT {
            break;
        }
    }

    flush_trailing_sends(transport, core, None).await
}

#[inline]
fn encode_pipeline_request(
    tx: &mut TxRing,
    statement: &PreparedStatement,
    params: &[Parameter<'_>],
    with_sync: bool,
    max_req: usize,
    allow_buffer_full: bool,
) -> Result<bool, Error> {
    let formats: &ResultFormats = &statement.result_formats;
    let read_offset = tx.tail_read_offset();
    let buf = tx.stage_mut();
    let before = buf.len();
    let res = encode_prepared_bind_execute_staged(
        buf,
        allow_buffer_full.then_some(read_offset),
        &statement.name,
        params,
        formats,
        with_sync,
        max_req,
    );
    if res.is_err() {
        buf.truncate(before);
    }
    res
}

#[inline]
fn publish_per_statement_staged<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    ring: &mut InflightRing,
) -> Result<usize, Error> {
    if ring.staged_len() == 0 {
        return Ok(0);
    }
    match transport.as_transport_mut().commit_staged() {
        Ok(_) => {
            let newly_published = ring.publish_all_staged();
            core.published_query_cycles(newly_published);
            Ok(newly_published)
        }
        Err(Error::Busy) => Ok(0),
        Err(err) => Err(err),
    }
}

#[cold]
async fn abort_pipeline<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    ring: &mut InflightRing,
    primary: Error,
    member_limits: QueryLimits,
    on_error: OnError,
    quantum: &mut ExecutionQuantum,
) -> Error {
    // 不发布私有暂存字节，O(1) 丢弃。
    let _ = ring.discard_staged();
    transport.as_transport_mut().discard_staged();

    if core.remaining_boundaries == 0 {
        return primary;
    }
    match on_error {
        OnError::DrainToReady => {
            let remaining_members = ring.inflight_len().max(core.remaining_boundaries).max(1);
            let mut drain_limits = member_limits;
            drain_limits.max_rows = member_limits.max_rows.saturating_mul(remaining_members);
            drain_limits.max_row_bytes = member_limits
                .max_row_bytes
                .saturating_mul(remaining_members);
            drain_limits.max_control_messages = member_limits
                .max_control_messages
                .saturating_mul(remaining_members);
            match drain_to_ready(transport, core, drain_limits, quantum).await {
                Ok(()) => primary,
                Err(cleanup) => {
                    core.mark_discard_only();
                    Error::Cleanup {
                        primary: Box::new(primary),
                        cleanup: Box::new(cleanup),
                    }
                }
            }
        }
        OnError::RecoverExplicitly => primary,
        OnError::Discard => {
            core.mark_discard_only();
            primary
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;
    use crate::{config::StatementLimits, wire::StatementName};

    fn make_named_stmt(reg: &mut StatementRegistry) -> PreparedStatement {
        let id = reg.allocate_id().unwrap();
        let slot_idx = reg.register(id, 32).unwrap();
        PreparedStatement {
            conn_id: reg.conn_id,
            id,
            slot_idx,
            name: StatementName::numbered(id),
            storage: PreparedStatementStorage::Named,
            param_oids: crate::client::statement::ParamOids::EMPTY,
            layout: RowLayout::empty(),
            has_rows: false,
            result_formats: ResultFormats::BINARY,
            metadata_bytes: 32,
        }
    }

    fn make_distinct_stmt(reg: &mut StatementRegistry) -> PreparedStatement {
        let mut stmt = make_named_stmt(reg);
        stmt.layout = RowLayout::from_columns(vec![crate::result::Column {
            name: "v".into(),
            table_oid: 0,
            column_attr: 0,
            type_oid: crate::types::Oid::INT4,
            type_size: 4,
            type_modifier: -1,
            format: crate::types::Format::Binary,
        }]);
        stmt.has_rows = true;
        stmt
    }

    #[test]
    fn layout_hints_validate_ownership_and_current_layout_after_slot_reuse() {
        let limits = StatementLimits {
            max_layout_hint_slots: 256,
            ..StatementLimits::standard()
        };
        let mut reg = StatementRegistry::new(7, limits);
        let mut statements: Vec<_> = (0..12).map(|_| make_distinct_stmt(&mut reg)).collect();
        let mut cache = LayoutCache::default();
        let mut layouts = Vec::new();

        for pass in 0..3 {
            for stmt in &statements {
                let index = cache.resolve(&mut reg, stmt, &mut layouts, 16).unwrap();
                assert!(
                    layouts
                        .get(usize::from(index))
                        .unwrap()
                        .as_ref()
                        .unwrap()
                        .ptr_eq(&stmt.layout)
                );
            }
            if pass == 0 {
                assert!(reg.layout_hints.is_empty());
            }
        }
        assert!(!reg.layout_hints.is_empty());

        // 同一连接的下一次流水线可以用完全相反的顺序驻留布局。
        cache = LayoutCache::default();
        layouts.clear();
        statements.reverse();
        for stmt in &statements {
            let index = cache.resolve(&mut reg, stmt, &mut layouts, 16).unwrap();
            assert!(
                layouts
                    .get(usize::from(index))
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .ptr_eq(&stmt.layout)
            );
        }
        let removed = statements.pop().unwrap();
        reg.remove(removed.slot_idx, removed.id);
        let mut replacement = make_named_stmt(&mut reg);
        assert_eq!(removed.slot_idx, replacement.slot_idx);
        assert!(matches!(
            cache.resolve(&mut reg, &removed, &mut layouts, 16),
            Err(Error::InvalidInput(_))
        ));

        // 两条有效语句共享一个布局时只保留一个驻留项。
        let shared = statements.first().unwrap().layout.clone();
        replacement.layout = shared.clone();
        replacement.has_rows = true;
        let before = layouts.len();
        let index = cache
            .resolve(&mut reg, &replacement, &mut layouts, 16)
            .unwrap();
        assert!(
            layouts
                .get(usize::from(index))
                .unwrap()
                .as_ref()
                .unwrap()
                .ptr_eq(&shared)
        );
        assert_eq!(layouts.len(), before);

        let mut foreign = replacement.clone();
        foreign.conn_id += 1;
        assert!(matches!(
            cache.resolve(&mut reg, &foreign, &mut layouts, 16),
            Err(Error::InvalidInput(_))
        ));
        reg.clear_all();
        assert_eq!(reg.layout_hints.capacity(), 0);
        assert!(matches!(
            cache.resolve(&mut reg, &replacement, &mut layouts, 16),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn mixed_layout_index_respects_zero_and_non_power_of_two_budgets() {
        assert_eq!(StatementLimits::standard().max_layout_hint_slots, 0);
        for budget in [0, 1, 3] {
            let limits = StatementLimits {
                max_layout_hint_slots: budget,
                ..StatementLimits::standard()
            };
            let mut reg = StatementRegistry::new(7, limits);
            let stmts: Vec<_> = (0..12).map(|_| make_distinct_stmt(&mut reg)).collect();
            let mut layouts = Vec::new();
            let mut cache = LayoutCache::default();
            for round in 0..4 {
                for stmt in &stmts {
                    let idx = cache.resolve(&mut reg, stmt, &mut layouts, 16).unwrap();
                    assert!(
                        layouts
                            .get(usize::from(idx))
                            .unwrap()
                            .as_ref()
                            .unwrap()
                            .ptr_eq(&stmt.layout)
                    );
                }
                if round == 0 || budget == 0 {
                    assert_eq!(reg.layout_hints.capacity(), 0);
                }
                assert!(reg.layout_hints.len() <= budget);
            }
            assert_eq!(reg.layout_hints.len(), budget);
        }
    }

    #[test]
    fn sparse_statement_slots_do_not_allocate_dense_hints() {
        let limits = StatementLimits {
            max_layout_hint_slots: 256,
            ..StatementLimits::standard()
        };
        let mut reg = StatementRegistry::new(7, limits);
        for _ in 0..64 {
            drop(make_named_stmt(&mut reg));
        }
        let stmts: Vec<_> = (0..12).map(|_| make_distinct_stmt(&mut reg)).collect();
        let mut cache = LayoutCache::default();
        let mut layouts = Vec::new();
        for _ in 0..3 {
            for stmt in &stmts {
                let index = cache.resolve(&mut reg, stmt, &mut layouts, 16).unwrap();
                assert!(
                    layouts
                        .get(usize::from(index))
                        .unwrap()
                        .as_ref()
                        .unwrap()
                        .ptr_eq(&stmt.layout)
                );
            }
        }
        assert_eq!(reg.layout_hints.capacity(), 0);
    }

    #[test]
    fn layout_cache_holds_eight_alternating_statements_and_invalidates_on_generation() {
        assert!(size_of::<LayoutCache>() <= 96);
        assert_eq!(size_of::<StatementName>(), 26);
        let mut reg = StatementRegistry::new(7, StatementLimits::standard());
        let stmts: Vec<PreparedStatement> = (0..9).map(|_| make_named_stmt(&mut reg)).collect();
        let mut cache = LayoutCache::default();
        let mut layouts = Vec::new();

        // 8 条不同语句交替解析应全部命中 8 槽内联缓存（next_evict 维持在 8 不再增长）。
        for round in 0..3 {
            for (idx, stmt) in stmts.iter().take(8).enumerate() {
                let layout_idx = cache.resolve(&mut reg, stmt, &mut layouts, 16).unwrap();
                assert_eq!(
                    layout_idx, 0,
                    "第 {round} 轮第 {idx} 条语句应复用同一空布局"
                );
            }
        }
        assert_eq!(cache.next_evict, 8);

        // 第 9 条语句触发环形替换。
        let _ = cache
            .resolve(&mut reg, stmts.get(8).unwrap(), &mut layouts, 16)
            .unwrap();
        assert_eq!(cache.next_evict, 9);

        // 注册表清空推进代次后，旧语句即使仍在缓存槽内也必须立刻被拒绝。
        reg.clear_all();
        assert!(matches!(
            cache.resolve(&mut reg, stmts.first().unwrap(), &mut layouts, 16),
            Err(Error::InvalidInput(_))
        ));
    }
}
