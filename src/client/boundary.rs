//! 连接复用状态机、异步通知队列与统一协议同步边界排空恢复。

use std::collections::VecDeque;

use crate::{
    Error,
    client::{
        auth::{ParameterBudget, ServerInfo},
        pipeline::InflightRing,
        statement::StatementRegistry,
    },
    config::{ConnectionOptions, NotificationPolicy, QueryLimits, count_control},
    error::DatabaseError,
    result::RowLayout,
    scheduler::ExecutionQuantum,
    transport::{ByteDriver, DrainAction, Transport, WireTransport},
    wire::{
        BackendMessage, CommandTag, ProtocolError, TransactionStatus, common_command_tag,
        encode_simple_query, parse_backend, parse_command_complete, parse_command_tag,
    },
};

/// 连接当前是否可安全复用的权威三态判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReuseState {
    /// 协议处于完整空闲边界（无未消费响应、无未发字节、无活跃事务/子对象），可直接复用。
    ProtocolIdle,
    /// 连接仍存活但有未排空的在途响应或未完结事务，调用恢复或回滚后可恢复复用。
    Recoverable,
    /// 连接已损坏、协议错乱、收到服务端 `FATAL` 或已被标记丢弃，必须关闭并新建连接。
    DiscardOnly,
}

/// 服务端 `NotificationResponse` 异步通知。
#[derive(Clone, PartialEq, Eq)]
pub struct Notification {
    /// 发出 `NOTIFY` 的后端进程号。
    pub process_id: i32,
    /// 通道名。
    pub channel: String,
    /// 通知载荷。
    pub payload: String,
}

impl std::fmt::Debug for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notification")
            .field("process_id", &self.process_id)
            .field("channel_len", &self.channel.len())
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// 连接保存 COPY 尾部的期望帧，交回句柄或取消排空 Future 后仍须完成同一次交换。
#[derive(Debug, Clone, Copy)]
pub(super) enum CopyResponse {
    Data,
    Command,
    Abort,
    Ready,
}

/// 查询、流水线和关闭请求的应答阶段随连接保留，以便中断后继续核对完整应答。
#[derive(Debug, Clone, Copy)]
enum QueryResponse {
    Inactive,
    SimpleStart,
    SimpleRows,
    SimpleBetween,
    PrepareParse,
    PrepareParameters,
    PrepareLayout,
    PrepareReady,
    Copy(CopyResponse),
    Bind(usize),
    Execute(usize),
    BindNoData,
    ExecuteNoData,
    PortalData,
    Close(usize),
    Ready,
}

/// 单语句流水线热排空循环的 1 字节紧凑寄存器相位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PerStmtPhase {
    Bind,
    Execute,
    Ready,
    Inactive,
}

/// 组流水线热排空循环的 1 字节紧凑寄存器相位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GroupPhase {
    Bind,
    Execute,
    Ready,
    Inactive,
}

/// 连接冷态协议元数据（建连时一次性装箱，使热路径 [`ProtocolCore`] 核心字段紧致落入单个缓存行）。
#[derive(Debug)]
struct ProtocolCold {
    server_info: ServerInfo,
    parameter_budget: ParameterBudget,
    management_control_limit: usize,
    notifications: VecDeque<Notification>,
    notification_policy: NotificationPolicy,
    /// 连接内复用的 2 字节/槽定长流水线在途追踪环，消除每次 `pipeline_window` 的堆分配。
    pipeline_ring: InflightRing,
    /// 连接内复用的流水线列布局驻留表，避免逐条请求与跨次流水线重复克隆 `RowLayout` 原子引用计数。
    pipeline_layouts: Vec<Option<RowLayout>>,
    /// 与 [`Self::pipeline_layouts`] 绑定的注册表代次，代次变化时自动失效重建。
    pipeline_layouts_generation: u64,
}

/// 跨查询/流水线/事务/COPY 共享的连接核心协议状态（严格控制在单个 64 字节缓存行内）。
#[derive(Debug)]
pub(crate) struct ProtocolCore {
    pub(crate) remaining_boundaries: usize,
    query_response: QueryResponse,
    pub(crate) tx_status: TransactionStatus,
    /// 从最近一次创建事务句柄起，服务端是否已报告该事务结束。
    pub(super) transaction_ended: bool,
    /// 活跃的 COPY 或未提交同步边界的命名游标独占连接，遗忘子句柄时仍禁止复用。
    pub(super) exclusive_exchange: bool,
    pub(crate) broken: bool,
    pub(crate) discard_only: bool,
    /// 在没有注册表借用的响应排空或游标操作中收到了服务端清空全部语句的确认。
    pub(super) statements_invalidated: bool,
    cold: Box<ProtocolCold>,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<ProtocolCore>() <= 64);
};

impl ProtocolCore {
    pub(crate) fn new(
        server_info: ServerInfo,
        tx_status: TransactionStatus,
        options: &ConnectionOptions,
        parameter_budget: ParameterBudget,
    ) -> Self {
        Self {
            remaining_boundaries: 0,
            query_response: QueryResponse::Inactive,
            tx_status,
            transaction_ended: false,
            exclusive_exchange: false,
            broken: false,
            discard_only: false,
            statements_invalidated: false,
            cold: Box::new(ProtocolCold {
                server_info,
                parameter_budget,
                management_control_limit: options.query_limits.max_control_messages,
                notifications: VecDeque::new(),
                notification_policy: options.notification_policy,
                pipeline_ring: InflightRing::empty(),
                pipeline_layouts: Vec::new(),
                pipeline_layouts_generation: 0,
            }),
        }
    }

    #[inline]
    pub(super) fn take_pipeline_caches(
        &mut self,
        current_gen: u64,
    ) -> (InflightRing, Vec<Option<RowLayout>>) {
        let cold = &mut *self.cold;
        let ring = std::mem::replace(&mut cold.pipeline_ring, InflightRing::empty());
        let mut layouts = std::mem::take(&mut cold.pipeline_layouts);
        if cold.pipeline_layouts_generation != current_gen || layouts.len() > 64 {
            layouts.clear();
            cold.pipeline_layouts_generation = current_gen;
        }
        (ring, layouts)
    }

    #[inline]
    pub(super) fn restore_pipeline_caches(
        &mut self,
        mut ring: InflightRing,
        mut layouts: Vec<Option<RowLayout>>,
    ) {
        ring.reset_empty();
        let cold = &mut *self.cold;
        if layouts.len() > 64 {
            layouts.clear();
            cold.pipeline_layouts_generation = 0;
        }
        cold.pipeline_ring = ring;
        cold.pipeline_layouts = layouts;
    }

    #[inline]
    pub(crate) fn server_info(&self) -> &ServerInfo {
        &self.cold.server_info
    }

    #[inline]
    pub(crate) fn notifications(&self) -> &VecDeque<Notification> {
        &self.cold.notifications
    }

    #[inline]
    pub(crate) fn notifications_mut(&mut self) -> &mut VecDeque<Notification> {
        &mut self.cold.notifications
    }

    #[inline]
    pub(super) fn has_pending_exchange(&self) -> bool {
        self.remaining_boundaries != 0 || self.exclusive_exchange
    }

    #[inline]
    pub(super) fn observe_ready(&mut self, status: TransactionStatus) {
        self.tx_status = status;
        self.transaction_ended |= status == TransactionStatus::Idle;
    }

    #[inline]
    pub(super) fn published_single_query(&mut self, has_rows: bool) {
        self.remaining_boundaries = 1;
        self.query_response = if has_rows {
            QueryResponse::Bind(1)
        } else {
            QueryResponse::BindNoData
        };
    }

    #[inline]
    pub(super) fn published_query_cycles(&mut self, count: usize) {
        if self.remaining_boundaries == 0 {
            self.query_response = QueryResponse::Bind(1);
        }
        self.remaining_boundaries += count;
    }

    #[inline]
    pub(super) fn published_query_group(&mut self, members: usize) {
        self.remaining_boundaries = 1;
        self.query_response = QueryResponse::Bind(members);
    }

    pub(super) fn submitted_prepares(&mut self, count: usize) {
        self.remaining_boundaries = count;
        self.query_response = QueryResponse::PrepareParse;
    }

    pub(super) fn submitted_closes(&mut self, count: usize) {
        self.remaining_boundaries = 1;
        self.query_response = QueryResponse::Close(count);
    }

    pub(super) fn submitted_portal_cleanup(&mut self, server_rejected: bool) {
        self.exclusive_exchange = false;
        self.remaining_boundaries = 1;
        // Bind 或 Execute 失败后服务端只处理下一条 Sync。正常关闭须先收齐 Execute 尾部。
        self.query_response = if server_rejected {
            QueryResponse::Ready
        } else {
            QueryResponse::PortalData
        };
    }

    /// 将 `QueryResponse` 快照为单语句流水线 1 字节紧凑相位，供 `drain_buffered_frames` 在寄存器内单跳推进。
    #[inline(always)]
    pub(super) fn per_stmt_phase(&self) -> Option<PerStmtPhase> {
        match self.query_response {
            QueryResponse::Bind(1) => Some(PerStmtPhase::Bind),
            QueryResponse::Execute(1) => Some(PerStmtPhase::Execute),
            QueryResponse::Ready => Some(PerStmtPhase::Ready),
            QueryResponse::Inactive => Some(PerStmtPhase::Inactive),
            _ => None,
        }
    }

    /// 将寄存器内推进后的单语句流水线相位一次性回写至 `ProtocolCore`。
    #[inline(always)]
    pub(super) fn set_per_stmt_phase(&mut self, phase: PerStmtPhase) {
        self.query_response = match phase {
            PerStmtPhase::Bind => QueryResponse::Bind(1),
            PerStmtPhase::Execute => QueryResponse::Execute(1),
            PerStmtPhase::Ready => QueryResponse::Ready,
            PerStmtPhase::Inactive => QueryResponse::Inactive,
        };
    }

    /// 将 `QueryResponse` 快照为组流水线 1 字节紧凑相位与剩余成员数。
    #[inline(always)]
    pub(super) fn group_phase(&self) -> Option<(GroupPhase, usize)> {
        match self.query_response {
            QueryResponse::Bind(n) => Some((GroupPhase::Bind, n)),
            QueryResponse::Execute(n) => Some((GroupPhase::Execute, n)),
            QueryResponse::Ready => Some((GroupPhase::Ready, 0)),
            QueryResponse::Inactive => Some((GroupPhase::Inactive, 0)),
            _ => None,
        }
    }

    /// 将寄存器内推进后的组流水线相位与剩余成员数一次性回写至 `ProtocolCore`。
    #[inline(always)]
    pub(super) fn set_group_phase(&mut self, phase: GroupPhase, remaining_members: usize) {
        self.query_response = match phase {
            GroupPhase::Bind => QueryResponse::Bind(remaining_members),
            GroupPhase::Execute => QueryResponse::Execute(remaining_members),
            GroupPhase::Ready => QueryResponse::Ready,
            GroupPhase::Inactive => QueryResponse::Inactive,
        };
    }

    /// 校验并推进查询应答顺序状态机；返回 `true` 表示合法，`false` 表示顺序违反协议。
    #[inline(always)]
    pub(super) fn advance_query_response(&mut self, tag: u8) -> bool {
        use QueryResponse::{
            Bind, Close, Execute, Inactive, PortalData, PrepareLayout, PrepareParameters,
            PrepareParse, PrepareReady, Ready, SimpleBetween, SimpleRows, SimpleStart,
        };
        self.query_response = match (self.query_response, tag) {
            (Inactive, _)
            | (_, b'A' | b'N' | b'S')
            | (Execute(_) | PortalData | SimpleRows, b'D') => {
                return true;
            }
            (SimpleStart | SimpleBetween, b'T') => SimpleRows,
            (SimpleStart | SimpleRows | SimpleBetween, b'C') => SimpleBetween,
            (SimpleStart, b'I') => Ready,
            (SimpleBetween, b'Z') => Inactive,
            // Describe('S') 的参数与行描述必须在同一 Sync 边界内收齐；取消读取后也保留当前阶段。
            (PrepareParse, b'1') => PrepareParameters,
            (PrepareParameters, b't') => PrepareLayout,
            (PrepareLayout, b'T' | b'n')
            | (PrepareParse | PrepareParameters | PrepareLayout | PrepareReady, b'E') => {
                PrepareReady
            }
            (PrepareReady, b'Z') if self.remaining_boundaries > 1 => PrepareParse,
            (PrepareReady, b'Z') => Inactive,
            // 交给 COPY 入口确认方向，再安装本交换的应答阶段。
            (SimpleStart, b'G' | b'H') => Inactive,
            (QueryResponse::BindNoData, b'2') => QueryResponse::ExecuteNoData,
            (QueryResponse::ExecuteNoData, b'C' | b'I') => Ready,
            (Bind(n), b'2') => Execute(n),
            (Execute(1), b'C' | b'I') | (Close(1), b'3') => Ready,
            (Execute(n), b'C' | b'I') if n > 1 => Bind(n - 1),
            (Close(n), b'3') if n > 1 => Close(n - 1),
            (PortalData, b'C' | b'I' | b's') => Close(1),
            (Close(_), b'E') => {
                // 服务端跳过本批剩余 Close；本地句柄已失效，关闭连接以回收无法确认的服务端对象。
                self.mark_discard_only();
                Ready
            }
            (_, b'E') => Ready,
            (Ready, b'Z') if self.remaining_boundaries > 1 => Bind(1),
            (Ready, b'Z') => Inactive,
            _ => return false,
        };
        true
    }

    /// 返回当前单次预备查询是否正处于可连续接收 `DataRow` 的 `Execute(1)` 阶段。
    #[inline(always)]
    pub(super) const fn is_expecting_single_execute_rows(&self) -> bool {
        matches!(self.query_response, QueryResponse::Execute(1))
    }

    #[cold]
    #[inline(never)]
    pub(super) fn unexpected_query_response(&mut self) -> Error {
        self.mark_broken();
        Error::protocol(ProtocolError::InvalidField(
            "unexpected query response order",
        ))
    }

    #[inline(always)]
    pub(super) fn check_query_response(&mut self, tag: u8) -> Result<(), Error> {
        if self.advance_query_response(tag) {
            Ok(())
        } else {
            Err(self.unexpected_query_response())
        }
    }

    /// 管理命令越限后不能继续依赖对象创建、订阅或取消的结果，直接结束该连接的可复用生命周期。
    ///
    /// 首条非致命 `ErrorResponse`（`!had_nonfatal_error`）不计入控制预算，避免满额后丢失数据库诊断；
    /// 重复错误帧及 `CopyFail` 预期错误应答（传 `had_nonfatal_error = true`）仍受预算约束。
    pub(super) fn charge_management(
        &mut self,
        controls: &mut usize,
        tag: u8,
        had_nonfatal_error: bool,
    ) -> Result<(), Error> {
        self.charge_control_limit(
            self.cold.management_control_limit,
            controls,
            tag,
            had_nonfatal_error,
        )
    }

    /// 构造默认管理命令控制上限对应的排空上下文。
    #[inline]
    pub(super) fn management_drain(
        &self,
        spent: usize,
        seen_nonfatal_error: bool,
    ) -> ManagementDrain {
        ManagementDrain {
            limit: self.cold.management_control_limit,
            spent,
            seen_nonfatal_error,
        }
    }

    /// 按显式控制消息上限计费，超限时退役连接（用于带单次限额覆盖的游标操作）。
    pub(super) fn charge_control_limit(
        &mut self,
        limit: usize,
        controls: &mut usize,
        tag: u8,
        had_nonfatal_error: bool,
    ) -> Result<(), Error> {
        if tag == b'E' && !had_nonfatal_error {
            return Ok(());
        }
        if let Some(error) = count_control(limit, controls, tag) {
            self.mark_discard_only();
            return Err(error);
        }
        Ok(())
    }

    /// 空闲边界裁剪协议状态机内部复用缓冲（流水线在途环、列布局驻留表与空通知队列）。
    pub(super) fn trim_caches(&mut self) {
        let cold = &mut *self.cold;
        cold.pipeline_ring = InflightRing::empty();
        cold.pipeline_layouts = Vec::new();
        cold.pipeline_layouts_generation = 0;
        if cold.notifications.is_empty() {
            cold.notifications = VecDeque::new();
        } else {
            cold.notifications.shrink_to_fit();
        }
    }

    pub(super) fn expect_copy_response(&mut self, phase: CopyResponse) {
        self.query_response = QueryResponse::Copy(phase);
    }

    #[inline]
    pub(super) fn accepts_copy_data(&self) -> bool {
        matches!(self.query_response, QueryResponse::Copy(CopyResponse::Data))
    }

    #[inline]
    pub(super) fn check_copy_data(&self) -> Result<(), ProtocolError> {
        if self.accepts_copy_data() {
            Ok(())
        } else {
            Err(ProtocolError::InvalidField("CopyData after COPY OUT ended"))
        }
    }

    /// COPY OUT 从数据阶段进入命令阶段；正常 COPY IN 从命令阶段开始。
    /// `CopyFail` 必须先收到 `ErrorResponse`。普通 SQL 错误和成功的 COPY 行数标签均以 `ReadyForQuery` 收尾。
    pub(super) fn observe_copy_message(
        &mut self,
        msg: &BackendMessage<'_>,
    ) -> Result<Option<u64>, ProtocolError> {
        use CopyResponse::{Abort, Command, Data, Ready};
        use QueryResponse::Copy;
        let next = match (self.query_response, msg) {
            (
                Copy(_),
                BackendMessage::NoticeResponse(_)
                | BackendMessage::NotificationResponse { .. }
                | BackendMessage::ParameterStatus { .. },
            )
            | (Copy(Data), BackendMessage::CopyData(_)) => return Ok(None),
            (Copy(Data), BackendMessage::CopyDone) => Copy(Command),
            (Copy(Command), BackendMessage::CommandComplete(tag)) => {
                let CommandTag::Copy(rows) = parse_command_tag(tag)? else {
                    return Err(ProtocolError::InvalidField(
                        "unexpected COPY command completion",
                    ));
                };
                self.query_response = Copy(Ready);
                return Ok(Some(rows));
            }
            (Copy(Data | Command | Abort | Ready), BackendMessage::ErrorResponse(_)) => Copy(Ready),
            (Copy(Ready), BackendMessage::ReadyForQuery(_)) => QueryResponse::Inactive,
            _ => {
                return Err(ProtocolError::InvalidField(
                    "unexpected COPY response order",
                ));
            }
        };
        self.query_response = next;
        Ok(None)
    }

    #[inline]
    pub(super) fn sync_statements(&mut self, registry: &mut StatementRegistry) {
        if std::mem::take(&mut self.statements_invalidated) {
            registry.clear_all();
        }
    }

    /// PostgreSQL 收到任何简单查询都会丢弃未命名预备语句，提交请求时同步失效本地句柄。
    pub(super) fn submit_simple_query<D: ByteDriver>(
        &mut self,
        transport: &mut Transport<D>,
        registry: &mut StatementRegistry,
        sql: &str,
    ) -> Result<(), Error> {
        let max_req = transport.max_request_len();
        transport.discard_staged();
        encode_simple_query(transport.stage_mut(), sql, max_req)?;
        let _ = transport.commit_staged()?;
        self.sync_statements(registry);
        registry.invalidate_unnamed();
        self.remaining_boundaries = 1;
        self.query_response = QueryResponse::SimpleStart;
        Ok(())
    }

    #[inline]
    pub(crate) fn mark_broken(&mut self) {
        self.broken = true;
        self.discard_only = true;
    }

    #[inline]
    pub(crate) fn mark_discard_only(&mut self) {
        self.discard_only = true;
    }

    #[inline]
    pub(crate) fn reuse_state<T: WireTransport>(&self, transport: &T) -> ReuseState {
        let tr = transport.as_transport();
        if self.broken || self.discard_only || tr.is_broken() || self.exclusive_exchange {
            return ReuseState::DiscardOnly;
        }
        if self.remaining_boundaries > 0
            || tr.has_unsent()
            || self.tx_status != TransactionStatus::Idle
        {
            return ReuseState::Recoverable;
        }
        ReuseState::ProtocolIdle
    }

    /// 处理可在任意时刻到达的带外异步消息（`ParameterStatus`、`NotificationResponse`、`NoticeResponse`）。
    /// 返回 `true` 表示该消息已处理完毕，调用方应消费当前帧并继续循环。
    #[cold]
    pub(crate) fn handle_async_message(&mut self, msg: &BackendMessage<'_>) -> Result<bool, Error> {
        match *msg {
            BackendMessage::ParameterStatus { name, value } => {
                // 查询文本与字段始终按 UTF-8 编解码。会话切换编码后，继续使用连接会改变数据含义。
                if name == "client_encoding" && !value.eq_ignore_ascii_case("UTF8") {
                    self.mark_broken();
                    return Err(Error::Unsupported("server client_encoding must be UTF8"));
                }
                if let Err(error) = self.cold.parameter_budget.update(
                    &mut self.cold.server_info.parameters,
                    name,
                    value,
                ) {
                    self.mark_discard_only();
                    return Err(error);
                }
                Ok(true)
            }
            BackendMessage::NotificationResponse {
                process_id,
                channel,
                payload,
            } => {
                match self.cold.notification_policy {
                    NotificationPolicy::Ignore => return Ok(true),
                    NotificationPolicy::KeepLatest(capacity) => {
                        // 来自专用监听器的已有积压可能超过常规查询的保留条数。
                        while self.cold.notifications.len() >= capacity.get() {
                            self.cold.notifications.pop_front();
                        }
                    }
                    NotificationPolicy::FailOnOverflow(capacity)
                        if self.cold.notifications.len() >= capacity.get() =>
                    {
                        self.mark_discard_only();
                        return Err(Error::Limit("notification queue is full"));
                    }
                    NotificationPolicy::FailOnOverflow(_) => {}
                }
                let channel = match crate::error::try_clone_str(channel) {
                    Ok(s) => s,
                    Err(error) => {
                        self.mark_discard_only();
                        return Err(Error::Allocation(error));
                    }
                };
                let payload = match crate::error::try_clone_str(payload) {
                    Ok(s) => s,
                    Err(error) => {
                        self.mark_discard_only();
                        return Err(Error::Allocation(error));
                    }
                };
                if let Err(error) = self.cold.notifications.try_reserve(1) {
                    self.mark_discard_only();
                    return Err(Error::Allocation(error));
                }
                self.cold.notifications.push_back(Notification {
                    process_id,
                    channel,
                    payload,
                });
                Ok(true)
            }
            BackendMessage::NoticeResponse(_) => Ok(true),
            _ => Ok(false),
        }
    }
}

/// 排空剩余全部 `remaining_boundaries` 个 `ReadyForQuery` 周期，使连接回到安全边界。
///
/// 严格在解析与校验帧合法性之后再扣减数据与控制预算，确保损坏帧与服务端 `FATAL` 永不被限额错误掩盖。
pub(crate) async fn drain_to_ready<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    limits: QueryLimits,
    quantum: &mut ExecutionQuantum,
) -> Result<(), Error> {
    transport.as_transport().check_owner()?;
    drain_to_ready_with_completion(transport, core, limits, quantum, None).await
}

/// 排空过程中观察到的命令结果，不含未交付给调用方的数据行。
#[derive(Debug, Default)]
pub(super) struct DrainCompletion {
    pub(super) tag: Option<super::query::CommandTagText>,
    pub(super) rows_affected: Option<u64>,
    pub(super) error: Option<DatabaseError>,
}

/// 提前结束读取时须保留被排空的命令行数与普通 SQL 错误，恢复操作可跳过该结果。
pub(super) async fn drain_to_ready_with_completion<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    limits: QueryLimits,
    quantum: &mut ExecutionQuantum,
    completion: Option<&mut DrainCompletion>,
) -> Result<(), Error> {
    drain_responses(transport, core, limits, quantum, completion, None).await
}

/// 收尾期间触及管理预算即执行退役；其它清理失败同时保留操作错误和清理错误。
#[cold]
pub(super) fn management_cleanup(primary: Error, cleanup: Error) -> Error {
    if matches!(cleanup, Error::Limit(crate::config::CONTROL_LIMIT)) {
        cleanup
    } else {
        Error::Cleanup {
            primary: Box::new(primary),
            cleanup: Box::new(cleanup),
        }
    }
}

/// 管理命令收尾排空的控制预算上下文。
#[derive(Debug, Clone, Copy)]
pub(super) struct ManagementDrain {
    /// 本次管理命令生效的控制帧上限。
    pub(super) limit: usize,
    /// 进入排空前该命令已消耗的控制帧计数。
    pub(super) spent: usize,
    /// 本周期是否已见过首条非致命 `ErrorResponse`（或处于 `CopyFail` 预期错误确认阶段）。
    pub(super) seen_nonfatal_error: bool,
}

/// 管理命令的自动收尾沿用已消费的控制预算。多个 Close 回执分别归属各自成员。
pub(super) async fn drain_management_to_ready<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    limits: QueryLimits,
    quantum: &mut ExecutionQuantum,
    completion: Option<&mut DrainCompletion>,
    management: ManagementDrain,
) -> Result<(), Error> {
    drain_responses(
        transport,
        core,
        limits,
        quantum,
        completion,
        Some(management),
    )
    .await
}

/// 协议边界归零后若发送环或底层驱动仍有未刷空字节（如 TLS 1.3 `KeyUpdate` 回复或未收割的异步 `Send`），
/// 在返回给调用方前刷空发送侧，确保连接回到 [`ReuseState::ProtocolIdle`]。
#[inline]
pub(super) async fn flush_trailing_sends<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    db_error: Option<DatabaseError>,
) -> Result<(), Error> {
    if !transport.as_transport().has_unsent() {
        return match db_error {
            Some(dbe) => Err(Error::Database(dbe)),
            None => Ok(()),
        };
    }
    flush_trailing_sends_slow(transport, core, db_error).await
}

#[cold]
#[inline(never)]
async fn flush_trailing_sends_slow<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    db_error: Option<DatabaseError>,
) -> Result<(), Error> {
    if let Err(cleanup) = transport
        .as_transport_mut()
        .flush_sends_after_owner_check()
        .await
    {
        core.mark_discard_only();
        return Err(match db_error {
            Some(dbe) => management_cleanup(Error::Database(dbe), cleanup),
            None => cleanup,
        });
    }
    match db_error {
        Some(dbe) => Err(Error::Database(dbe)),
        None => Ok(()),
    }
}

#[inline]
pub(super) async fn flush_trailing_sends_with_error<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    primary: Error,
) -> Error {
    if !transport.as_transport().has_unsent() {
        return primary;
    }
    flush_trailing_sends_error_slow(transport, core, primary).await
}

#[cold]
#[inline(never)]
async fn flush_trailing_sends_error_slow<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    primary: Error,
) -> Error {
    if let Err(cleanup) = transport
        .as_transport_mut()
        .flush_sends_after_owner_check()
        .await
    {
        core.mark_discard_only();
        return management_cleanup(primary, cleanup);
    }
    primary
}

async fn drain_responses<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    limits: QueryLimits,
    quantum: &mut ExecutionQuantum,
    mut completion: Option<&mut DrainCompletion>,
    management: Option<ManagementDrain>,
) -> Result<(), Error> {
    let tr = transport.as_transport_mut();
    if core.broken || core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }

    let mut controls = management.map_or(0, |m| m.spent);
    let mut seen_nonfatal_error = management.is_some_and(|m| m.seen_nonfatal_error);
    let mut rows = 0_usize;
    let mut row_bytes = 0_usize;

    enum DrainStop {
        None,
        Broken(Error),
        Immediate(Error),
        Limit(&'static str),
    }

    while core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            quantum.yield_on_worker(tr.owner()).await?;
        }
        let suspended = tr.next_frame_after_owner_check().await?;
        quantum.refill_if(suspended);

        if core.remaining_boundaries > 0 {
            let mut stop = DrainStop::None;
            let drain_res = tr.drain_buffered_frames(|frame| {
                let tag = frame.tag;
                let had_error = seen_nonfatal_error;
                let next_member = management.is_some()
                    && (matches!((core.query_response, tag), (QueryResponse::Close(left), b'3') if left > 1)
                        || matches!(
                            (core.query_response, tag),
                            (QueryResponse::PortalData, b'C' | b'I' | b's')
                        ));
                let frame_len = frame.payload.len().saturating_add(5);
                quantum.spend_bytes(frame_len);

                if matches!(core.query_response, QueryResponse::Copy(_)) {
                    let msg = match parse_backend(frame) {
                        Ok(message) => message,
                        Err(err) => {
                            stop = DrainStop::Broken(Error::protocol(err));
                            return DrainAction::ConsumeAndStop;
                        }
                    };
                    if let Err(err) = core.observe_copy_message(&msg) {
                        stop = DrainStop::Broken(Error::protocol(err));
                        return DrainAction::ConsumeAndStop;
                    }
                    if matches!(tag, b'S' | b'N' | b'A') {
                        if let Err(err) = core.handle_async_message(&msg) {
                            stop = if core.broken {
                                DrainStop::Broken(err)
                            } else {
                                DrainStop::Immediate(err)
                            };
                            return DrainAction::ConsumeAndStop;
                        }
                    } else {
                        match msg {
                            BackendMessage::ReadyForQuery(status) => {
                                core.observe_ready(status);
                                core.remaining_boundaries =
                                    core.remaining_boundaries.saturating_sub(1);
                                seen_nonfatal_error = false;
                            }
                            BackendMessage::CopyData(_) => {
                                rows = rows.saturating_add(1);
                                row_bytes = row_bytes.saturating_add(frame.payload.len());
                                if rows > limits.max_rows {
                                    stop = DrainStop::Limit("recovery exceeded max_rows");
                                    return DrainAction::ConsumeAndStop;
                                }
                                if row_bytes > limits.max_row_bytes {
                                    stop = DrainStop::Limit("recovery exceeded max_row_bytes");
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                            BackendMessage::CommandComplete(tag_str) => {
                                let parsed_res = if let Some((static_tag, cmd)) =
                                    common_command_tag(tag_str)
                                {
                                    Ok((Some(static_tag), cmd))
                                } else {
                                    parse_command_tag(tag_str).map(|cmd| (None, cmd))
                                };
                                match parsed_res {
                                    Ok((static_tag, cmd)) => {
                                        if static_tag.is_none() {
                                            core.statements_invalidated |=
                                                cmd.invalidates_statements();
                                        }
                                        if let Some(result) = &mut completion {
                                            result.rows_affected = cmd.rows_affected();
                                            result.tag = Some(
                                                super::query::CommandTagText::from_static_or_str(
                                                    static_tag, tag_str,
                                                ),
                                            );
                                        }
                                    }
                                    Err(error) => {
                                        stop = DrainStop::Broken(Error::protocol(error));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                }
                            }
                            BackendMessage::ErrorResponse(err) => {
                                let dbe = DatabaseError::from_response(err);
                                if dbe.is_fatal() {
                                    stop = DrainStop::Broken(Error::Database(dbe));
                                    return DrainAction::ConsumeAndStop;
                                }
                                seen_nonfatal_error = true;
                                if let Some(result) = &mut completion {
                                    result.error.get_or_insert(dbe);
                                }
                            }
                            BackendMessage::CopyInResponse(_)
                            | BackendMessage::CopyOutResponse(_) => {
                                stop = DrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "unexpected COPY response while draining to ReadyForQuery",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            _ => {}
                        }
                    }
                } else {
                    if let Err(err) = core.check_query_response(tag) {
                        stop = DrainStop::Broken(err);
                        return DrainAction::ConsumeAndStop;
                    }
                    match tag {
                        b'C' => match parse_command_complete(frame.payload) {
                            Ok(cc) => {
                                if cc.static_tag.is_none() {
                                    core.statements_invalidated |=
                                        cc.tag.invalidates_statements();
                                }
                                if let Some(result) = &mut completion {
                                    result.rows_affected = cc.tag.rows_affected();
                                    result.tag = Some(
                                        super::query::CommandTagText::from_static_or_str(
                                            cc.static_tag,
                                            cc.raw,
                                        ),
                                    );
                                }
                            }
                            Err(error) => {
                                stop = DrainStop::Broken(Error::protocol(error));
                                return DrainAction::ConsumeAndStop;
                            }
                        },
                        _ => {
                            let msg = match parse_backend(frame) {
                                Ok(message) => message,
                                Err(err) => {
                                    stop = DrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if matches!(tag, b'S' | b'N' | b'A') {
                                if let Err(err) = core.handle_async_message(&msg) {
                                    stop = if core.broken {
                                        DrainStop::Broken(err)
                                    } else {
                                        DrainStop::Immediate(err)
                                    };
                                    return DrainAction::ConsumeAndStop;
                                }
                            } else {
                                match msg {
                                    BackendMessage::ReadyForQuery(status) => {
                                        core.observe_ready(status);
                                        core.remaining_boundaries =
                                            core.remaining_boundaries.saturating_sub(1);
                                        seen_nonfatal_error = false;
                                    }
                                    BackendMessage::RowDescription(desc)
                                        if desc.len() > limits.max_columns =>
                                    {
                                        stop = DrainStop::Limit("recovery exceeded max_columns");
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    BackendMessage::DataRow(row)
                                        if row.len() > limits.max_columns =>
                                    {
                                        stop = DrainStop::Limit("recovery exceeded max_columns");
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    BackendMessage::DataRow(_) | BackendMessage::CopyData(_) => {
                                        rows = rows.saturating_add(1);
                                        row_bytes = row_bytes.saturating_add(frame.payload.len());
                                        if rows > limits.max_rows {
                                            stop = DrainStop::Limit("recovery exceeded max_rows");
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        if row_bytes > limits.max_row_bytes {
                                            stop =
                                                DrainStop::Limit("recovery exceeded max_row_bytes");
                                            return DrainAction::ConsumeAndStop;
                                        }
                                    }
                                    BackendMessage::ErrorResponse(err) => {
                                        let dbe = DatabaseError::from_response(err);
                                        if dbe.is_fatal() {
                                            stop = DrainStop::Broken(Error::Database(dbe));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        seen_nonfatal_error = true;
                                        if let Some(result) = &mut completion {
                                            result.error.get_or_insert(dbe);
                                        }
                                    }
                                    BackendMessage::CopyInResponse(_)
                                    | BackendMessage::CopyOutResponse(_) => {
                                        stop = DrainStop::Broken(Error::protocol(
                                            ProtocolError::InvalidField(
                                                "unexpected COPY response while draining to ReadyForQuery",
                                            ),
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }

                if let Some(mgmt) = management {
                    if !matches!(tag, b'D' | b'd' | b'Z')
                        && let Err(err) =
                            core.charge_control_limit(mgmt.limit, &mut controls, tag, had_error)
                    {
                        stop = DrainStop::Immediate(err);
                        return DrainAction::ConsumeAndStop;
                    }
                    if next_member {
                        controls = 0;
                        seen_nonfatal_error = false;
                    }
                } else if !matches!(tag, b'D' | b'd' | b'Z')
                    && !(tag == b'E' && !had_error)
                    && let Some(err) = limits.count_control(&mut controls, tag)
                {
                    core.mark_discard_only();
                    stop = DrainStop::Immediate(err);
                    return DrainAction::ConsumeAndStop;
                }

                if core.remaining_boundaries == 0 || quantum.is_exhausted() {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            });
            if let Err(err) = drain_res {
                core.mark_broken();
                return Err(err);
            }
            match stop {
                DrainStop::None => {}
                DrainStop::Broken(err) => {
                    core.mark_broken();
                    tr.break_connection();
                    return Err(err);
                }
                DrainStop::Immediate(err) => return Err(err),
                DrainStop::Limit(msg) => {
                    core.mark_discard_only();
                    return Err(Error::Limit(msg));
                }
            }
        }
    }

    // 所有边界归零后仅在确实仍有在途或待发数据时刷新发送队列，避免冗余归属检查。
    if tr.has_unsent() {
        tr.flush_sends_after_owner_check().await?;
    }
    if core.discard_only && completion.is_none() {
        return Err(Error::Broken);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_recovery_preserves_each_describe_boundary() {
        let mut core = ProtocolCore::new(
            ServerInfo::for_test("19", 19, 1),
            TransactionStatus::Idle,
            &ConnectionOptions::internet_service(),
            ParameterBudget::default(),
        );
        core.submitted_prepares(2);
        for tag in *b"1t" {
            assert!(core.advance_query_response(tag));
        }
        // 排空接管前一个阶段后，仍需等待同一 Describe 的结果布局。
        assert!(!core.advance_query_response(b'Z'));
        for tag in *b"nZ" {
            assert!(core.advance_query_response(tag));
        }
        core.remaining_boundaries -= 1;
        assert!(!core.advance_query_response(b't'));
        for tag in *b"1ENZ" {
            assert!(core.advance_query_response(tag));
        }
    }
}
