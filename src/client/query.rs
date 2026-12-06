//! 单查询、简单查询与零拷贝借用行流执行引擎。
//!
//! - 所有终端（`query_one`、`query_opt`、`execute`、`query_collect`、`query_collect_into`、
//!   `query_for_each`）均在单次紧凑驱动循环内完成，避免逐行重建状态机与冗余 `RowLayout` 原子引用计数。
//! - 标量快路径在发包前即完成 1 列预检，列数不匹配零往返报错。
//! - 任何值解码失败（如 `UnexpectedNull` 或 `WrongType`）都严格按 `OnError` 处置，不毒化健康连接。
//! - `RowStream::finish` 仅统计实际交付给调用方的行数，不把丢弃的未读行计入 `rows_returned`。

use std::{
    alloc::Allocator,
    borrow::Borrow,
    fmt, hash,
    mem::DropGuard,
    ops::{Deref, DerefMut},
};

use crate::{
    Error, OnError,
    client::{
        boundary::{
            DrainCompletion, PipelinePhase, ProtocolCore, drain_to_ready_with_completion,
            flush_trailing_sends, yield_on_transport,
        },
        statement::{PreparedStatement, StatementRegistry},
    },
    config::{QueryLimits, charge_control},
    error::DatabaseError,
    result::{OwnedBatch, RowLayout, RowView},
    scheduler::{ExecutionQuantum, ExecutionScheduling, spend_buffered_frame},
    transport::{DrainAction, WireTransport},
    types::{Decode, Parameter, RawValue},
    wire::{
        BackendMessage, CommandTag, ProtocolError, match_fused_exec_ready,
        match_fused_one_row_ready, match_fused_select1_ready, match_fused_simple_cmd_ready,
        parse_backend, parse_command_complete, parse_data_row, parse_ready_for_query,
        parse_row_description, parse_scalar_data_row, parse_single_column_data_row,
    },
};

const INLINE_TAG_CAP: usize = 30;

#[derive(Clone)]
enum CommandTagRepr {
    Static(&'static str),
    Inline {
        len: u8,
        bytes: [u8; INLINE_TAG_CAP],
    },
    Heap(Box<str>),
}

/// 零稳态堆分配的命令完成标签文本（常见 OLTP 标签零拷贝静态引用，其余不超过 30 字节内联存储于栈上，超长回退堆存储）。
///
/// 覆盖 PostgreSQL 全部标准命令标签（如 `SELECT 1`、`INSERT 0 1`、`UPDATE 1`、`REFRESH MATERIALIZED VIEW`）。
#[derive(Clone)]
pub struct CommandTagText(CommandTagRepr);

impl CommandTagText {
    /// 从 UTF-8 命令标签切片构造（常见标签零拷贝静态引用，其余不超过 30 字节零堆分配）。
    #[must_use]
    #[inline]
    pub fn new(tag: &str) -> Self {
        let static_tag = crate::wire::common_command_tag(tag).map(|(text, _)| text);
        Self::from_static_or_str(static_tag, tag)
    }

    /// 直接从编译期已知静态标签构造，免除运行期分支与堆释放判别。
    #[inline(always)]
    pub(crate) const fn from_static(tag: &'static str) -> Self {
        Self(CommandTagRepr::Static(tag))
    }

    /// 结合单遍解析器提供的精确静态标签构造，免去热路径 30 字节栈清零与拷贝。
    #[inline]
    pub(crate) fn from_static_or_str(static_tag: Option<&'static str>, tag: &str) -> Self {
        if let Some(s) = static_tag {
            return Self(CommandTagRepr::Static(s));
        }
        let raw = tag.as_bytes();
        if raw.len() <= INLINE_TAG_CAP
            && let Ok(len) = u8::try_from(raw.len())
        {
            let mut bytes = [0_u8; INLINE_TAG_CAP];
            if let Some(dst) = bytes.get_mut(..raw.len()) {
                dst.copy_from_slice(raw);
            }
            return Self(CommandTagRepr::Inline { len, bytes });
        }
        Self(CommandTagRepr::Heap(Box::from(tag)))
    }

    /// 借用底层 UTF-8 字符串切片。
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            CommandTagRepr::Static(s) => s,
            CommandTagRepr::Inline { len, bytes } => {
                let slice = bytes.get(..usize::from(*len)).unwrap_or_default();
                std::str::from_utf8(slice).unwrap_or_default()
            }
            CommandTagRepr::Heap(s) => s,
        }
    }
}

impl Deref for CommandTagText {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for CommandTagText {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for CommandTagText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for CommandTagText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq for CommandTagText {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for CommandTagText {}

impl PartialEq<str> for CommandTagText {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for CommandTagText {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for CommandTagText {
    #[inline]
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl hash::Hash for CommandTagText {
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl Borrow<str> for CommandTagText {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for CommandTagText {
    #[inline]
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

/// 单次查询的可覆盖执行选项。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryOptions {
    /// 查询行数、列数、字节数与诊断限额。
    pub limits: QueryLimits,
    /// 协作调度策略。
    pub scheduling: ExecutionScheduling,
    /// 本地错误（如列解码失败或行限额溢出）的恢复策略。
    pub on_error: OnError,
}

impl QueryOptions {
    /// 显式构造查询选项。
    #[must_use]
    pub const fn new(
        limits: QueryLimits,
        scheduling: ExecutionScheduling,
        on_error: OnError,
    ) -> Self {
        Self {
            limits,
            scheduling,
            on_error,
        }
    }

    /// 覆盖本次查询的行数、列数、字节数与诊断限额。
    #[must_use]
    pub const fn with_limits(mut self, limits: QueryLimits) -> Self {
        self.limits = limits;
        self
    }

    /// 覆盖本次查询的协作调度策略。
    #[must_use]
    pub const fn with_scheduling(mut self, scheduling: ExecutionScheduling) -> Self {
        self.scheduling = scheduling;
        self
    }

    /// 覆盖本次查询的本地错误恢复策略。
    #[must_use]
    pub const fn with_on_error(mut self, on_error: OnError) -> Self {
        self.on_error = on_error;
        self
    }

    /// 校验查询限额配置。
    pub fn validate(&self) -> Result<(), Error> {
        self.limits.validate()
    }
}

/// 单条查询或命令执行完成后的摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryCompletion {
    /// 服务端 `CommandComplete` 原始标签（空查询为 `None`；标准标签内联零堆分配）。
    pub tag: Option<CommandTagText>,
    /// 服务端报告的受影响行数（无行数语义命令为 `None`）。
    pub rows_affected: Option<u64>,
    /// 本次操作收到的数据行数（在流式 `RowStream` 与访客模式下仅计已交付给调用方的行数）。
    pub rows_returned: usize,
}

/// 内部查询执行选项包（既支持零拷贝借用连接级预校验 `&QueryLimits`，也支持按值覆盖并校验 `QueryOptions`）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueryExecOptions<L, const PREVALIDATED: bool = false> {
    pub(crate) limits: L,
    pub(crate) scheduling: ExecutionScheduling,
    pub(crate) on_error: OnError,
}

impl<L> QueryExecOptions<L, true> {
    #[inline(always)]
    pub(crate) const fn prevalidated(
        limits: L,
        scheduling: ExecutionScheduling,
        on_error: OnError,
    ) -> Self {
        Self {
            limits,
            scheduling,
            on_error,
        }
    }
}

#[cfg(test)]
impl<L> QueryExecOptions<L, false> {
    #[inline(always)]
    pub(crate) const fn checked(
        limits: L,
        scheduling: ExecutionScheduling,
        on_error: OnError,
    ) -> Self {
        Self {
            limits,
            scheduling,
            on_error,
        }
    }
}

impl From<QueryOptions> for QueryExecOptions<QueryLimits, false> {
    #[inline]
    fn from(options: QueryOptions) -> Self {
        Self {
            limits: options.limits,
            scheduling: options.scheduling,
            on_error: options.on_error,
        }
    }
}

fn check_command_invalidation(tag: &CommandTag<'_>, registry: &mut StatementRegistry) {
    if tag.invalidates_statements() {
        registry.clear_all();
    }
}

#[cold]
#[inline(never)]
fn record_dynamic_command_tag(
    tag: &CommandTag<'_>,
    raw: &str,
    registry: &mut StatementRegistry,
    static_tag: &mut Option<&'static str>,
    fallback_tag: &mut Option<CommandTagText>,
) {
    check_command_invalidation(tag, registry);
    *static_tag = None;
    *fallback_tag = Some(CommandTagText::from_static_or_str(None, raw));
}

/// 在调用方已校验 runtime 归属后发送单条预备语句执行请求（`Bind` + `Execute(0)` + `Sync`），不克隆 `RowLayout`。
#[inline]
fn submit_prepared_query_checked<
    const PREVALIDATED: bool,
    const REQUIRE_SINGLE_COL: bool,
    T: WireTransport,
>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    limits: &QueryLimits,
) -> Result<(), Error> {
    let tr = transport.as_transport_mut();
    if core.broken || core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    if core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if !PREVALIDATED {
        limits.validate()?;
    }
    core.sync_statements(registry);
    registry.check_owner(stmt)?;
    stmt.check_column_limit(limits.max_columns)?;
    if REQUIRE_SINGLE_COL && stmt.col_count() != 1 {
        return Err(Error::InvalidInput(
            "scalar query requires a 1-column result set",
        ));
    }

    let raw_max = tr.max_request_len();
    tr.discard_staged();
    let send_res = {
        let (stage, read_offset) = tr.stage_with_read_offset();
        let max_req = read_offset.saturating_add(raw_max);
        stmt.validate_and_encode(stage, params, true, max_req)
    }
    .and_then(|()| tr.commit_staged().map(|_| ()));
    if let Err(err) = send_res {
        tr.discard_staged();
        return Err(err);
    }
    tr.clear_optimistic_recv();
    core.published_single_query(stmt.has_rows());
    Ok(())
}

/// 同步入口发送单条预备语句执行请求（用于非 `async` 的 `RowStream::start_prepared`）。
fn submit_prepared_query<const PREVALIDATED: bool, T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    limits: &QueryLimits,
) -> Result<(), Error> {
    transport.as_transport().check_owner()?;
    submit_prepared_query_checked::<PREVALIDATED, false, _>(
        transport, core, registry, stmt, params, limits,
    )
}

/// 查询在途期间 Future 被中途丢弃时的零分配栈守卫：
/// 按本次调用的 `OnError` 与 `QueryLimits` 登记连接恢复策略，确保单次放宽限额可被后续 `recover_to_ready` 继承。
pub(super) struct QueryCancelGuard<'a> {
    core: &'a mut ProtocolCore,
    limits: QueryLimits,
    on_error: OnError,
    armed: bool,
}

impl<'a> QueryCancelGuard<'a> {
    #[inline(always)]
    pub(super) const fn new(
        core: &'a mut ProtocolCore,
        limits: QueryLimits,
        on_error: OnError,
    ) -> Self {
        Self {
            core,
            limits,
            on_error,
            armed: true,
        }
    }

    #[inline(always)]
    pub(super) const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Deref for QueryCancelGuard<'_> {
    type Target = ProtocolCore;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.core
    }
}

impl DerefMut for QueryCancelGuard<'_> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.core
    }
}

impl Drop for QueryCancelGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.armed
            && self.core.remaining_boundaries > 0
            && !self.core.broken
            && !self.core.discard_only
        {
            if self.on_error == OnError::Discard {
                self.core.mark_discard_only();
            } else {
                self.core.record_recovery_limits(self.limits);
            }
        }
    }
}

/// 按 `OnError` 策略处理查询体内的本地错误（如解码错误、限额错误或回调错误），保持连接复用语义严格一致。
#[cold]
async fn finish_local_error<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    primary: Error,
    on_error: OnError,
    limits: QueryLimits,
    quantum: &mut ExecutionQuantum,
    completion: Option<&mut DrainCompletion>,
) -> Error {
    if core.remaining_boundaries == 0 {
        return primary;
    }
    match on_error {
        OnError::RecoverExplicitly => {
            core.record_recovery_limits(limits);
            primary
        }
        OnError::Discard => {
            core.mark_discard_only();
            primary
        }
        OnError::DrainToReady => {
            Box::pin(drain_local_error_to_ready(
                transport, core, primary, limits, quantum, completion,
            ))
            .await
        }
    }
}

#[cold]
async fn drain_local_error_to_ready<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    primary: Error,
    limits: QueryLimits,
    quantum: &mut ExecutionQuantum,
    completion: Option<&mut DrainCompletion>,
) -> Error {
    match drain_to_ready_with_completion(transport, core, limits, quantum, completion).await {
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

/// 内部标量查询返回形态标记（零大小类型，使 `query_one` 与 `query_opt` 共享单一 `async fn` 状态机，零外层包装 Future）。
pub(crate) trait ScalarMode<V> {
    type Output;
    fn finalize(decoded: Option<V>) -> Result<Self::Output, Error>;
}

pub(crate) struct ScalarOne;
pub(crate) struct ScalarOpt;

impl<V> ScalarMode<V> for ScalarOne {
    type Output = V;

    #[inline]
    fn finalize(decoded: Option<V>) -> Result<V, Error> {
        decoded.ok_or_else(|| Error::InvalidInput("expected exactly one row, received zero"))
    }
}

impl<V> ScalarMode<V> for ScalarOpt {
    type Output = Option<V>;

    #[inline]
    fn finalize(decoded: Option<V>) -> Result<Option<V>, Error> {
        Ok(decoded)
    }
}

enum QueryDrainStop {
    None,
    Broken(Error),
    Immediate(Error),
    LocalErr(Error),
}

/// 统一冷路径后端帧处理（异步消息、空查询、数据库错误与非法帧），非泛型外置以缩减查询状态机指令缓存占用。
#[cold]
#[inline(never)]
fn handle_cold_query_frame(
    core: &mut ProtocolCore,
    frame: crate::wire::Frame<'_>,
    db_error: &mut Option<DatabaseError>,
    controls: &mut usize,
    max_controls: usize,
    unexpected_msg: &'static str,
) -> QueryDrainStop {
    let had_db_error = db_error.is_some();
    let msg = match parse_backend(frame) {
        Ok(m) => m,
        Err(err) => return QueryDrainStop::Broken(Error::protocol(err)),
    };
    match core.handle_async_message(&msg) {
        Err(err) => {
            return if core.broken {
                QueryDrainStop::Broken(err)
            } else {
                QueryDrainStop::Immediate(err)
            };
        }
        Ok(true) => {}
        Ok(false) => match msg {
            BackendMessage::EmptyQueryResponse => {}
            BackendMessage::ErrorResponse(err) => {
                let dbe = DatabaseError::from_response(err);
                if dbe.is_fatal() {
                    return QueryDrainStop::Broken(Error::Database(dbe));
                }
                let _ = db_error.get_or_insert(dbe);
                if !had_db_error {
                    return QueryDrainStop::None;
                }
            }
            _ => {
                return QueryDrainStop::Broken(Error::protocol(ProtocolError::InvalidField(
                    unexpected_msg,
                )));
            }
        },
    }
    if let Some(err) = charge_control(max_controls, controls) {
        QueryDrainStop::LocalErr(err)
    } else {
        QueryDrainStop::None
    }
}

/// 执行预备语句并返回命令完成摘要（若语句产出数据行则校验限额后直接丢弃载荷）。
pub(crate) async fn execute_prepared<T, L, const PREVALIDATED: bool>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    exec: QueryExecOptions<L, PREVALIDATED>,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    L: Borrow<QueryLimits>,
{
    let QueryExecOptions {
        limits,
        scheduling,
        on_error,
    } = exec;
    let limits = limits.borrow();
    transport.as_transport().check_owner()?;
    submit_prepared_query_checked::<PREVALIDATED, false, _>(
        transport, core, registry, stmt, params, limits,
    )?;
    let mut core = QueryCancelGuard::new(core, *limits, on_error);
    let has_rows = stmt.has_rows;
    let expected_cols = stmt.col_count();
    let mut controls = 0;
    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut static_tag: Option<&'static str> = None;
    let mut fallback_tag: Option<CommandTagText> = None;
    let mut rows_affected: Option<u64> = None;
    let mut rows_returned = 0_usize;
    let mut row_bytes = 0_usize;
    let mut db_error: Option<DatabaseError> = None;

    while core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            yield_on_transport(&mut quantum, transport, &mut core).await?;
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await
            .inspect_err(|_| core.mark_broken())?;
        quantum.refill_if(suspended);

        let init_coop_bytes = quantum.remaining_bytes();
        if !has_rows
            && core.single_exec_phase() == Some(PipelinePhase::Bind)
            && core.remaining_boundaries == 1
            && limits.max_control_messages >= 2
        {
            let mut fused_done = false;
            let fast_res =
                transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let Some((c_payload, status, consumed)) =
                            match_fused_exec_ready(unread, max_frame_len.saturating_sub(5))
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        let Ok(cc) = parse_command_complete(c_payload) else {
                            return (0, false);
                        };
                        if let Some(s) = cc.static_tag {
                            static_tag = Some(s);
                        } else {
                            record_dynamic_command_tag(
                                &cc.tag,
                                cc.raw,
                                registry,
                                &mut static_tag,
                                &mut fallback_tag,
                            );
                        }
                        rows_affected = cc.tag.rows_affected();
                        core.set_single_exec_phase(PipelinePhase::Inactive, false);
                        core.remaining_boundaries = 0;
                        core.observe_ready(status);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(3);
                        fused_done = true;
                        (consumed, true)
                    });
            if let Err(err) = fast_res {
                core.mark_broken();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        // 在单次借用中连续排空缓冲内全部就绪帧，将相位与边界数驻留寄存器，并延迟至返回时一次性构造 QueryCompletion。
        let mut stop = QueryDrainStop::None;
        let mut phase_opt = core.single_exec_phase();
        let mut remaining_boundaries = core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res = {
            let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            let res = transport.as_transport_mut().drain_buffered_frames(|frame| {
                let tag = frame.tag;
                let quantum_exhausted = spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                match (tag, phase_opt) {
                    (b'2', Some(PipelinePhase::Bind)) => {
                        phase_opt = Some(PipelinePhase::Execute);
                        if !frame.payload.is_empty() {
                            stop = QueryDrainStop::Broken(Error::protocol(
                                ProtocolError::TrailingBytes("BindComplete"),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Some(err) =
                            charge_control(limits.max_control_messages, &mut controls)
                        {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'C', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) => {
                        if matches!(phase_opt, Some(PipelinePhase::Execute)) {
                            phase_opt = Some(PipelinePhase::Ready);
                        }
                        match parse_command_complete(frame.payload) {
                            Ok(cc) => {
                                if let Some(s) = cc.static_tag {
                                    static_tag = Some(s);
                                    if fallback_tag.is_some() {
                                        fallback_tag = None;
                                    }
                                } else {
                                    record_dynamic_command_tag(
                                        &cc.tag,
                                        cc.raw,
                                        registry,
                                        &mut static_tag,
                                        &mut fallback_tag,
                                    );
                                }
                                rows_affected = cc.tag.rows_affected();
                                if let Some(err) =
                                    charge_control(limits.max_control_messages, &mut controls)
                                {
                                    stop = QueryDrainStop::LocalErr(err);
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    (b'Z', Some(PipelinePhase::Ready | PipelinePhase::Inactive)) => {
                        match parse_ready_for_query(frame.payload) {
                            Ok(status) => {
                                phase_opt = Some(PipelinePhase::Inactive);
                                remaining_boundaries = remaining_boundaries.saturating_sub(1);
                                core_guard.observe_ready(status);
                                return DrainAction::ConsumeAndStop;
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    (b'D', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) if has_rows => {
                        let row = match parse_data_row(frame.payload) {
                            Ok(row) => row,
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        };
                        if row.len() != expected_cols {
                            stop = QueryDrainStop::Broken(Error::protocol(
                                ProtocolError::InvalidField(
                                    "DataRow column count mismatches statement description",
                                ),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        rows_returned = rows_returned.saturating_add(1);
                        row_bytes = row_bytes.saturating_add(frame.payload.len());
                        if rows_returned > limits.max_rows {
                            stop =
                                QueryDrainStop::LocalErr(Error::Limit("query exceeded max_rows"));
                            return DrainAction::ConsumeAndStop;
                        }
                        if row_bytes > limits.max_row_bytes {
                            stop = QueryDrainStop::LocalErr(Error::Limit(
                                "query exceeded max_row_bytes",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    _ => {
                        if let Some(phase) = phase_opt {
                            core_guard.set_single_exec_phase(phase, has_rows);
                        }
                        core_guard.remaining_boundaries = remaining_boundaries;
                        if !core_guard.advance_query_response(tag) {
                            stop = QueryDrainStop::Broken(core_guard.unexpected_query_response());
                            return DrainAction::KeepAndStop;
                        }
                        phase_opt = core_guard.single_exec_phase();
                        remaining_boundaries = core_guard.remaining_boundaries;
                        let cold_stop = handle_cold_query_frame(
                            &mut core_guard,
                            frame,
                            &mut db_error,
                            &mut controls,
                            limits.max_control_messages,
                            "unexpected backend message during execute",
                        );
                        if !matches!(cold_stop, QueryDrainStop::None) {
                            stop = cold_stop;
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                }
                if quantum_exhausted {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            });
            if let Some(phase) = phase_opt {
                core_guard.set_single_exec_phase(phase, has_rows);
            }
            core_guard.remaining_boundaries = remaining_boundaries;
            let _ = DropGuard::dismiss(core_guard);
            res
        };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            core.mark_broken();
            return Err(err);
        }
        match stop {
            QueryDrainStop::None => {}
            QueryDrainStop::Broken(err) => {
                core.mark_broken();
                transport.as_transport_mut().break_connection();
                return Err(err);
            }
            QueryDrainStop::Immediate(err) => return Err(err),
            QueryDrainStop::LocalErr(err) => {
                let err = finish_local_error(
                    transport,
                    &mut core,
                    err,
                    on_error,
                    *limits,
                    &mut quantum,
                    None,
                )
                .await;
                core.disarm();
                return Err(err);
            }
        }
    }

    core.disarm();
    flush_trailing_sends(transport, &mut core, db_error).await?;
    let tag = match static_tag {
        Some(s) => Some(CommandTagText::from_static(s)),
        None => fallback_tag,
    };
    Ok(QueryCompletion {
        tag,
        rows_affected,
        rows_returned,
    })
}

/// 标量单行快路径：发包前内联预检 1 列，直调 `parse_scalar_data_row` 与 `Decode::decode`，零额外分配、零外层 Future 包装与零 `Arc` 指针追踪。
pub(crate) async fn query_scalar<T, V, M, L, const PREVALIDATED: bool>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    exec: QueryExecOptions<L, PREVALIDATED>,
) -> Result<M::Output, Error>
where
    T: WireTransport,
    V: for<'a> Decode<'a>,
    M: ScalarMode<V>,
    L: Borrow<QueryLimits>,
{
    let QueryExecOptions {
        limits,
        scheduling,
        on_error,
    } = exec;
    let limits = limits.borrow();
    transport.as_transport().check_owner()?;
    submit_prepared_query_checked::<PREVALIDATED, true, _>(
        transport, core, registry, stmt, params, limits,
    )?;
    let mut core = QueryCancelGuard::new(core, *limits, on_error);
    let (col_oid, col_fmt) = (stmt.first_col_oid, stmt.first_col_format);

    let mut controls = 0;
    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut decoded: Option<V> = None;
    let mut db_error: Option<DatabaseError> = None;

    while core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            yield_on_transport(&mut quantum, transport, &mut core).await?;
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await
            .inspect_err(|_| core.mark_broken())?;
        quantum.refill_if(suspended);

        let init_coop_bytes = quantum.remaining_bytes();
        if core.per_stmt_phase() == Some(PipelinePhase::Bind)
            && core.remaining_boundaries == 1
            && limits.max_control_messages >= 2
            && decoded.is_none()
        {
            let mut fused_done = false;
            let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            let fast_res =
                transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let max_frame_payload = max_frame_len.saturating_sub(5);
                        let max_row_payload = max_frame_payload.min(limits.max_row_bytes);
                        if limits.max_rows >= 1 {
                            if let Some((d_payload, status, consumed)) =
                                match_fused_select1_ready(unread, max_row_payload)
                            {
                                if consumed > init_coop_bytes {
                                    return (0, false);
                                }
                                let Ok(raw_bytes) = parse_scalar_data_row(d_payload) else {
                                    return (0, false);
                                };
                                let Ok(val) = V::decode(RawValue {
                                    oid: col_oid,
                                    format: col_fmt,
                                    bytes: raw_bytes,
                                }) else {
                                    return (0, false);
                                };
                                decoded = Some(val);
                                core_guard.set_per_stmt_phase(PipelinePhase::Inactive);
                                core_guard.remaining_boundaries = 0;
                                core_guard.observe_ready(status);
                                #[cfg(feature = "diagnostics")]
                                crate::diagnostics::frames(4);
                                fused_done = true;
                                return (consumed, true);
                            }
                            if let Some((d_payload, c_payload, status, consumed)) =
                                match_fused_one_row_ready(
                                    unread,
                                    max_row_payload,
                                    max_frame_payload,
                                )
                            {
                                if consumed > init_coop_bytes {
                                    return (0, false);
                                }
                                let Ok(raw_bytes) = parse_scalar_data_row(d_payload) else {
                                    return (0, false);
                                };
                                let mut invalidates = false;
                                if !matches!(
                                    c_payload,
                                    b"UPDATE 1\0" | b"INSERT 0 1\0" | b"DELETE 1\0"
                                ) {
                                    let Ok(cc) = parse_command_complete(c_payload) else {
                                        return (0, false);
                                    };
                                    invalidates =
                                        cc.static_tag.is_none() && cc.tag.invalidates_statements();
                                }
                                let Ok(val) = V::decode(RawValue {
                                    oid: col_oid,
                                    format: col_fmt,
                                    bytes: raw_bytes,
                                }) else {
                                    return (0, false);
                                };
                                if invalidates {
                                    registry.clear_all();
                                }
                                decoded = Some(val);
                                core_guard.set_per_stmt_phase(PipelinePhase::Inactive);
                                core_guard.remaining_boundaries = 0;
                                core_guard.observe_ready(status);
                                #[cfg(feature = "diagnostics")]
                                crate::diagnostics::frames(4);
                                fused_done = true;
                                return (consumed, true);
                            }
                        }
                        let Some((c_payload, status, consumed)) =
                            match_fused_exec_ready(unread, max_frame_payload)
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        if c_payload != b"SELECT 0\0" {
                            let Ok(cc) = parse_command_complete(c_payload) else {
                                return (0, false);
                            };
                            if cc.static_tag.is_none() {
                                check_command_invalidation(&cc.tag, registry);
                            }
                        }
                        core_guard.set_per_stmt_phase(PipelinePhase::Inactive);
                        core_guard.remaining_boundaries = 0;
                        core_guard.observe_ready(status);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(3);
                        fused_done = true;
                        (consumed, true)
                    });
            let _ = DropGuard::dismiss(core_guard);
            if let Err(err) = fast_res {
                core.mark_broken();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        let mut stop = QueryDrainStop::None;
        let mut phase_opt = core.per_stmt_phase();
        let mut remaining_boundaries = core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res = {
            let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            let res = transport.as_transport_mut().drain_buffered_frames(|frame| {
                let tag = frame.tag;
                let quantum_exhausted = spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                match (tag, phase_opt) {
                    (b'2', Some(PipelinePhase::Bind)) => {
                        phase_opt = Some(PipelinePhase::Execute);
                        if !frame.payload.is_empty() {
                            stop = QueryDrainStop::Broken(Error::protocol(
                                ProtocolError::TrailingBytes("BindComplete"),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Some(err) =
                            charge_control(limits.max_control_messages, &mut controls)
                        {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'D', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) => {
                        let raw_bytes = match parse_scalar_data_row(frame.payload) {
                            Ok(v) => v,
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        };
                        if limits.max_rows == 0 {
                            stop =
                                QueryDrainStop::LocalErr(Error::Limit("query exceeded max_rows"));
                            return DrainAction::ConsumeAndStop;
                        }
                        if decoded.is_some() {
                            stop = QueryDrainStop::LocalErr(Error::InvalidInput(
                                "expected at most one row, received more",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if frame.payload.len() > limits.max_row_bytes {
                            stop = QueryDrainStop::LocalErr(Error::Limit(
                                "query exceeded max_row_bytes",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        let raw = RawValue {
                            oid: col_oid,
                            format: col_fmt,
                            bytes: raw_bytes,
                        };
                        match V::decode(raw) {
                            Ok(val) => decoded = Some(val),
                            Err(codec_err) => {
                                stop = QueryDrainStop::LocalErr(Error::from(codec_err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    (b'C', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) => {
                        if matches!(phase_opt, Some(PipelinePhase::Execute)) {
                            phase_opt = Some(PipelinePhase::Ready);
                        }
                        if !matches!(frame.payload, b"SELECT 1\0" | b"SELECT 0\0") {
                            match parse_command_complete(frame.payload) {
                                Ok(cc) => {
                                    if cc.static_tag.is_none() {
                                        check_command_invalidation(&cc.tag, registry);
                                    }
                                }
                                Err(err) => {
                                    stop = QueryDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                        }
                        if let Some(err) =
                            charge_control(limits.max_control_messages, &mut controls)
                        {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'Z', Some(PipelinePhase::Ready | PipelinePhase::Inactive)) => {
                        match parse_ready_for_query(frame.payload) {
                            Ok(status) => {
                                phase_opt = Some(PipelinePhase::Inactive);
                                remaining_boundaries = remaining_boundaries.saturating_sub(1);
                                core_guard.observe_ready(status);
                                return DrainAction::ConsumeAndStop;
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    _ => {
                        if let Some(phase) = phase_opt {
                            core_guard.set_per_stmt_phase(phase);
                        }
                        core_guard.remaining_boundaries = remaining_boundaries;
                        if !core_guard.advance_query_response(tag) {
                            stop = QueryDrainStop::Broken(core_guard.unexpected_query_response());
                            return DrainAction::KeepAndStop;
                        }
                        phase_opt = core_guard.per_stmt_phase();
                        remaining_boundaries = core_guard.remaining_boundaries;
                        let cold_stop = handle_cold_query_frame(
                            &mut core_guard,
                            frame,
                            &mut db_error,
                            &mut controls,
                            limits.max_control_messages,
                            "unexpected backend message during scalar query",
                        );
                        if !matches!(cold_stop, QueryDrainStop::None) {
                            stop = cold_stop;
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                }
                if quantum_exhausted {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            });
            if let Some(phase) = phase_opt {
                core_guard.set_per_stmt_phase(phase);
            }
            core_guard.remaining_boundaries = remaining_boundaries;
            let _ = DropGuard::dismiss(core_guard);
            res
        };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            core.mark_broken();
            return Err(err);
        }
        match stop {
            QueryDrainStop::None => {}
            QueryDrainStop::Broken(err) => {
                core.mark_broken();
                transport.as_transport_mut().break_connection();
                return Err(err);
            }
            QueryDrainStop::Immediate(err) => return Err(err),
            QueryDrainStop::LocalErr(err) => {
                let err = finish_local_error(
                    transport,
                    &mut core,
                    err,
                    on_error,
                    *limits,
                    &mut quantum,
                    None,
                )
                .await;
                core.disarm();
                return Err(err);
            }
        }
    }

    core.disarm();
    flush_trailing_sends(transport, &mut core, db_error).await?;
    M::finalize(decoded)
}

/// 单驱动紧凑循环零拷贝遍历每一行，解码或回调错按 `OnError` 排空不破坏连接，回调 panic 由 `DropGuard` 保护。
pub(crate) async fn query_for_each_prepared<T, F, L, const PREVALIDATED: bool>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    exec: QueryExecOptions<L, PREVALIDATED>,
    mut visitor: F,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    F: FnMut(RowView<'_>) -> Result<(), Error>,
    L: Borrow<QueryLimits>,
{
    let QueryExecOptions {
        limits,
        scheduling,
        on_error,
    } = exec;
    let limits = limits.borrow();
    transport.as_transport().check_owner()?;
    submit_prepared_query_checked::<PREVALIDATED, false, _>(
        transport, core, registry, stmt, params, limits,
    )?;
    let mut core = QueryCancelGuard::new(core, *limits, on_error);
    let layout = &stmt.layout;
    let has_rows = stmt.has_rows;
    let expected_cols = stmt.col_count();
    let is_single_col = expected_cols == 1;
    let mut controls = 0;
    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut static_tag: Option<&'static str> = None;
    let mut fallback_tag: Option<CommandTagText> = None;
    let mut rows_affected: Option<u64> = None;
    let mut rows_returned = 0_usize;
    let mut row_bytes = 0_usize;
    let mut db_error: Option<DatabaseError> = None;

    while core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            yield_on_transport(&mut quantum, transport, &mut core).await?;
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await
            .inspect_err(|_| core.mark_broken())?;
        quantum.refill_if(suspended);

        let init_coop_bytes = quantum.remaining_bytes();
        if has_rows
            && core.single_exec_phase() == Some(PipelinePhase::Bind)
            && core.remaining_boundaries == 1
            && limits.max_rows >= 1
            && limits.max_control_messages >= 2
            && rows_returned == 0
        {
            let mut fused_done = false;
            let mut visitor_err: Option<(Error, usize)> = None;
            let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            let fast_res =
                transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let max_frame_payload = max_frame_len.saturating_sub(5);
                        let max_row_payload = max_frame_payload.min(limits.max_row_bytes);
                        let Some((d_payload, c_payload, status, consumed)) =
                            match_fused_one_row_ready(unread, max_row_payload, max_frame_payload)
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        let data_row = if is_single_col {
                            let Ok(r) = parse_single_column_data_row(d_payload) else {
                                return (0, false);
                            };
                            r
                        } else {
                            let Ok(r) = parse_data_row(d_payload) else {
                                return (0, false);
                            };
                            if r.len() != expected_cols {
                                return (0, false);
                            }
                            r
                        };
                        let (parsed_static, parsed_dynamic, parsed_affected, invalidates) =
                            if c_payload == b"SELECT 1\0" {
                                (Some("SELECT 1"), None, Some(1), false)
                            } else if c_payload == b"UPDATE 1\0" {
                                (Some("UPDATE 1"), None, Some(1), false)
                            } else if c_payload == b"INSERT 0 1\0" {
                                (Some("INSERT 0 1"), None, Some(1), false)
                            } else if c_payload == b"DELETE 1\0" {
                                (Some("DELETE 1"), None, Some(1), false)
                            } else {
                                let Ok(cc) = parse_command_complete(c_payload) else {
                                    return (0, false);
                                };
                                let inv =
                                    cc.static_tag.is_none() && cc.tag.invalidates_statements();
                                let dyn_tag = if cc.static_tag.is_none() {
                                    Some(CommandTagText::from_static_or_str(None, cc.raw))
                                } else {
                                    None
                                };
                                (cc.static_tag, dyn_tag, cc.tag.rows_affected(), inv)
                            };
                        if let Err(err) = visitor(RowView::new(layout, data_row)) {
                            let prefix_len = 10 + d_payload.len();
                            core_guard.set_single_exec_phase(PipelinePhase::Execute, true);
                            controls = 1;
                            rows_returned = 1;
                            row_bytes = d_payload.len();
                            #[cfg(feature = "diagnostics")]
                            crate::diagnostics::frames(2);
                            visitor_err = Some((err, prefix_len));
                            return (prefix_len, true);
                        }
                        if invalidates {
                            registry.clear_all();
                        }
                        static_tag = parsed_static;
                        fallback_tag = parsed_dynamic;
                        rows_affected = parsed_affected;
                        rows_returned = 1;
                        core_guard.set_single_exec_phase(PipelinePhase::Inactive, true);
                        core_guard.remaining_boundaries = 0;
                        core_guard.observe_ready(status);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(4);
                        fused_done = true;
                        (consumed, true)
                    });
            let _ = DropGuard::dismiss(core_guard);
            if let Err(err) = fast_res {
                core.mark_broken();
                return Err(err);
            }
            if let Some((err, prefix_len)) = visitor_err {
                quantum.spend_bytes(prefix_len);
                let err = finish_local_error(
                    transport,
                    &mut core,
                    err,
                    on_error,
                    *limits,
                    &mut quantum,
                    None,
                )
                .await;
                core.disarm();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        let mut stop = QueryDrainStop::None;
        let mut phase_opt = core.single_exec_phase();
        let mut remaining_boundaries = core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res =
            {
                let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
                let mut fast_stopped = false;
                if has_rows
                    && remaining_boundaries == 1
                    && matches!(
                        phase_opt,
                        Some(PipelinePhase::Bind | PipelinePhase::Execute)
                    )
                {
                    let fast_res = transport.as_transport_mut().drain_unread_prefix(
                        |unread, max_frame_len| {
                            let max_frame_payload = max_frame_len.saturating_sub(5);
                            let mut cursor = unread;
                            let mut consumed = 0_usize;
                            #[cfg(feature = "diagnostics")]
                            let mut frames_count = 0_usize;
                            let mut stop_now = false;
                            if phase_opt == Some(PipelinePhase::Bind) {
                                let Some((&[b'2', 0, 0, 0, 4], rest)) =
                                    cursor.split_first_chunk::<5>()
                                else {
                                    return (0, false);
                                };
                                if rest.first() != Some(&b'D')
                                    || controls >= limits.max_control_messages
                                {
                                    return (0, false);
                                }
                                controls += 1;
                                consumed += 5;
                                #[cfg(feature = "diagnostics")]
                                {
                                    frames_count += 1;
                                }
                                cursor = rest;
                                phase_opt = Some(PipelinePhase::Execute);
                                if spend_buffered_frame(&mut coop_bytes, 0) {
                                    stop_now = true;
                                }
                            }
                            while !stop_now
                                && let Some((&[b'D', l0, l1, l2, l3], after_hdr)) =
                                    cursor.split_first_chunk::<5>()
                            {
                                let body = u32::from_be_bytes([l0, l1, l2, l3]);
                                let Some(payload_u32) = body.checked_sub(4) else {
                                    break;
                                };
                                let Ok(payload_len) = usize::try_from(payload_u32) else {
                                    break;
                                };
                                if payload_len > max_frame_payload {
                                    break;
                                }
                                let Some((d_payload, rest)) =
                                    after_hdr.split_at_checked(payload_len)
                                else {
                                    break;
                                };
                                if rows_returned >= limits.max_rows
                                    || row_bytes.saturating_add(payload_len) > limits.max_row_bytes
                                {
                                    break;
                                }
                                let data_row = if is_single_col {
                                    let Ok(r) = parse_single_column_data_row(d_payload) else {
                                        break;
                                    };
                                    r
                                } else {
                                    let Ok(r) = parse_data_row(d_payload) else {
                                        break;
                                    };
                                    if r.len() != expected_cols {
                                        break;
                                    }
                                    r
                                };
                                rows_returned += 1;
                                row_bytes += payload_len;
                                let wire_len = payload_len + 5;
                                consumed += wire_len;
                                #[cfg(feature = "diagnostics")]
                                {
                                    frames_count += 1;
                                }
                                let exhausted = spend_buffered_frame(&mut coop_bytes, payload_len);
                                if let Err(err) = visitor(RowView::new(layout, data_row)) {
                                    stop = QueryDrainStop::LocalErr(err);
                                    stop_now = true;
                                    break;
                                }
                                cursor = rest;
                                if exhausted {
                                    stop_now = true;
                                    break;
                                }
                            }
                            if !stop_now
                                && consumed > 0
                                && controls < limits.max_control_messages
                                && let Some((c_payload, status, trailer_len)) =
                                    match_fused_simple_cmd_ready(cursor, max_frame_payload)
                                && trailer_len <= coop_bytes
                                && let Ok(cc) = parse_command_complete(c_payload)
                            {
                                if let Some(s) = cc.static_tag {
                                    static_tag = Some(s);
                                    if fallback_tag.is_some() {
                                        fallback_tag = None;
                                    }
                                } else {
                                    record_dynamic_command_tag(
                                        &cc.tag,
                                        cc.raw,
                                        registry,
                                        &mut static_tag,
                                        &mut fallback_tag,
                                    );
                                }
                                rows_affected = cc.tag.rows_affected();
                                controls += 1;
                                consumed += trailer_len;
                                if coop_bytes != usize::MAX {
                                    coop_bytes -= trailer_len;
                                }
                                #[cfg(feature = "diagnostics")]
                                {
                                    frames_count += 2;
                                }
                                phase_opt = Some(PipelinePhase::Inactive);
                                remaining_boundaries = 0;
                                core_guard.observe_ready(status);
                                stop_now = true;
                            }
                            #[cfg(feature = "diagnostics")]
                            if frames_count > 0 {
                                crate::diagnostics::frames(frames_count);
                            }
                            (consumed, stop_now)
                        },
                    );
                    match fast_res {
                        Ok(stopped) => fast_stopped = stopped,
                        Err(err) => {
                            if let Some(phase) = phase_opt {
                                core_guard.set_single_exec_phase(phase, has_rows);
                            }
                            core_guard.remaining_boundaries = remaining_boundaries;
                            let _ = DropGuard::dismiss(core_guard);
                            quantum.set_remaining_bytes(coop_bytes);
                            core.mark_broken();
                            return Err(err);
                        }
                    }
                }
                let res =
                    if fast_stopped || !transport.as_transport().has_buffered_rx() {
                        Ok(())
                    } else {
                        transport.as_transport_mut().drain_buffered_frames(|frame| {
                let tag = frame.tag;
                let quantum_exhausted = spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                match (tag, phase_opt) {
                    (b'D', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) if has_rows => {
                        let data_row = if is_single_col {
                            match parse_single_column_data_row(frame.payload) {
                                Ok(r) => r,
                                Err(err) => {
                                    stop = QueryDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                        } else {
                            let r = match parse_data_row(frame.payload) {
                                Ok(r) => r,
                                Err(err) => {
                                    stop = QueryDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if r.len() != expected_cols {
                                stop = QueryDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "DataRow column count mismatches RowDescription",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            r
                        };
                        rows_returned = rows_returned.saturating_add(1);
                        row_bytes = row_bytes.saturating_add(frame.payload.len());
                        if rows_returned > limits.max_rows {
                            stop =
                                QueryDrainStop::LocalErr(Error::Limit("query exceeded max_rows"));
                            return DrainAction::ConsumeAndStop;
                        }
                        if row_bytes > limits.max_row_bytes {
                            stop = QueryDrainStop::LocalErr(Error::Limit(
                                "query exceeded max_row_bytes",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Err(err) = visitor(RowView::new(layout, data_row)) {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'2', Some(PipelinePhase::Bind)) => {
                        phase_opt = Some(PipelinePhase::Execute);
                        if !frame.payload.is_empty() {
                            stop = QueryDrainStop::Broken(Error::protocol(
                                ProtocolError::TrailingBytes("BindComplete"),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Some(err) =
                            charge_control(limits.max_control_messages, &mut controls)
                        {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'C', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) => {
                        if matches!(phase_opt, Some(PipelinePhase::Execute)) {
                            phase_opt = Some(PipelinePhase::Ready);
                        }
                        match parse_command_complete(frame.payload) {
                            Ok(cc) => {
                                if let Some(s) = cc.static_tag {
                                    static_tag = Some(s);
                                    if fallback_tag.is_some() {
                                        fallback_tag = None;
                                    }
                                } else {
                                    record_dynamic_command_tag(
                                        &cc.tag,
                                        cc.raw,
                                        registry,
                                        &mut static_tag,
                                        &mut fallback_tag,
                                    );
                                }
                                rows_affected = cc.tag.rows_affected();
                                if let Some(err) =
                                    charge_control(limits.max_control_messages, &mut controls)
                                {
                                    stop = QueryDrainStop::LocalErr(err);
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    (b'Z', Some(PipelinePhase::Ready | PipelinePhase::Inactive)) => {
                        match parse_ready_for_query(frame.payload) {
                            Ok(status) => {
                                phase_opt = Some(PipelinePhase::Inactive);
                                remaining_boundaries = remaining_boundaries.saturating_sub(1);
                                core_guard.observe_ready(status);
                                return DrainAction::ConsumeAndStop;
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    _ => {
                        if let Some(phase) = phase_opt {
                            core_guard.set_single_exec_phase(phase, has_rows);
                        }
                        core_guard.remaining_boundaries = remaining_boundaries;
                        if !core_guard.advance_query_response(tag) {
                            stop = QueryDrainStop::Broken(core_guard.unexpected_query_response());
                            return DrainAction::KeepAndStop;
                        }
                        phase_opt = core_guard.single_exec_phase();
                        remaining_boundaries = core_guard.remaining_boundaries;
                        let cold_stop = handle_cold_query_frame(
                            &mut core_guard,
                            frame,
                            &mut db_error,
                            &mut controls,
                            limits.max_control_messages,
                            "unexpected backend message during query_for_each",
                        );
                        if !matches!(cold_stop, QueryDrainStop::None) {
                            stop = cold_stop;
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                }
                if quantum_exhausted {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            })
                    };
                if let Some(phase) = phase_opt {
                    core_guard.set_single_exec_phase(phase, has_rows);
                }
                core_guard.remaining_boundaries = remaining_boundaries;
                let _ = DropGuard::dismiss(core_guard);
                res
            };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            core.mark_broken();
            return Err(err);
        }
        match stop {
            QueryDrainStop::None => {}
            QueryDrainStop::Broken(err) => {
                core.mark_broken();
                transport.as_transport_mut().break_connection();
                return Err(err);
            }
            QueryDrainStop::Immediate(err) => return Err(err),
            QueryDrainStop::LocalErr(err) => {
                let err = finish_local_error(
                    transport,
                    &mut core,
                    err,
                    on_error,
                    *limits,
                    &mut quantum,
                    None,
                )
                .await;
                core.disarm();
                return Err(err);
            }
        }
    }

    core.disarm();
    flush_trailing_sends(transport, &mut core, db_error).await?;
    let tag = match static_tag {
        Some(s) => Some(CommandTagText::from_static(s)),
        None => fallback_tag,
    };
    Ok(QueryCompletion {
        tag,
        rows_affected,
        rows_returned,
    })
}

/// 将预备查询结果收集入可复用的 [`OwnedBatch<A>`]（支持自定义分配器与零分配稳态复用）。
pub(crate) async fn query_collect_into_prepared<T, A, L, const PREVALIDATED: bool>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    exec: QueryExecOptions<L, PREVALIDATED>,
    batch: &mut OwnedBatch<A>,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    A: Allocator,
    L: Borrow<QueryLimits>,
{
    let QueryExecOptions {
        limits,
        scheduling,
        on_error,
    } = exec;
    let limits = limits.borrow();
    transport.as_transport().check_owner()?;
    batch.clear_rows_only();
    if let Err(err) = submit_prepared_query_checked::<PREVALIDATED, false, _>(
        transport, core, registry, stmt, params, limits,
    ) {
        batch.clear_layout();
        return Err(err);
    }
    let mut core = QueryCancelGuard::new(core, *limits, on_error);
    let layout = &stmt.layout;
    let has_rows = stmt.has_rows;
    let expected_cols = stmt.col_count();
    let is_single_col = expected_cols == 1;
    batch.set_layout_if_changed(layout);
    let mut batch = DropGuard::new(batch, OwnedBatch::clear_for_reuse);

    let mut controls = 0;
    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut static_tag: Option<&'static str> = None;
    let mut fallback_tag: Option<CommandTagText> = None;
    let mut rows_affected: Option<u64> = None;
    let mut rows_returned = 0_usize;
    let mut row_bytes = 0_usize;
    let mut db_error: Option<DatabaseError> = None;

    while core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            yield_on_transport(&mut quantum, transport, &mut core).await?;
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await
            .inspect_err(|_| core.mark_broken())?;
        quantum.refill_if(suspended);

        let init_coop_bytes = quantum.remaining_bytes();
        if has_rows
            && core.single_exec_phase() == Some(PipelinePhase::Bind)
            && core.remaining_boundaries == 1
            && limits.max_rows >= 1
            && limits.max_control_messages >= 2
            && rows_returned == 0
        {
            let mut fused_done = false;
            let fast_res =
                transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let max_row_payload =
                            max_frame_len.saturating_sub(5).min(limits.max_row_bytes);
                        let Some((d_payload, status, consumed)) =
                            match_fused_select1_ready(unread, max_row_payload)
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        let data_row = if is_single_col {
                            let Ok(r) = parse_single_column_data_row(d_payload) else {
                                return (0, false);
                            };
                            r
                        } else {
                            let Ok(r) = parse_data_row(d_payload) else {
                                return (0, false);
                            };
                            if r.len() != expected_cols {
                                return (0, false);
                            }
                            r
                        };
                        if batch.push_row_view(RowView::new(layout, data_row)).is_err() {
                            return (0, false);
                        }
                        static_tag = Some("SELECT 1");
                        rows_affected = Some(1);
                        rows_returned = 1;
                        core.set_single_exec_phase(PipelinePhase::Inactive, true);
                        core.remaining_boundaries = 0;
                        core.observe_ready(status);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(4);
                        fused_done = true;
                        (consumed, true)
                    });
            if let Err(err) = fast_res {
                core.mark_broken();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        // 在单次借用中连续排空缓冲内全部就绪帧，将协作额度与行相位驻留寄存器，并延迟至返回时一次性构造 QueryCompletion。
        let mut stop = QueryDrainStop::None;
        let mut phase_opt = core.single_exec_phase();
        let mut remaining_boundaries = core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res =
            {
                let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
                let mut fast_stopped = false;
                if has_rows
                    && remaining_boundaries == 1
                    && matches!(
                        phase_opt,
                        Some(PipelinePhase::Bind | PipelinePhase::Execute)
                    )
                {
                    let fast_res = transport.as_transport_mut().drain_unread_prefix(
                        |unread, max_frame_len| {
                            let max_frame_payload = max_frame_len.saturating_sub(5);
                            let mut cursor = unread;
                            let mut consumed = 0_usize;
                            #[cfg(feature = "diagnostics")]
                            let mut frames_count = 0_usize;
                            let mut stop_now = false;
                            if phase_opt == Some(PipelinePhase::Bind) {
                                let Some((&[b'2', 0, 0, 0, 4], rest)) =
                                    cursor.split_first_chunk::<5>()
                                else {
                                    return (0, false);
                                };
                                if rest.first() != Some(&b'D')
                                    || controls >= limits.max_control_messages
                                {
                                    return (0, false);
                                }
                                controls += 1;
                                consumed += 5;
                                #[cfg(feature = "diagnostics")]
                                {
                                    frames_count += 1;
                                }
                                cursor = rest;
                                phase_opt = Some(PipelinePhase::Execute);
                                if spend_buffered_frame(&mut coop_bytes, 0) {
                                    stop_now = true;
                                }
                            }
                            while !stop_now
                                && let Some((&[b'D', l0, l1, l2, l3], after_hdr)) =
                                    cursor.split_first_chunk::<5>()
                            {
                                let body = u32::from_be_bytes([l0, l1, l2, l3]);
                                let Some(payload_u32) = body.checked_sub(4) else {
                                    break;
                                };
                                let Ok(payload_len) = usize::try_from(payload_u32) else {
                                    break;
                                };
                                if payload_len > max_frame_payload {
                                    break;
                                }
                                let Some((d_payload, rest)) =
                                    after_hdr.split_at_checked(payload_len)
                                else {
                                    break;
                                };
                                if rows_returned >= limits.max_rows
                                    || row_bytes.saturating_add(payload_len) > limits.max_row_bytes
                                {
                                    break;
                                }
                                let data_row = if is_single_col {
                                    let Ok(r) = parse_single_column_data_row(d_payload) else {
                                        break;
                                    };
                                    r
                                } else {
                                    let Ok(r) = parse_data_row(d_payload) else {
                                        break;
                                    };
                                    if r.len() != expected_cols {
                                        break;
                                    }
                                    r
                                };
                                if rows_returned == 0 && rest.first() == Some(&b'D') {
                                    batch.hint_initial_grow(
                                        8,
                                        cursor.len().min(limits.max_row_bytes),
                                    );
                                }
                                rows_returned += 1;
                                row_bytes += payload_len;
                                let wire_len = payload_len + 5;
                                consumed += wire_len;
                                #[cfg(feature = "diagnostics")]
                                {
                                    frames_count += 1;
                                }
                                let exhausted = spend_buffered_frame(&mut coop_bytes, payload_len);
                                if let Err(err) =
                                    batch.push_validated_fields(data_row.fields_bytes())
                                {
                                    stop = QueryDrainStop::LocalErr(err);
                                    stop_now = true;
                                    break;
                                }
                                cursor = rest;
                                if exhausted {
                                    stop_now = true;
                                    break;
                                }
                            }
                            if !stop_now
                                && consumed > 0
                                && controls < limits.max_control_messages
                                && let Some((c_payload, status, trailer_len)) =
                                    match_fused_simple_cmd_ready(cursor, max_frame_payload)
                                && trailer_len <= coop_bytes
                                && let Ok(cc) = parse_command_complete(c_payload)
                            {
                                if let Some(s) = cc.static_tag {
                                    static_tag = Some(s);
                                    if fallback_tag.is_some() {
                                        fallback_tag = None;
                                    }
                                } else {
                                    record_dynamic_command_tag(
                                        &cc.tag,
                                        cc.raw,
                                        registry,
                                        &mut static_tag,
                                        &mut fallback_tag,
                                    );
                                }
                                rows_affected = cc.tag.rows_affected();
                                controls += 1;
                                consumed += trailer_len;
                                if coop_bytes != usize::MAX {
                                    coop_bytes -= trailer_len;
                                }
                                #[cfg(feature = "diagnostics")]
                                {
                                    frames_count += 2;
                                }
                                phase_opt = Some(PipelinePhase::Inactive);
                                remaining_boundaries = 0;
                                core_guard.observe_ready(status);
                                stop_now = true;
                            }
                            #[cfg(feature = "diagnostics")]
                            if frames_count > 0 {
                                crate::diagnostics::frames(frames_count);
                            }
                            (consumed, stop_now)
                        },
                    );
                    match fast_res {
                        Ok(stopped) => fast_stopped = stopped,
                        Err(err) => {
                            if let Some(phase) = phase_opt {
                                core_guard.set_single_exec_phase(phase, has_rows);
                            }
                            core_guard.remaining_boundaries = remaining_boundaries;
                            let _ = DropGuard::dismiss(core_guard);
                            quantum.set_remaining_bytes(coop_bytes);
                            core.mark_broken();
                            return Err(err);
                        }
                    }
                }
                let res =
                    if fast_stopped || !transport.as_transport().has_buffered_rx() {
                        Ok(())
                    } else {
                        transport.as_transport_mut().drain_buffered_frames(|frame| {
                let tag = frame.tag;
                let quantum_exhausted = spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                match (tag, phase_opt) {
                    (b'D', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) if has_rows => {
                        let data_row = if is_single_col {
                            match parse_single_column_data_row(frame.payload) {
                                Ok(r) => r,
                                Err(err) => {
                                    stop = QueryDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                        } else {
                            let r = match parse_data_row(frame.payload) {
                                Ok(r) => r,
                                Err(err) => {
                                    stop = QueryDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if r.len() != expected_cols {
                                stop = QueryDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "DataRow column count mismatches RowDescription",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            r
                        };
                        rows_returned = rows_returned.saturating_add(1);
                        row_bytes = row_bytes.saturating_add(frame.payload.len());
                        if rows_returned > limits.max_rows {
                            stop =
                                QueryDrainStop::LocalErr(Error::Limit("query exceeded max_rows"));
                            return DrainAction::ConsumeAndStop;
                        }
                        if row_bytes > limits.max_row_bytes {
                            stop = QueryDrainStop::LocalErr(Error::Limit(
                                "query exceeded max_row_bytes",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Err(err) = batch.push_validated_fields(data_row.fields_bytes()) {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'2', Some(PipelinePhase::Bind)) => {
                        phase_opt = Some(PipelinePhase::Execute);
                        if !frame.payload.is_empty() {
                            stop = QueryDrainStop::Broken(Error::protocol(
                                ProtocolError::TrailingBytes("BindComplete"),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Some(err) =
                            charge_control(limits.max_control_messages, &mut controls)
                        {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'C', Some(PipelinePhase::Execute | PipelinePhase::Inactive)) => {
                        if matches!(phase_opt, Some(PipelinePhase::Execute)) {
                            phase_opt = Some(PipelinePhase::Ready);
                        }
                        match parse_command_complete(frame.payload) {
                            Ok(cc) => {
                                if let Some(s) = cc.static_tag {
                                    static_tag = Some(s);
                                    if fallback_tag.is_some() {
                                        fallback_tag = None;
                                    }
                                } else {
                                    record_dynamic_command_tag(
                                        &cc.tag,
                                        cc.raw,
                                        registry,
                                        &mut static_tag,
                                        &mut fallback_tag,
                                    );
                                }
                                rows_affected = cc.tag.rows_affected();
                                if let Some(err) =
                                    charge_control(limits.max_control_messages, &mut controls)
                                {
                                    stop = QueryDrainStop::LocalErr(err);
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    (b'Z', Some(PipelinePhase::Ready | PipelinePhase::Inactive)) => {
                        match parse_ready_for_query(frame.payload) {
                            Ok(status) => {
                                phase_opt = Some(PipelinePhase::Inactive);
                                remaining_boundaries = remaining_boundaries.saturating_sub(1);
                                core_guard.observe_ready(status);
                                return DrainAction::ConsumeAndStop;
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    _ => {
                        if let Some(phase) = phase_opt {
                            core_guard.set_single_exec_phase(phase, has_rows);
                        }
                        core_guard.remaining_boundaries = remaining_boundaries;
                        if !core_guard.advance_query_response(tag) {
                            stop = QueryDrainStop::Broken(core_guard.unexpected_query_response());
                            return DrainAction::KeepAndStop;
                        }
                        phase_opt = core_guard.single_exec_phase();
                        remaining_boundaries = core_guard.remaining_boundaries;
                        let cold_stop = handle_cold_query_frame(
                            &mut core_guard,
                            frame,
                            &mut db_error,
                            &mut controls,
                            limits.max_control_messages,
                            "unexpected backend message during query_collect_into",
                        );
                        if !matches!(cold_stop, QueryDrainStop::None) {
                            stop = cold_stop;
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                }
                if quantum_exhausted {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            })
                    };
                if let Some(phase) = phase_opt {
                    core_guard.set_single_exec_phase(phase, has_rows);
                }
                core_guard.remaining_boundaries = remaining_boundaries;
                let _ = DropGuard::dismiss(core_guard);
                res
            };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            core.mark_broken();
            return Err(err);
        }
        match stop {
            QueryDrainStop::None => {}
            QueryDrainStop::Broken(err) => {
                core.mark_broken();
                transport.as_transport_mut().break_connection();
                return Err(err);
            }
            QueryDrainStop::Immediate(err) => {
                return Err(err);
            }
            QueryDrainStop::LocalErr(err) => {
                let err = finish_local_error(
                    transport,
                    &mut core,
                    err,
                    on_error,
                    *limits,
                    &mut quantum,
                    None,
                )
                .await;
                core.disarm();
                return Err(err);
            }
        }
    }

    core.disarm();
    flush_trailing_sends(transport, &mut core, db_error).await?;
    let _ = DropGuard::dismiss(batch);
    let tag = match static_tag {
        Some(s) => Some(CommandTagText::from_static(s)),
        None => fallback_tag,
    };
    Ok(QueryCompletion {
        tag,
        rows_affected,
        rows_returned,
    })
}

/// 同步提交简单查询协议请求，使调用方栈上格式化缓冲可在 `.await` 前释放。
pub(crate) fn submit_simple_query_checked<
    const CHECK_OWNER: bool,
    const PREVALIDATED: bool,
    T: WireTransport,
>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    sql: &str,
    limits: &QueryLimits,
) -> Result<(), Error> {
    if CHECK_OWNER {
        transport.as_transport().check_owner()?;
    }
    let tr = transport.as_transport_mut();
    if core.broken || core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    if core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if !PREVALIDATED {
        limits.validate()?;
    }
    core.submit_simple_query(tr, registry, sql)
}

/// 简单查询协议执行（支持 DDL、事务控制、`SET`、单句文本查询等，可将结果收集至 `OwnedBatch<A>`）。
pub(crate) async fn simple_query_collect_into<
    const CHECK_OWNER: bool,
    T,
    A,
    L,
    const PREVALIDATED: bool,
>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    sql: &str,
    exec: QueryExecOptions<L, PREVALIDATED>,
    mut batch: Option<&mut OwnedBatch<A>>,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    A: Allocator,
    L: Borrow<QueryLimits>,
{
    if CHECK_OWNER {
        transport.as_transport().check_owner()?;
    }
    if let Some(b) = batch.as_mut() {
        b.clear_for_reuse();
    }
    submit_simple_query_checked::<false, PREVALIDATED, _>(
        transport,
        core,
        registry,
        sql,
        exec.limits.borrow(),
    )?;
    finish_simple_query_collect_into(transport, core, registry, exec, batch).await
}

/// 接收已提交简单查询的完整协议响应并收尾。
pub(crate) async fn finish_simple_query_collect_into<T, A, L, const PREVALIDATED: bool>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    exec: QueryExecOptions<L, PREVALIDATED>,
    batch: Option<&mut OwnedBatch<A>>,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    A: Allocator,
    L: Borrow<QueryLimits>,
{
    let QueryExecOptions {
        limits,
        scheduling,
        on_error,
    } = exec;
    let limits = limits.borrow();
    let mut core = QueryCancelGuard::new(core, *limits, on_error);
    let mut batch = batch.map(|b| DropGuard::new(b, OwnedBatch::clear_for_reuse));
    let max_metadata_bytes = registry.limits.max_metadata_bytes;

    let mut controls = 0;
    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut expected_cols = None;
    let mut total_rows = 0_usize;
    let mut last_rows_returned = 0_usize;
    let mut completion = QueryCompletion {
        tag: None,
        rows_affected: None,
        rows_returned: 0,
    };
    let mut row_bytes = 0_usize;
    let mut db_error: Option<DatabaseError> = None;

    while core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            yield_on_transport(&mut quantum, transport, &mut core).await?;
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await
            .inspect_err(|_| core.mark_broken())?;
        quantum.refill_if(suspended);

        let init_coop_bytes = quantum.remaining_bytes();
        if batch.is_none()
            && core.can_fuse_simple_command_ready()
            && core.remaining_boundaries == 1
            && expected_cols.is_none()
            && db_error.is_none()
            && controls == 0
            && limits.max_control_messages >= 1
        {
            let mut fused_done = false;
            let fast_res =
                transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let Some((c_payload, status, consumed)) =
                            match_fused_simple_cmd_ready(unread, max_frame_len.saturating_sub(5))
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        if c_payload == b"BEGIN\0" {
                            completion.tag = Some(CommandTagText::from_static("BEGIN"));
                            completion.rows_affected = None;
                        } else if c_payload == b"COMMIT\0" {
                            completion.tag = Some(CommandTagText::from_static("COMMIT"));
                            completion.rows_affected = None;
                        } else if c_payload == b"ROLLBACK\0" {
                            completion.tag = Some(CommandTagText::from_static("ROLLBACK"));
                            completion.rows_affected = None;
                        } else {
                            let Ok(cc) = parse_command_complete(c_payload) else {
                                return (0, false);
                            };
                            if cc.static_tag.is_none() {
                                check_command_invalidation(&cc.tag, registry);
                            }
                            completion.rows_affected = cc.tag.rows_affected();
                            completion.tag =
                                Some(CommandTagText::from_static_or_str(cc.static_tag, cc.raw));
                        }
                        last_rows_returned = 0;
                        core.finish_fused_simple_ready(status);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(2);
                        fused_done = true;
                        (consumed, true)
                    });
            if let Err(err) = fast_res {
                core.mark_broken();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        let mut stop = QueryDrainStop::None;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res = {
            let mut core_guard = DropGuard::new(&mut *core, ProtocolCore::mark_broken);
            let res = transport.as_transport_mut().drain_buffered_frames(|frame| {
                let tag = frame.tag;
                if !core_guard.advance_query_response(tag) {
                    stop = QueryDrainStop::Broken(core_guard.unexpected_query_response());
                    return DrainAction::KeepAndStop;
                }
                let quantum_exhausted = spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                match tag {
                    b'C' => match parse_command_complete(frame.payload) {
                        Ok(cc) => {
                            if cc.static_tag.is_none() {
                                check_command_invalidation(&cc.tag, registry);
                            }
                            // 无行结果没有 RowDescription，完成时须清除前一条语句留下的行和列。
                            if expected_cols.take().is_none() {
                                last_rows_returned = 0;
                                if let Some(ref mut rows) = batch {
                                    rows.clear_for_reuse();
                                }
                            }
                            completion.rows_affected = cc.tag.rows_affected();
                            completion.tag =
                                Some(CommandTagText::from_static_or_str(cc.static_tag, cc.raw));
                            if let Some(err) =
                                charge_control(limits.max_control_messages, &mut controls)
                            {
                                stop = QueryDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        Err(err) => {
                            stop = QueryDrainStop::Broken(Error::protocol(err));
                            return DrainAction::ConsumeAndStop;
                        }
                    },
                    b'Z' => match parse_ready_for_query(frame.payload) {
                        Ok(status) => {
                            core_guard.observe_ready(status);
                            core_guard.remaining_boundaries =
                                core_guard.remaining_boundaries.saturating_sub(1);
                            return DrainAction::ConsumeAndStop;
                        }
                        Err(err) => {
                            stop = QueryDrainStop::Broken(Error::protocol(err));
                            return DrainAction::ConsumeAndStop;
                        }
                    },
                    b'T' => {
                        last_rows_returned = 0;
                        let local_err = if let Some(ref mut b) = batch {
                            match RowLayout::from_wire_payload(
                                frame.payload,
                                None,
                                limits.max_columns,
                                max_metadata_bytes,
                            ) {
                                Ok(l) => {
                                    expected_cols = Some(l.len());
                                    b.clear_rows_with_owned_layout(l);
                                    None
                                }
                                Err(Error::Protocol(err)) => {
                                    stop = QueryDrainStop::Broken(Error::Protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                Err(err) => Some(err),
                            }
                        } else {
                            // simple_execute 无需列元数据所有权：仅单遍校验列描述与限额，零 RowLayout/Arc 堆分配。
                            match parse_row_description(frame.payload) {
                                Ok(desc) => {
                                    if desc.len() > limits.max_columns {
                                        Some(Error::Limit("row description exceeds max_columns"))
                                    } else {
                                        let fixed_wire = desc.len().saturating_mul(19);
                                        let names_len =
                                            desc.fields_bytes_len().saturating_sub(fixed_wire);
                                        let meta_bytes = desc
                                            .len()
                                            .checked_mul(size_of::<crate::result::Column>())
                                            .and_then(|n| n.checked_add(names_len));
                                        if meta_bytes.is_none_or(|m| m > max_metadata_bytes) {
                                            Some(Error::Limit(
                                                "row metadata exceeds max_metadata_bytes",
                                            ))
                                        } else {
                                            expected_cols = Some(desc.len());
                                            None
                                        }
                                    }
                                }
                                Err(err) => {
                                    stop = QueryDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                        };
                        if let Some(err) = local_err
                            .or_else(|| charge_control(limits.max_control_messages, &mut controls))
                        {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    b'D' => {
                        let row = match parse_data_row(frame.payload) {
                            Ok(r) => r,
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        };
                        if Some(row.len()) != expected_cols {
                            stop = QueryDrainStop::Broken(Error::protocol(
                                ProtocolError::InvalidField(
                                    "simple query DataRow column count mismatch",
                                ),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        total_rows = total_rows.saturating_add(1);
                        last_rows_returned = last_rows_returned.saturating_add(1);
                        row_bytes = row_bytes.saturating_add(frame.payload.len());
                        if total_rows > limits.max_rows {
                            stop =
                                QueryDrainStop::LocalErr(Error::Limit("query exceeded max_rows"));
                            return DrainAction::ConsumeAndStop;
                        }
                        if row_bytes > limits.max_row_bytes {
                            stop = QueryDrainStop::LocalErr(Error::Limit(
                                "query exceeded max_row_bytes",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Some(ref mut b) = batch
                            && let Err(err) = b.push_validated_fields(row.fields_bytes())
                        {
                            stop = QueryDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    _ => {
                        let cold_stop = handle_cold_query_frame(
                            &mut core_guard,
                            frame,
                            &mut db_error,
                            &mut controls,
                            limits.max_control_messages,
                            "unexpected backend message during simple query",
                        );
                        if !matches!(cold_stop, QueryDrainStop::None) {
                            stop = cold_stop;
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                }
                if quantum_exhausted {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            });
            let _ = DropGuard::dismiss(core_guard);
            res
        };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            core.mark_broken();
            return Err(err);
        }
        match stop {
            QueryDrainStop::None => {}
            QueryDrainStop::Broken(err) => {
                core.mark_broken();
                transport.as_transport_mut().break_connection();
                return Err(err);
            }
            QueryDrainStop::Immediate(err) => {
                return Err(err);
            }
            QueryDrainStop::LocalErr(err) => {
                let err = finish_local_error(
                    transport,
                    &mut core,
                    err,
                    on_error,
                    *limits,
                    &mut quantum,
                    None,
                )
                .await;
                core.disarm();
                return Err(err);
            }
        }
    }

    core.disarm();
    flush_trailing_sends(transport, &mut core, db_error).await?;
    if let Some(b) = batch {
        let _ = DropGuard::dismiss(b);
    }
    completion.rows_returned = last_rows_returned;
    Ok(completion)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowStreamPhase {
    Active,
    /// `OnError::RecoverExplicitly` 触发限额错误后挂起：允许调用 `finish()` 或丢弃后由连接 `recover_to_ready()` 排空。
    RecoverableHalted,
    Finished,
}

/// 零拷贝逐行借用流：直接借用接收缓冲帧交付 [`RowView`]，不产生行级堆拷贝。
///
/// 显式调用 [`Self::finish`] 收尾并返回 [`QueryCompletion`]；若中途丢弃未读完的流，
/// 连接将按 `on_error` 置为 `Recoverable` 或 `DiscardOnly`（绝不在 `Drop` 中隐式 I/O）。
#[derive(Debug)]
pub struct RowStream<'c, T: WireTransport> {
    transport: &'c mut T,
    core: &'c mut ProtocolCore,
    registry: &'c mut StatementRegistry,
    layout: RowLayout,
    options: QueryOptions,
    quantum: ExecutionQuantum,
    has_rows: bool,
    pending_frame_to_consume: bool,
    needs_initial_flush: bool,
    delivered_rows: usize,
    seen_rows: usize,
    controls: usize,
    row_bytes: usize,
    completion: DrainCompletion,
    phase: RowStreamPhase,
}

impl<'c, T: WireTransport> RowStream<'c, T> {
    pub(crate) fn start_prepared<const PREVALIDATED: bool>(
        transport: &'c mut T,
        core: &'c mut ProtocolCore,
        registry: &'c mut StatementRegistry,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<Self, Error> {
        submit_prepared_query::<PREVALIDATED, _>(
            transport,
            core,
            registry,
            stmt,
            params,
            &options.limits,
        )?;
        let tr_ref = transport.as_transport();
        let needs_initial_flush =
            !tr_ref.has_buffered_rx() || tr_ref.should_flush_before_buffered_read();
        Ok(Self {
            transport,
            core,
            registry,
            layout: stmt.layout.clone(),
            options,
            quantum: ExecutionQuantum::new(options.scheduling),
            has_rows: stmt.has_rows(),
            pending_frame_to_consume: false,
            needs_initial_flush,
            delivered_rows: 0,
            seen_rows: 0,
            controls: 0,
            row_bytes: 0,
            completion: DrainCompletion::default(),
            phase: RowStreamPhase::Active,
        })
    }

    /// 结果列布局。
    #[must_use]
    #[inline]
    pub fn layout(&self) -> &RowLayout {
        &self.layout
    }

    /// 返回当前行流是否已结束。
    #[must_use]
    #[inline]
    pub const fn is_finished(&self) -> bool {
        matches!(self.phase, RowStreamPhase::Finished)
    }

    #[cold]
    async fn halt_after_error(&mut self, err: Error) -> Error {
        if self.core.remaining_boundaries == 0 {
            self.phase = RowStreamPhase::Finished;
            return err;
        }
        match self.options.on_error {
            OnError::RecoverExplicitly => {
                self.core.record_recovery_limits(self.options.limits);
                self.phase = RowStreamPhase::RecoverableHalted;
                return err;
            }
            OnError::Discard => {
                self.core.mark_discard_only();
                self.phase = RowStreamPhase::Finished;
                return err;
            }
            OnError::DrainToReady => {}
        }
        // 自动排空可能等待后续帧。即使这次读取被取消，下一次读取也不能恢复行交付。
        self.phase = RowStreamPhase::RecoverableHalted;
        let out = Box::pin(drain_local_error_to_ready(
            self.transport,
            self.core,
            err,
            self.options.limits,
            &mut self.quantum,
            Some(&mut self.completion),
        ))
        .await;
        self.phase = if self.core.remaining_boundaries == 0 || self.core.discard_only {
            RowStreamPhase::Finished
        } else {
            RowStreamPhase::RecoverableHalted
        };
        out
    }

    /// 读取下一条零拷贝借用数据行；返回 `Ok(None)` 表示所有行已读完，调用方可接着调用 [`Self::finish`]。
    pub async fn next_row(&mut self) -> Result<Option<RowView<'_>>, Error> {
        if !self.advance_active().await? {
            return Ok(None);
        }
        let fields = self
            .transport
            .as_transport()
            .current_frame_payload_cached(2)
            .ok_or_else(|| Error::protocol(ProtocolError::Truncated("DataRow")))?;
        Ok(Some(RowView::from_validated_fields(&self.layout, fields)))
    }

    async fn advance_active(&mut self) -> Result<bool, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.phase = RowStreamPhase::Finished;
            return Err(Error::Broken);
        }
        match self.phase {
            RowStreamPhase::Finished => return Ok(false),
            RowStreamPhase::RecoverableHalted => return Err(Error::Busy),
            RowStreamPhase::Active => {}
        }
        if self.pending_frame_to_consume {
            self.pending_frame_to_consume = false;
            if let Err(err) = self.transport.as_transport_mut().consume_frame() {
                self.core.mark_broken();
                self.phase = RowStreamPhase::Finished;
                return Err(err);
            }
        }

        let is_single_col = self.layout.len() == 1;
        while self.core.remaining_boundaries > 0 {
            if self.quantum.is_exhausted()
                && let Err(err) =
                    yield_on_transport(&mut self.quantum, self.transport, self.core).await
            {
                self.phase = RowStreamPhase::Finished;
                return Err(err);
            }
            if self.needs_initial_flush {
                let suspended = match self
                    .transport
                    .as_transport_mut()
                    .next_frame_after_owner_check()
                    .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        self.core.mark_broken();
                        self.phase = RowStreamPhase::Finished;
                        return Err(err);
                    }
                };
                self.quantum.refill_if(suspended);
                self.needs_initial_flush = self
                    .transport
                    .as_transport()
                    .should_flush_before_buffered_read();
            }

            // 单次帧查询同时完成就绪判定、单列快路径与控制帧快速分发，避免重复查帧与冗余解析。
            enum RowCheck {
                NeedMore,
                HandledControl(usize, u8),
                ValidRow { payload_len: usize },
                Fatal(DatabaseError),
                Broken(Error),
                Immediate(Error),
                Protocol(ProtocolError),
            }

            let had_db_error = self.completion.error.is_some();
            let check = {
                let tr = self.transport.as_transport_mut();
                match tr.try_current_frame() {
                    Err(err) => {
                        self.core.mark_broken();
                        self.phase = RowStreamPhase::Finished;
                        return Err(err);
                    }
                    Ok(None) => RowCheck::NeedMore,
                    Ok(Some(frame)) => {
                        if let Err(err) = self.core.check_query_response(frame.tag) {
                            tr.break_connection();
                            self.phase = RowStreamPhase::Finished;
                            return Err(err);
                        }
                        let frame_len = frame.payload.len().saturating_add(5);
                        match frame.tag {
                            b'D' => {
                                if is_single_col {
                                    match parse_scalar_data_row(frame.payload) {
                                        Ok(_) => RowCheck::ValidRow {
                                            payload_len: frame.payload.len(),
                                        },
                                        Err(err) => RowCheck::Protocol(err),
                                    }
                                } else {
                                    match parse_data_row(frame.payload) {
                                        Ok(r) if self.has_rows && r.len() == self.layout.len() => {
                                            RowCheck::ValidRow {
                                                payload_len: frame.payload.len(),
                                            }
                                        }
                                        Ok(_) => RowCheck::Protocol(ProtocolError::InvalidField(
                                            "RowStream DataRow column count mismatch",
                                        )),
                                        Err(err) => RowCheck::Protocol(err),
                                    }
                                }
                            }
                            b'2' => {
                                if frame.payload.is_empty() {
                                    RowCheck::HandledControl(frame_len, frame.tag)
                                } else {
                                    RowCheck::Protocol(ProtocolError::TrailingBytes("BindComplete"))
                                }
                            }
                            b'C' => match parse_command_complete(frame.payload) {
                                Ok(cc) => {
                                    if cc.static_tag.is_none() {
                                        check_command_invalidation(&cc.tag, self.registry);
                                    }
                                    self.completion.rows_affected = cc.tag.rows_affected();
                                    self.completion.tag = Some(CommandTagText::from_static_or_str(
                                        cc.static_tag,
                                        cc.raw,
                                    ));
                                    RowCheck::HandledControl(frame_len, frame.tag)
                                }
                                Err(err) => RowCheck::Protocol(err),
                            },
                            b'Z' => match parse_ready_for_query(frame.payload) {
                                Ok(status) => {
                                    self.core.observe_ready(status);
                                    self.core.remaining_boundaries =
                                        self.core.remaining_boundaries.saturating_sub(1);
                                    RowCheck::HandledControl(frame_len, frame.tag)
                                }
                                Err(err) => RowCheck::Protocol(err),
                            },
                            _ => match parse_backend(frame) {
                                Err(err) => RowCheck::Protocol(err),
                                Ok(msg) => match self.core.handle_async_message(&msg) {
                                    Err(err) => {
                                        if self.core.broken {
                                            RowCheck::Broken(err)
                                        } else {
                                            RowCheck::Immediate(err)
                                        }
                                    }
                                    Ok(true) => RowCheck::HandledControl(frame_len, frame.tag),
                                    Ok(false) => match msg {
                                        BackendMessage::EmptyQueryResponse => {
                                            RowCheck::HandledControl(frame_len, frame.tag)
                                        }
                                        BackendMessage::ErrorResponse(err) => {
                                            let dbe = DatabaseError::from_response(err);
                                            if dbe.is_fatal() {
                                                RowCheck::Fatal(dbe)
                                            } else {
                                                let _ = self.completion.error.get_or_insert(dbe);
                                                RowCheck::HandledControl(frame_len, frame.tag)
                                            }
                                        }
                                        _ => RowCheck::Protocol(ProtocolError::InvalidField(
                                            "unexpected message in RowStream",
                                        )),
                                    },
                                },
                            },
                        }
                    }
                }
            };

            match check {
                RowCheck::NeedMore => {
                    let suspended = match self
                        .transport
                        .as_transport_mut()
                        .next_frame_after_owner_check()
                        .await
                    {
                        Ok(s) => s,
                        Err(err) => {
                            self.core.mark_broken();
                            self.phase = RowStreamPhase::Finished;
                            return Err(err);
                        }
                    };
                    self.quantum.refill_if(suspended);
                }
                RowCheck::Fatal(dbe) => {
                    self.core.mark_broken();
                    self.transport.as_transport_mut().break_connection();
                    self.phase = RowStreamPhase::Finished;
                    return Err(Error::Database(dbe));
                }
                RowCheck::Broken(err) => {
                    self.core.mark_broken();
                    self.transport.as_transport_mut().break_connection();
                    self.phase = RowStreamPhase::Finished;
                    return Err(err);
                }
                RowCheck::Immediate(err) => {
                    self.phase = RowStreamPhase::Finished;
                    return Err(err);
                }
                RowCheck::Protocol(err) => {
                    self.core.mark_broken();
                    self.transport.as_transport_mut().break_connection();
                    self.phase = RowStreamPhase::Finished;
                    return Err(Error::protocol(err));
                }
                RowCheck::HandledControl(frame_len, tag) => {
                    if let Err(err) = self.transport.as_transport_mut().consume_frame() {
                        self.core.mark_broken();
                        self.phase = RowStreamPhase::Finished;
                        return Err(err);
                    }
                    self.quantum.spend_bytes(frame_len);
                    if !(tag == b'E' && !had_db_error)
                        && let Some(err) =
                            self.options.limits.count_control(&mut self.controls, tag)
                    {
                        return Err(self.halt_after_error(err).await);
                    }
                }
                RowCheck::ValidRow { payload_len } => {
                    let next_rows = self.seen_rows.saturating_add(1);
                    let next_bytes = self.row_bytes.saturating_add(payload_len);
                    let limit_err = if next_rows > self.options.limits.max_rows {
                        Some(Error::Limit("query exceeded max_rows"))
                    } else if next_bytes > self.options.limits.max_row_bytes {
                        Some(Error::Limit("query exceeded max_row_bytes"))
                    } else {
                        None
                    };
                    if let Some(err) = limit_err {
                        if let Err(consume_err) = self.transport.as_transport_mut().consume_frame()
                        {
                            self.core.mark_broken();
                            self.phase = RowStreamPhase::Finished;
                            return Err(consume_err);
                        }
                        return Err(self.halt_after_error(err).await);
                    }
                    self.seen_rows = next_rows;
                    self.delivered_rows = self.delivered_rows.saturating_add(1);
                    self.row_bytes = next_bytes;
                    self.quantum.spend_bytes(payload_len.saturating_add(5));
                    self.pending_frame_to_consume = true;
                    return Ok(true);
                }
            }
        }

        self.core.clear_recovery_limits();
        let trailing =
            flush_trailing_sends(self.transport, self.core, self.completion.error.clone()).await;
        self.phase = RowStreamPhase::Finished;
        trailing?;
        Ok(false)
    }

    /// 在单次借用中连续批量排空活跃行流剩余帧并校验协议与限额（供 [`Self::finish`] 调用）。
    async fn drain_active_to_finish(&mut self) -> Result<(), Error> {
        if self.pending_frame_to_consume {
            self.transport.as_transport_mut().consume_frame()?;
            self.pending_frame_to_consume = false;
        }
        let is_single_col = self.layout.len() == 1;
        let has_rows = self.has_rows;
        let col_count = self.layout.len();
        let limits = self.options.limits;

        while self.core.remaining_boundaries > 0 {
            if self.quantum.is_exhausted() {
                yield_on_transport(&mut self.quantum, self.transport, self.core)
                    .await
                    .inspect_err(|_| self.phase = RowStreamPhase::Finished)?;
            }
            let suspended = self
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| {
                    self.core.mark_broken();
                    self.phase = RowStreamPhase::Finished;
                })?;
            self.quantum.refill_if(suspended);
            self.needs_initial_flush = self
                .transport
                .as_transport()
                .should_flush_before_buffered_read();

            let mut stop = QueryDrainStop::None;
            let mut coop_bytes = self.quantum.remaining_bytes();
            let mut in_rows = self.core.is_expecting_single_execute_rows();
            let drain_res = self
                .transport
                .as_transport_mut()
                .drain_buffered_frames(|frame| {
                    let tag = frame.tag;
                    if !(tag == b'D' && in_rows) {
                        if !self.core.advance_query_response(tag) {
                            stop = QueryDrainStop::Broken(self.core.unexpected_query_response());
                            return DrainAction::KeepAndStop;
                        }
                        in_rows = self.core.is_expecting_single_execute_rows();
                    }
                    let quantum_exhausted =
                        spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                    match tag {
                        b'D' => {
                            if is_single_col {
                                if let Err(err) = parse_scalar_data_row(frame.payload) {
                                    stop = QueryDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            } else {
                                match parse_data_row(frame.payload) {
                                    Ok(r) if has_rows && r.len() == col_count => {}
                                    Ok(_) => {
                                        stop = QueryDrainStop::Broken(Error::protocol(
                                            ProtocolError::InvalidField(
                                                "RowStream DataRow column count mismatch",
                                            ),
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    Err(err) => {
                                        stop = QueryDrainStop::Broken(Error::protocol(err));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                }
                            }
                            let next_rows = self.seen_rows.saturating_add(1);
                            let next_bytes = self.row_bytes.saturating_add(frame.payload.len());
                            if next_rows > limits.max_rows {
                                stop = QueryDrainStop::LocalErr(Error::Limit(
                                    "query exceeded max_rows",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if next_bytes > limits.max_row_bytes {
                                stop = QueryDrainStop::LocalErr(Error::Limit(
                                    "query exceeded max_row_bytes",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            self.seen_rows = next_rows;
                            self.row_bytes = next_bytes;
                        }
                        b'2' => {
                            if !frame.payload.is_empty() {
                                stop = QueryDrainStop::Broken(Error::protocol(
                                    ProtocolError::TrailingBytes("BindComplete"),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if let Some(err) =
                                charge_control(limits.max_control_messages, &mut self.controls)
                            {
                                stop = QueryDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        b'C' => match parse_command_complete(frame.payload) {
                            Ok(cc) => {
                                if cc.static_tag.is_none() {
                                    check_command_invalidation(&cc.tag, self.registry);
                                }
                                self.completion.rows_affected = cc.tag.rows_affected();
                                self.completion.tag =
                                    Some(CommandTagText::from_static_or_str(cc.static_tag, cc.raw));
                                if let Some(err) =
                                    charge_control(limits.max_control_messages, &mut self.controls)
                                {
                                    stop = QueryDrainStop::LocalErr(err);
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        },
                        b'Z' => match parse_ready_for_query(frame.payload) {
                            Ok(status) => {
                                self.core.observe_ready(status);
                                self.core.remaining_boundaries =
                                    self.core.remaining_boundaries.saturating_sub(1);
                                return DrainAction::ConsumeAndStop;
                            }
                            Err(err) => {
                                stop = QueryDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        },
                        _ => {
                            let cold_stop = handle_cold_query_frame(
                                self.core,
                                frame,
                                &mut self.completion.error,
                                &mut self.controls,
                                limits.max_control_messages,
                                "unexpected message in RowStream",
                            );
                            if !matches!(cold_stop, QueryDrainStop::None) {
                                stop = cold_stop;
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                    }
                    if quantum_exhausted {
                        DrainAction::ConsumeAndStop
                    } else {
                        DrainAction::Continue
                    }
                });
            self.quantum.set_remaining_bytes(coop_bytes);
            if let Err(err) = drain_res {
                self.core.mark_broken();
                self.phase = RowStreamPhase::Finished;
                return Err(err);
            }
            match stop {
                QueryDrainStop::None => {}
                QueryDrainStop::Broken(err) => {
                    self.core.mark_broken();
                    self.transport.as_transport_mut().break_connection();
                    self.phase = RowStreamPhase::Finished;
                    return Err(err);
                }
                QueryDrainStop::Immediate(err) => {
                    self.phase = RowStreamPhase::Finished;
                    return Err(err);
                }
                QueryDrainStop::LocalErr(err) => {
                    return Err(self.halt_after_error(err).await);
                }
            }
        }
        self.phase = RowStreamPhase::Finished;
        Ok(())
    }

    /// 显式完结行流（若仍有未读完的剩余行将安全排空，但不计入 `rows_returned`），返回 [`QueryCompletion`]。
    pub async fn finish(mut self) -> Result<QueryCompletion, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.phase = RowStreamPhase::Finished;
            return Err(Error::Broken);
        }
        let delivered_rows = self.delivered_rows;
        match self.phase {
            RowStreamPhase::Active => {
                // 仍在执行的语句在单次借用中连续批量排空剩余帧并校验协议与限额，免去逐行构造 RowView 与重复查帧。
                self.drain_active_to_finish().await?;
            }
            RowStreamPhase::RecoverableHalted => {
                drain_to_ready_with_completion(
                    self.transport,
                    self.core,
                    self.options.limits,
                    &mut self.quantum,
                    Some(&mut self.completion),
                )
                .await?;
            }
            RowStreamPhase::Finished => {}
        }
        self.core.clear_recovery_limits();
        let trailing =
            flush_trailing_sends(self.transport, self.core, self.completion.error.take()).await;
        self.phase = RowStreamPhase::Finished;
        trailing?;
        Ok(QueryCompletion {
            tag: self.completion.tag.take(),
            rows_affected: self.completion.rows_affected,
            rows_returned: delivered_rows,
        })
    }
}

impl<T: WireTransport> Drop for RowStream<'_, T> {
    fn drop(&mut self) {
        if self.pending_frame_to_consume {
            drop(self.transport.as_transport_mut().consume_frame());
            self.pending_frame_to_consume = false;
        }
        if self.phase != RowStreamPhase::Finished
            && self.core.remaining_boundaries > 0
            && !self.core.broken
            && !self.core.discard_only
        {
            if self.options.on_error == OnError::Discard {
                self.core.mark_discard_only();
            } else {
                self.core.record_recovery_limits(self.options.limits);
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;

    #[test]
    fn command_tag_text_layout_and_exact_parsing() {
        assert!(size_of::<CommandTagText>() <= 32);

        let static_tag = CommandTagText::new("SELECT 1");
        assert!(matches!(static_tag.0, CommandTagRepr::Static("SELECT 1")));
        assert_eq!(static_tag.as_str(), "SELECT 1");

        let inline_tag = CommandTagText::new("SELECT 42");
        assert!(matches!(inline_tag.0, CommandTagRepr::Inline { .. }));
        assert_eq!(inline_tag.as_str(), "SELECT 42");

        let long_raw = "CREATE MATERIALIZED VIEW WITH VERY LONG TAG";
        let heap_tag = CommandTagText::new(long_raw);
        assert!(matches!(heap_tag.0, CommandTagRepr::Heap(_)));
        assert_eq!(heap_tag.as_str(), long_raw);

        let cc_fast = parse_command_complete(b"SELECT 1\0").unwrap();
        assert_eq!(cc_fast.static_tag, Some("SELECT 1"));
        assert_eq!(cc_fast.tag, CommandTag::Select(1));

        // 非规范写法（如前导零）必须原样保留原始标签文本，不得被静态标签覆盖。
        let cc_noncanon = parse_command_complete(b"SELECT 01\0").unwrap();
        assert_eq!(cc_noncanon.static_tag, None);
        assert_eq!(cc_noncanon.raw, "SELECT 01");
        assert_eq!(cc_noncanon.tag, CommandTag::Select(1));
        assert_eq!(
            CommandTagText::from_static_or_str(cc_noncanon.static_tag, cc_noncanon.raw).as_str(),
            "SELECT 01"
        );
    }
}
