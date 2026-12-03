//! 分段拉取游标（PostgreSQL `Portal`）。
//!
//! 关键契约：
//! - 游标名称采用栈上固定缓冲 [`PortalName`] 格式化，零堆分配。
//! - `Exhausted` 态调用 `close()` 正常发 `Close('P') + Sync`。
//! - `close(self)` 消费游标所有权：若发包前返回本地错误（如 `WrongRuntime`），游标无法再关闭，析构时自动标记 `DiscardOnly` 防止泄露服务端游标。
//! - `bind` / `fetch_for_each` 异步等待期被中途取消，或未调用 `close().await` 即丢弃游标时，
//!   自动将连接标记为 `DiscardOnly`，绝不向后续查询泄露未同步响应或孤儿服务端游标。
//! - 绑定预检将 `Close('P')` 报文开销（`CLOSE_MESSAGE_OVERHEAD`）一并计入 `max_request_len`。

use std::{alloc::Allocator, mem::DropGuard};

use crate::{
    Error, OnError, QueryOptions,
    client::{
        boundary::{
            DrainCompletion, ManagementDrain, ProtocolCore, drain_management_to_ready,
            flush_trailing_sends, management_cleanup,
        },
        query::CommandTagText,
        statement::{PreparedStatement, StatementRegistry},
    },
    config::{PortalFetchLimits, QueryLimits},
    error::DatabaseError,
    result::{OwnedBatch, RowLayout, RowView},
    scheduler::{ExecutionQuantum, ExecutionScheduling, byte_work_units},
    transport::{DrainAction, WireTransport},
    types::Parameter,
    wire::{
        BackendMessage, CLOSE_MESSAGE_OVERHEAD, PortalName, ProtocolError, encode_bind_validated,
        encode_close_portal_validated, encode_execute_validated, encode_flush, encode_sync,
        parse_backend, parse_command_complete, parse_data_row, parse_ready_for_query,
        parse_single_column_data_row,
    },
};

/// 单次游标拉取结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalFetchCompletion {
    /// 本次拉取实际交付的数据行数。
    pub rows_returned: usize,
    /// `true` 表示服务端返回 `PortalSuspended`（仍有后续行待拉取）；`false` 表示游标已穷尽。
    pub suspended: bool,
    /// 穷尽时的命令标签（挂起时为 `None`；标准标签内联零堆分配）。
    pub tag: Option<CommandTagText>,
    /// 穷尽时的受影响行数（若命令带行数语义）。
    pub rows_affected: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortalPhase {
    Open,
    /// Execute 已发布但尚未确认其尾部；禁止开始第二次拉取或直接关闭。
    Fetching,
    Exhausted,
    /// `OnError::RecoverExplicitly` 触发错误并已入队 `Close + Sync` 后挂起：
    /// 调用 `close().await` 将刷出并排空至 `ReadyForQuery`，丢弃则保持连接处于 `ReuseState::Recoverable`。
    RecoverableHalted,
    Closed,
}

/// 绑定到连接上的命名 PostgreSQL 游标（Portal），用于受控分批流式拉取超大结果集。
#[derive(Debug)]
pub struct Portal<'c, T: WireTransport> {
    transport: &'c mut T,
    core: &'c mut ProtocolCore,
    layout: RowLayout,
    drain_limits: QueryLimits,
    scheduling: ExecutionScheduling,
    portal_id: u64,
    /// `RecoverableHalted` 挂起前在本次拉取中已经消耗的控制消息数，供延迟 `close().await` 连续计费。
    halted_controls: usize,
    has_rows: bool,
    on_error: OnError,
    phase: PortalPhase,
}

impl<'c, T: WireTransport> Portal<'c, T> {
    pub(crate) async fn bind(
        transport: &'c mut T,
        core: &'c mut ProtocolCore,
        registry: &mut StatementRegistry,
        next_portal_id: &mut u64,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<Self, Error> {
        transport.as_transport().check_owner()?;
        let tr = transport.as_transport_mut();
        if core.broken || core.discard_only || tr.is_broken() {
            return Err(Error::Broken);
        }
        if core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        options.limits.validate()?;
        core.sync_statements(registry);
        registry.check_owner(stmt)?;
        stmt.check_column_limit(options.limits.max_columns)?;
        stmt.validate_parameters(params)?;

        let portal_id = *next_portal_id;
        let next_id = portal_id
            .checked_add(1)
            .ok_or_else(|| Error::Limit("portal ID exhausted"))?;
        let name = PortalName::numbered(portal_id);
        let max_req = tr.max_request_len();
        // 预检确保后续 Close('P') + Sync 一定能落入 max_request_len。
        let close_reserve = CLOSE_MESSAGE_OVERHEAD
            .saturating_add(name.as_bytes().len())
            .saturating_add(5);
        if close_reserve > max_req {
            return Err(Error::Limit("portal close message exceeds max_request_len"));
        }

        tr.discard_staged();
        let bind_res = encode_bind_validated(
            tr.stage_mut(),
            name.as_bytes(),
            stmt.name.as_bytes(),
            params,
            &stmt.result_formats,
            max_req,
        )
        .and_then(|()| encode_flush(tr.stage_mut(), max_req))
        .and_then(|()| tr.commit_staged().map(|_| ()));
        if let Err(err) = bind_res {
            tr.discard_staged();
            return Err(err);
        }
        *next_portal_id = next_id;

        // Bind + Flush 没有 Sync。在连接上登记这次独占交换，直到 Close/Sync 已经进入发送队列。
        core.exclusive_exchange = true;
        let mut cancel_guard = DropGuard::new(&mut *core, ProtocolCore::mark_discard_only);
        let mut quantum = ExecutionQuantum::new(options.scheduling);
        let mut bound = false;
        let mut controls = 0;
        while !bound {
            if quantum.is_exhausted() {
                quantum
                    .yield_on_worker(transport.as_transport().owner())
                    .await?;
            }
            let tr = transport.as_transport_mut();
            let suspended = tr.next_frame_after_owner_check().await?;
            quantum.refill_if(suspended);

            let tag;
            let (frame_len, db_err) = {
                let frame = tr
                    .try_current_frame()?
                    .ok_or_else(|| Error::InvalidInput("missing frame during portal bind"))?;
                tag = frame.tag;
                let frame_len = frame.payload.len().saturating_add(5);
                let msg = match parse_backend(frame) {
                    Ok(m) => m,
                    Err(err) => {
                        cancel_guard.mark_broken();
                        tr.break_connection();
                        return Err(Error::protocol(err));
                    }
                };
                let handled_async = match cancel_guard.handle_async_message(&msg) {
                    Ok(handled) => handled,
                    Err(err) => {
                        if cancel_guard.broken {
                            tr.break_connection();
                        }
                        return Err(err);
                    }
                };
                if handled_async {
                    (frame_len, None)
                } else {
                    match msg {
                        BackendMessage::BindComplete => {
                            bound = true;
                            (frame_len, None)
                        }
                        BackendMessage::ErrorResponse(err) => {
                            let dbe = DatabaseError::from_response(err);
                            if dbe.is_fatal() {
                                cancel_guard.mark_broken();
                                tr.break_connection();
                                return Err(Error::Database(dbe));
                            }
                            (frame_len, Some(dbe))
                        }
                        _ => {
                            cancel_guard.mark_broken();
                            tr.break_connection();
                            return Err(Error::protocol(ProtocolError::InvalidField(
                                "unexpected message during Portal::bind",
                            )));
                        }
                    }
                }
            };
            transport.as_transport_mut().consume_frame()?;
            quantum.spend_bytes(frame_len);

            cancel_guard.charge_control_limit(
                options.limits.max_control_messages,
                &mut controls,
                tag,
                false,
            )?;
            if let Some(dbe) = db_err {
                // 发一条 Sync 同步错误状态，保持连接可复用；编码或提交失败时按 Cleanup 语义保留主数据库错误。
                let tr = transport.as_transport_mut();
                tr.discard_staged();
                let sync_res = encode_sync(tr.stage_mut(), max_req)
                    .and_then(|()| tr.commit_staged().map(|_| ()));
                if let Err(cleanup) = sync_res {
                    tr.discard_staged();
                    return Err(management_cleanup(Error::Database(dbe), cleanup));
                }
                cancel_guard.submitted_portal_cleanup(true);
                if let Err(cleanup) = Box::pin(drain_management_to_ready(
                    transport,
                    *cancel_guard,
                    options.limits,
                    &mut quantum,
                    None,
                    ManagementDrain {
                        limit: options.limits.max_control_messages,
                        spent: controls,
                        seen_nonfatal_error: true,
                    },
                ))
                .await
                {
                    return Err(management_cleanup(Error::Database(dbe), cleanup));
                }
                let _ = DropGuard::dismiss(cancel_guard);
                return Err(Error::Database(dbe));
            }
        }

        let _ = DropGuard::dismiss(cancel_guard);
        Ok(Self {
            transport,
            core,
            layout: stmt.layout.clone(),
            drain_limits: options.limits,
            scheduling: options.scheduling,
            portal_id,
            halted_controls: 0,
            has_rows: stmt.has_rows(),
            on_error: options.on_error,
            phase: PortalPhase::Open,
        })
    }

    /// 游标结果列布局。
    #[must_use]
    #[inline]
    pub fn layout(&self) -> &RowLayout {
        &self.layout
    }

    /// 游标是否已经穷尽。
    #[must_use]
    #[inline]
    pub const fn is_exhausted(&self) -> bool {
        matches!(self.phase, PortalPhase::Exhausted | PortalPhase::Closed)
    }

    /// 拉取最多 `limits.max_rows` 行并通过零拷贝回调处理。
    pub async fn fetch_for_each<F>(
        &mut self,
        limits: PortalFetchLimits,
        mut visitor: F,
    ) -> Result<PortalFetchCompletion, Error>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>,
    {
        self.transport.as_transport().check_owner()?;
        limits.validate()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        match self.phase {
            PortalPhase::Open => {}
            PortalPhase::Fetching | PortalPhase::RecoverableHalted => return Err(Error::Busy),
            PortalPhase::Exhausted | PortalPhase::Closed => {
                return Ok(PortalFetchCompletion {
                    rows_returned: 0,
                    suspended: false,
                    tag: None,
                    rows_affected: None,
                });
            }
        }

        let max_req = self.transport.as_transport().max_request_len();
        {
            let name = PortalName::numbered(self.portal_id);
            let tr = self.transport.as_transport_mut();
            tr.discard_staged();
            let exec_res =
                encode_execute_validated(tr.stage_mut(), name.as_bytes(), limits.max_rows, max_req)
                    .and_then(|()| encode_flush(tr.stage_mut(), max_req))
                    .and_then(|()| tr.commit_staged().map(|_| ()));
            if let Err(err) = exec_res {
                tr.discard_staged();
                return Err(err);
            }
        }

        self.phase = PortalPhase::Fetching;
        // Execute + Flush 已入队：若拉取 Future 在中途被取消，自动标记 DiscardOnly 保护后续会话。
        let mut cancel_guard = DropGuard::new(&mut *self.core, ProtocolCore::mark_discard_only);
        let mut quantum = ExecutionQuantum::new(self.scheduling);
        let mut controls = 0;
        let mut rows_returned = 0_usize;
        let max_rows_limit = limits.max_rows;
        let max_row_bytes = limits.max_row_bytes;
        let row_cap = if max_rows_limit == 0 {
            usize::MAX
        } else {
            usize::try_from(max_rows_limit).unwrap_or(usize::MAX)
        };
        let mut bytes_left = max_row_bytes;
        let is_single_col = self.layout.len() == 1;

        loop {
            if quantum.is_exhausted() {
                quantum
                    .yield_on_worker(self.transport.as_transport().owner())
                    .await?;
            }
            let suspended = self
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await?;
            quantum.refill_if(suspended);

            enum FetchStop {
                None,
                Broken(Error),
                Fatal(DatabaseError),
                Immediate(Error),
                Suspended,
                Completed {
                    tag: Option<CommandTagText>,
                    rows_affected: Option<u64>,
                },
                Abort {
                    primary: Error,
                    server_rejected: bool,
                },
            }

            {
                let mut stop = FetchStop::None;
                let mut coop_remaining = quantum.cooperative_remaining();
                let drain_res = {
                    // 在整批排空与用户回调期间外置单一展开保护，避免逐行构造 DropGuard。
                    let mut panic_guard =
                        DropGuard::new(&mut **cancel_guard, ProtocolCore::mark_broken);
                    let layout = &self.layout;
                    let has_rows = self.has_rows;
                    let max_ctrl = self.drain_limits.max_control_messages;
                    let res = self
                        .transport
                        .as_transport_mut()
                        .drain_buffered_frames(|frame| {
                            let tag = frame.tag;
                            if let Some(rem) = &mut coop_remaining {
                                *rem = rem.saturating_sub(byte_work_units(
                                    frame.payload.len().saturating_add(5),
                                ));
                            }
                            match tag {
                                b'D' => {
                                    let row = if is_single_col {
                                        match parse_single_column_data_row(frame.payload) {
                                            Ok(r) => r,
                                            Err(err) => {
                                                stop = FetchStop::Broken(Error::protocol(err));
                                                return DrainAction::ConsumeAndStop;
                                            }
                                        }
                                    } else {
                                        let r = match parse_data_row(frame.payload) {
                                            Ok(r) => r,
                                            Err(err) => {
                                                stop = FetchStop::Broken(Error::protocol(err));
                                                return DrainAction::ConsumeAndStop;
                                            }
                                        };
                                        if !has_rows || r.len() != layout.len() {
                                            stop = FetchStop::Broken(Error::protocol(
                                                ProtocolError::InvalidField(
                                                    "portal DataRow column count mismatch",
                                                ),
                                            ));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        r
                                    };
                                    if rows_returned == row_cap {
                                        stop = FetchStop::Broken(Error::protocol(
                                            ProtocolError::InvalidField(
                                                "portal returned more rows than requested",
                                            ),
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    if frame.payload.len() > bytes_left {
                                        stop = FetchStop::Abort {
                                            primary: Error::Limit(
                                                "portal fetch exceeded max_row_bytes",
                                            ),
                                            server_rejected: false,
                                        };
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    bytes_left -= frame.payload.len();
                                    rows_returned += 1;
                                    if let Err(err) = visitor(RowView::new(layout, row)) {
                                        stop = FetchStop::Abort {
                                            primary: err,
                                            server_rejected: false,
                                        };
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    if coop_remaining == Some(0) {
                                        DrainAction::ConsumeAndStop
                                    } else {
                                        DrainAction::Continue
                                    }
                                }
                                b's' => {
                                    if !frame.payload.is_empty() {
                                        stop = FetchStop::Broken(Error::protocol(
                                            ProtocolError::TrailingBytes("PortalSuspended"),
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    if let Err(err) = panic_guard.charge_control_limit(
                                        max_ctrl,
                                        &mut controls,
                                        tag,
                                        false,
                                    ) {
                                        stop = FetchStop::Immediate(err);
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    stop = FetchStop::Suspended;
                                    DrainAction::ConsumeAndStop
                                }
                                b'C' => match parse_command_complete(frame.payload) {
                                    Ok(cc) => {
                                        if cc.static_tag.is_none()
                                            && cc.tag.invalidates_statements()
                                        {
                                            panic_guard.statements_invalidated = true;
                                        }
                                        if let Err(err) = panic_guard.charge_control_limit(
                                            max_ctrl,
                                            &mut controls,
                                            tag,
                                            false,
                                        ) {
                                            stop = FetchStop::Immediate(err);
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        stop = FetchStop::Completed {
                                            tag: Some(CommandTagText::from_static_or_str(
                                                cc.static_tag,
                                                cc.raw,
                                            )),
                                            rows_affected: cc.tag.rows_affected(),
                                        };
                                        DrainAction::ConsumeAndStop
                                    }
                                    Err(err) => {
                                        stop = FetchStop::Broken(Error::protocol(err));
                                        DrainAction::ConsumeAndStop
                                    }
                                },
                                _ => {
                                    let msg = match parse_backend(frame) {
                                        Ok(m) => m,
                                        Err(err) => {
                                            stop = FetchStop::Broken(Error::protocol(err));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                    };
                                    match panic_guard.handle_async_message(&msg) {
                                        Err(err) => {
                                            stop = if panic_guard.broken {
                                                FetchStop::Broken(err)
                                            } else {
                                                FetchStop::Immediate(err)
                                            };
                                            DrainAction::ConsumeAndStop
                                        }
                                        Ok(true) => {
                                            if let Err(err) = panic_guard.charge_control_limit(
                                                max_ctrl,
                                                &mut controls,
                                                tag,
                                                false,
                                            ) {
                                                stop = FetchStop::Immediate(err);
                                                return DrainAction::ConsumeAndStop;
                                            }
                                            if coop_remaining == Some(0) {
                                                DrainAction::ConsumeAndStop
                                            } else {
                                                DrainAction::Continue
                                            }
                                        }
                                        Ok(false) => match msg {
                                            BackendMessage::EmptyQueryResponse => {
                                                if let Err(err) = panic_guard.charge_control_limit(
                                                    max_ctrl,
                                                    &mut controls,
                                                    tag,
                                                    false,
                                                ) {
                                                    stop = FetchStop::Immediate(err);
                                                    return DrainAction::ConsumeAndStop;
                                                }
                                                stop = FetchStop::Completed {
                                                    tag: None,
                                                    rows_affected: None,
                                                };
                                                DrainAction::ConsumeAndStop
                                            }
                                            BackendMessage::ErrorResponse(err) => {
                                                let dbe = DatabaseError::from_response(err);
                                                if dbe.is_fatal() {
                                                    stop = FetchStop::Fatal(dbe);
                                                } else {
                                                    stop = FetchStop::Abort {
                                                        primary: Error::Database(dbe),
                                                        server_rejected: true,
                                                    };
                                                }
                                                DrainAction::ConsumeAndStop
                                            }
                                            _ => {
                                                stop = FetchStop::Broken(Error::protocol(
                                                    ProtocolError::InvalidField(
                                                        "unexpected message during portal fetch",
                                                    ),
                                                ));
                                                DrainAction::ConsumeAndStop
                                            }
                                        },
                                    }
                                }
                            }
                        });
                    let _ = DropGuard::dismiss(panic_guard);
                    res
                };
                if let Some(rem) = coop_remaining {
                    quantum.set_cooperative_remaining(rem);
                }
                if let Err(err) = drain_res {
                    cancel_guard.mark_broken();
                    return Err(err);
                }
                match stop {
                    FetchStop::None => {}
                    FetchStop::Broken(err) => {
                        cancel_guard.mark_broken();
                        self.transport.as_transport_mut().break_connection();
                        return Err(err);
                    }
                    FetchStop::Fatal(dbe) => {
                        cancel_guard.mark_broken();
                        self.transport.as_transport_mut().break_connection();
                        self.phase = PortalPhase::Closed;
                        return Err(Error::Database(dbe));
                    }
                    FetchStop::Immediate(err) => return Err(err),
                    FetchStop::Suspended => {
                        self.phase = PortalPhase::Open;
                        let _ = DropGuard::dismiss(cancel_guard);
                        return Ok(PortalFetchCompletion {
                            rows_returned,
                            suspended: true,
                            tag: None,
                            rows_affected: None,
                        });
                    }
                    FetchStop::Completed { tag, rows_affected } => {
                        let _ = DropGuard::dismiss(cancel_guard);
                        self.phase = PortalPhase::Exhausted;
                        return Ok(PortalFetchCompletion {
                            rows_returned,
                            suspended: false,
                            tag,
                            rows_affected,
                        });
                    }
                    FetchStop::Abort {
                        primary,
                        server_rejected,
                    } => {
                        let name = PortalName::numbered(self.portal_id);
                        let mut drain_limits = self.drain_limits;
                        if max_rows_limit > 0 {
                            let requested_rows =
                                usize::try_from(max_rows_limit).unwrap_or(usize::MAX);
                            drain_limits.max_rows = drain_limits.max_rows.max(requested_rows);
                        }
                        drain_limits.max_row_bytes = drain_limits.max_row_bytes.max(max_row_bytes);
                        let close_res = Box::pin(close_portal_after_error(
                            self.transport,
                            *cancel_guard,
                            PortalErrorCleanup {
                                portal_name: name.as_bytes(),
                                max_req,
                                drain_limits,
                                on_error: self.on_error,
                                primary,
                                server_rejected,
                                controls,
                            },
                            &mut quantum,
                        ))
                        .await;
                        return match close_res {
                            Ok(primary_err) => {
                                self.phase = if !server_rejected
                                    && self.on_error == OnError::RecoverExplicitly
                                {
                                    self.drain_limits = drain_limits;
                                    self.halted_controls = controls;
                                    PortalPhase::RecoverableHalted
                                } else {
                                    PortalPhase::Closed
                                };
                                let _ = DropGuard::dismiss(cancel_guard);
                                Err(primary_err)
                            }
                            Err(cleanup_err) => {
                                self.phase = PortalPhase::Closed;
                                Err(cleanup_err)
                            }
                        };
                    }
                }
            }
        }
    }

    /// 拉取一批行并收集至可复用的 [`OwnedBatch<A>`]。
    pub async fn fetch_into<A: Allocator>(
        &mut self,
        limits: PortalFetchLimits,
        batch: &mut OwnedBatch<A>,
    ) -> Result<PortalFetchCompletion, Error> {
        batch.clear_rows_for_layout(&self.layout);
        self.fetch_for_each(limits, |row| batch.push_row_view(row))
            .await
    }

    /// 显式关闭游标并同步连接至 `ReadyForQuery`（在 `Exhausted` 与 `OnError::RecoverExplicitly` 挂起态同样合法）。
    pub async fn close(mut self) -> Result<(), Error> {
        // 先校验归属 runtime；因本方法按值消费游标，返回错误时 Drop 将按当前阶段决定保留可恢复或标记 DiscardOnly。
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.phase = PortalPhase::Closed;
            return Err(Error::Broken);
        }
        match self.phase {
            PortalPhase::Closed => return Ok(()),
            PortalPhase::Fetching => return Err(Error::Busy),
            PortalPhase::RecoverableHalted => {
                // Close('P') + Sync 已在报错收尾阶段提交进发送环，此处直接刷出并排空至 ReadyForQuery。
                let mut quantum = ExecutionQuantum::new(self.scheduling);
                let mut completion = DrainCompletion::default();
                drain_management_to_ready(
                    self.transport,
                    self.core,
                    self.drain_limits,
                    &mut quantum,
                    Some(&mut completion),
                    ManagementDrain {
                        limit: self.drain_limits.max_control_messages,
                        spent: self.halted_controls,
                        seen_nonfatal_error: false,
                    },
                )
                .await?;
                self.phase = PortalPhase::Closed;
                if let Some(dbe) = completion.error {
                    return Err(Error::Database(dbe));
                }
                return Ok(());
            }
            PortalPhase::Open | PortalPhase::Exhausted => {}
        }

        let name = PortalName::numbered(self.portal_id);
        let max_req = self.transport.as_transport().max_request_len();
        let tr = self.transport.as_transport_mut();
        tr.discard_staged();
        let close_res = encode_close_portal_validated(tr.stage_mut(), name.as_bytes(), max_req)
            .and_then(|()| encode_sync(tr.stage_mut(), max_req))
            .and_then(|()| tr.commit_staged().map(|_| ()));
        if let Err(err) = close_res {
            tr.discard_staged();
            return Err(err);
        }
        self.core.submitted_closes(1);
        self.core.exclusive_exchange = false;

        let mut quantum = ExecutionQuantum::new(self.scheduling);
        let mut db_error: Option<DatabaseError> = None;
        let mut controls = 0;

        while self.core.remaining_boundaries > 0 {
            if quantum.is_exhausted() {
                quantum
                    .yield_on_worker(self.transport.as_transport().owner())
                    .await?;
            }
            let suspended = self
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await?;
            quantum.refill_if(suspended);

            while self.core.remaining_boundaries > 0 && !quantum.is_exhausted() {
                let tr = self.transport.as_transport_mut();
                let had_db_error = db_error.is_some();
                let tag;
                let frame_len = {
                    let Some(frame) = tr.try_current_frame()? else {
                        break;
                    };
                    tag = frame.tag;
                    if let Err(err) = self.core.check_query_response(tag) {
                        tr.break_connection();
                        self.phase = PortalPhase::Closed;
                        return Err(err);
                    }
                    let frame_len = frame.payload.len().saturating_add(5);
                    match frame.tag {
                        b'3' => {
                            if !frame.payload.is_empty() {
                                self.core.mark_broken();
                                tr.break_connection();
                                self.phase = PortalPhase::Closed;
                                return Err(Error::protocol(ProtocolError::TrailingBytes(
                                    "CloseComplete",
                                )));
                            }
                        }
                        b'Z' => match parse_ready_for_query(frame.payload) {
                            Ok(status) => {
                                self.core.observe_ready(status);
                                self.core.remaining_boundaries =
                                    self.core.remaining_boundaries.saturating_sub(1);
                            }
                            Err(err) => {
                                self.core.mark_broken();
                                tr.break_connection();
                                self.phase = PortalPhase::Closed;
                                return Err(Error::protocol(err));
                            }
                        },
                        _ => {
                            let msg = match parse_backend(frame) {
                                Ok(m) => m,
                                Err(err) => {
                                    self.core.mark_broken();
                                    tr.break_connection();
                                    self.phase = PortalPhase::Closed;
                                    return Err(Error::protocol(err));
                                }
                            };
                            let handled_async = match self.core.handle_async_message(&msg) {
                                Ok(handled) => handled,
                                Err(err) => {
                                    if self.core.broken {
                                        tr.break_connection();
                                        self.phase = PortalPhase::Closed;
                                    }
                                    return Err(err);
                                }
                            };
                            if !handled_async {
                                match msg {
                                    BackendMessage::ErrorResponse(err) => {
                                        let dbe = DatabaseError::from_response(err);
                                        if dbe.is_fatal() {
                                            self.core.mark_broken();
                                            tr.break_connection();
                                            self.phase = PortalPhase::Closed;
                                            return Err(Error::Database(dbe));
                                        }
                                        let _ = db_error.get_or_insert(dbe);
                                    }
                                    _ => {
                                        self.core.mark_broken();
                                        tr.break_connection();
                                        self.phase = PortalPhase::Closed;
                                        return Err(Error::protocol(ProtocolError::InvalidField(
                                            "unexpected message during Portal::close",
                                        )));
                                    }
                                }
                            }
                        }
                    }
                    frame_len
                };
                self.transport.as_transport_mut().consume_frame()?;
                quantum.spend_bytes(frame_len);
                self.core.charge_control_limit(
                    self.drain_limits.max_control_messages,
                    &mut controls,
                    tag,
                    had_db_error,
                )?;
            }
        }

        let trailing = flush_trailing_sends(self.transport, self.core, db_error).await;
        self.phase = PortalPhase::Closed;
        trailing
    }
}

impl<T: WireTransport> Drop for Portal<'_, T> {
    fn drop(&mut self) {
        // 未经 close().await 同步至 ReadyForQuery 即丢弃活动/已穷尽游标时，标记 DiscardOnly 防止泄露服务端游标；
        // RecoverableHalted 已入队 Close + Sync，保留 ReuseState::Recoverable 供调用方显式调用 recover_to_ready。
        if matches!(
            self.phase,
            PortalPhase::Open | PortalPhase::Fetching | PortalPhase::Exhausted
        ) {
            self.core.mark_discard_only();
        }
    }
}

struct PortalErrorCleanup<'a> {
    portal_name: &'a [u8],
    max_req: usize,
    drain_limits: QueryLimits,
    on_error: OnError,
    primary: Error,
    server_rejected: bool,
    controls: usize,
}

/// 在游标拉取遇错后按显式 `OnError` 策略收尾（冷路径装箱调用以收缩热路径状态机体积）。
#[cold]
async fn close_portal_after_error<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    cleanup_spec: PortalErrorCleanup<'_>,
    quantum: &mut ExecutionQuantum,
) -> Result<Error, Error> {
    let PortalErrorCleanup {
        portal_name,
        max_req,
        drain_limits,
        on_error,
        primary,
        server_rejected,
        controls,
    } = cleanup_spec;
    // 仅本地错误按 OnError::Discard / RecoverExplicitly 走短路或延迟恢复；
    // 非致命服务端 SQL 错误始终发出 Close('P') + Sync 并排空至 ReadyForQuery，使连接保持可复用。
    if !server_rejected && on_error == OnError::Discard {
        core.mark_discard_only();
        return Ok(primary);
    }
    let tr = transport.as_transport_mut();
    tr.discard_staged();
    let prep_res = encode_close_portal_validated(tr.stage_mut(), portal_name, max_req)
        .and_then(|()| encode_sync(tr.stage_mut(), max_req))
        .and_then(|()| tr.commit_staged().map(|_| ()));
    if let Err(cleanup) = prep_res {
        tr.discard_staged();
        return Err(management_cleanup(primary, cleanup));
    }
    core.submitted_portal_cleanup(server_rejected);
    if !server_rejected && on_error == OnError::RecoverExplicitly {
        return Ok(primary);
    }
    let mut completion = DrainCompletion::default();
    let cleanup = drain_management_to_ready(
        transport,
        core,
        drain_limits,
        quantum,
        Some(&mut completion),
        ManagementDrain {
            limit: drain_limits.max_control_messages,
            spent: controls,
            seen_nonfatal_error: server_rejected,
        },
    )
    .await;
    if let Some(error) = cleanup
        .err()
        .or_else(|| completion.error.map(Error::Database))
    {
        return Err(management_cleanup(primary, error));
    }
    Ok(primary)
}
