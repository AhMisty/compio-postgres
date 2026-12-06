//! 分段拉取游标（PostgreSQL `Portal`）。
//!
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
            management_cleanup, yield_on_transport,
        },
        query::CommandTagText,
        statement::{PreparedStatement, StatementRegistry},
    },
    config::{PortalFetchLimits, QueryLimits},
    error::DatabaseError,
    result::{AllocationPolicy, OwnedBatch, RowLayout, RowView},
    scheduler::{ExecutionQuantum, ExecutionScheduling, spend_buffered_frame},
    transport::{DrainAction, WireTransport},
    types::Parameter,
    wire::{
        BackendMessage, CLOSE_MESSAGE_OVERHEAD, PortalName, ProtocolError, encode_bind_validated,
        encode_close_portal_validated, encode_execute_validated, encode_flush, encode_sync,
        parse_backend, parse_command_complete, parse_data_row, parse_single_column_data_row,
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
    halted_server_rejected: bool,
    has_rows: bool,
    on_error: OnError,
    phase: PortalPhase,
}

impl<'c, T: WireTransport> Portal<'c, T> {
    pub(crate) async fn bind<const PREVALIDATED: bool>(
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
        if !PREVALIDATED {
            options.limits.validate()?;
        }
        core.sync_statements(registry);
        registry.check_owner(stmt)?;
        stmt.check_column_limit(options.limits.max_columns)?;
        stmt.validate_parameters(params)?;

        let portal_id = *next_portal_id;
        let next_id = portal_id
            .checked_add(1)
            .ok_or_else(|| Error::Limit("portal ID exhausted"))?;
        let name = PortalName::numbered(portal_id);
        let raw_max_req = tr.max_request_len();
        // 预检确保后续 Close('P') + Sync 一定能落入 max_request_len。
        let close_reserve = CLOSE_MESSAGE_OVERHEAD
            .saturating_add(name.as_bytes().len())
            .saturating_add(5);
        if close_reserve > raw_max_req {
            return Err(Error::Limit("portal close message exceeds max_request_len"));
        }

        tr.discard_staged();
        let bind_res = {
            let (stage, read_offset) = tr.stage_with_read_offset();
            let stage_max_req = read_offset.saturating_add(raw_max_req);
            encode_bind_validated(
                stage,
                name.as_bytes(),
                stmt.name.as_bytes(),
                params,
                stmt.wire_result_formats(),
                stage_max_req,
            )
            .and_then(|()| encode_flush(stage, stage_max_req))
        }
        .and_then(|()| tr.commit_staged().map(|_| ()));
        if let Err(err) = bind_res {
            tr.discard_staged();
            return Err(err);
        }
        tr.clear_optimistic_recv();
        *next_portal_id = next_id;

        // Bind + Flush 没有 Sync。在连接上登记这次独占交换，直到 Close/Sync 已经进入发送队列。
        core.exclusive_exchange = true;
        let mut cancel_guard = DropGuard::new(&mut *core, |core| {
            core.exclusive_exchange = false;
            core.mark_discard_only();
        });
        let mut quantum = ExecutionQuantum::new(options.scheduling);
        let mut bound = false;
        let mut controls = 0;
        while !bound {
            if quantum.is_exhausted() {
                yield_on_transport(&mut quantum, transport, &mut cancel_guard).await?;
            }
            let tr = transport.as_transport_mut();
            let suspended = match tr.next_frame_after_owner_check().await {
                Ok(s) => s,
                Err(err) => {
                    cancel_guard.mark_broken();
                    return Err(err);
                }
            };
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
                let primary = Error::Database(dbe);
                match options.on_error {
                    OnError::Discard => {
                        cancel_guard.exclusive_exchange = false;
                        cancel_guard.mark_discard_only();
                        let _ = DropGuard::dismiss(cancel_guard);
                        return Err(primary);
                    }
                    OnError::RecoverExplicitly => {
                        if stage_portal_sync_sync(transport, None).is_ok() {
                            cancel_guard.submitted_portal_cleanup(true);
                            cancel_guard.record_recovery_limits(options.limits);
                        } else {
                            cancel_guard.exclusive_exchange = false;
                            cancel_guard.mark_discard_only();
                        }
                        let _ = DropGuard::dismiss(cancel_guard);
                        return Err(primary);
                    }
                    OnError::DrainToReady => {
                        let sync_res = stage_and_commit_portal_sync(transport, None).await;
                        if let Err(cleanup) = sync_res {
                            return Err(management_cleanup(primary, cleanup));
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
                            return Err(management_cleanup(primary, cleanup));
                        }
                        let _ = DropGuard::dismiss(cancel_guard);
                        return Err(primary);
                    }
                }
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
            halted_server_rejected: false,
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

    /// 游标结果集是否已拉取完毕或已关闭（与 [`Self::is_exhausted`] 等价，同 [`crate::RowStream::is_finished`] 对称）。
    #[must_use]
    #[inline]
    pub const fn is_finished(&self) -> bool {
        self.is_exhausted()
    }

    /// 执行拉取入口前置校验并在游标处于活跃态时将 `Execute + Flush` 提交至发送环；
    /// 返回 `Ok(true)` 表示请求已入队待收帧，`Ok(false)` 表示游标已穷尽或已关闭。
    fn prepare_fetch(&mut self, limits: PortalFetchLimits) -> Result<bool, Error> {
        self.transport.as_transport().check_owner()?;
        limits.validate()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        match self.phase {
            PortalPhase::Open => {}
            PortalPhase::Fetching | PortalPhase::RecoverableHalted => return Err(Error::Busy),
            PortalPhase::Exhausted | PortalPhase::Closed => return Ok(false),
        }

        let name = PortalName::numbered(self.portal_id);
        let tr = self.transport.as_transport_mut();
        tr.discard_staged();
        let raw_max = tr.max_request_len();
        let exec_res = {
            let (stage, read_offset) = tr.stage_with_read_offset();
            let max_req = read_offset.saturating_add(raw_max);
            encode_execute_validated(stage, name.as_bytes(), limits.max_rows, max_req)
                .and_then(|()| encode_flush(stage, max_req))
        }
        .and_then(|()| tr.commit_staged().map(|_| ()));
        if let Err(err) = exec_res {
            tr.discard_staged();
            return Err(err);
        }
        tr.clear_optimistic_recv();
        self.phase = PortalPhase::Fetching;
        Ok(true)
    }

    /// 拉取最多 `limits.max_rows` 行并通过零拷贝回调处理。
    pub async fn fetch_for_each<F>(
        &mut self,
        limits: PortalFetchLimits,
        visitor: F,
    ) -> Result<PortalFetchCompletion, Error>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>,
    {
        if !self.prepare_fetch(limits)? {
            return Ok(PortalFetchCompletion {
                rows_returned: 0,
                suspended: false,
                tag: None,
                rows_affected: None,
            });
        }
        self.drive_fetch_for_each(limits, visitor).await
    }

    async fn drive_fetch_for_each<F>(
        &mut self,
        limits: PortalFetchLimits,
        mut visitor: F,
    ) -> Result<PortalFetchCompletion, Error>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>,
    {
        // Execute + Flush 已入队：若拉取 Future 在中途被取消，自动标记 DiscardOnly 保护后续会话。
        let mut cancel_guard = DropGuard::new(&mut *self.core, |core| {
            core.exclusive_exchange = false;
            core.mark_discard_only();
        });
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
            if quantum.is_exhausted()
                && let Err(err) =
                    yield_on_transport(&mut quantum, self.transport, &mut cancel_guard).await
            {
                self.phase = PortalPhase::Closed;
                return Err(err);
            }
            let suspended = match self
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    cancel_guard.mark_broken();
                    self.phase = PortalPhase::Closed;
                    return Err(err);
                }
            };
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
                let mut coop_bytes = quantum.remaining_bytes();
                let drain_res = {
                    // 在整批排空与用户回调期间外置单一展开保护，避免逐行构造 DropGuard。
                    let mut panic_guard =
                        DropGuard::new(&mut **cancel_guard, ProtocolCore::mark_broken);
                    let layout = &self.layout;
                    let has_rows = self.has_rows;
                    let expected_cols = layout.len();
                    let max_ctrl = self.drain_limits.max_control_messages;
                    let mut fast_stopped = false;
                    if has_rows {
                        let fast_res = self.transport.as_transport_mut().drain_unread_prefix(
                            |unread, max_frame_len| {
                                let max_frame_payload = max_frame_len.saturating_sub(5);
                                let mut cursor = unread;
                                let mut consumed = 0_usize;
                                #[cfg(feature = "diagnostics")]
                                let mut frames_count = 0_usize;
                                let mut stop_now = false;
                                while let Some((&[b'D', l0, l1, l2, l3], after_hdr)) =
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
                                    if rows_returned == row_cap || payload_len > bytes_left {
                                        break;
                                    }
                                    let row = if is_single_col {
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
                                    bytes_left -= payload_len;
                                    rows_returned += 1;
                                    let wire_len = payload_len + 5;
                                    consumed += wire_len;
                                    #[cfg(feature = "diagnostics")]
                                    {
                                        frames_count += 1;
                                    }
                                    let exhausted =
                                        spend_buffered_frame(&mut coop_bytes, payload_len);
                                    if let Err(err) = visitor(RowView::new(layout, row)) {
                                        stop = FetchStop::Abort {
                                            primary: err,
                                            server_rejected: false,
                                        };
                                        stop_now = true;
                                        break;
                                    }
                                    cursor = rest;
                                    if exhausted {
                                        stop_now = true;
                                        break;
                                    }
                                }
                                if !stop_now && consumed > 0 && controls < max_ctrl {
                                    if let Some((&[b's', 0, 0, 0, 4], _)) =
                                        cursor.split_first_chunk::<5>()
                                    {
                                        let _ = spend_buffered_frame(&mut coop_bytes, 0);
                                        controls += 1;
                                        consumed += 5;
                                        #[cfg(feature = "diagnostics")]
                                        {
                                            frames_count += 1;
                                        }
                                        stop = FetchStop::Suspended;
                                        stop_now = true;
                                    } else if let Some((&[b'C', c0, c1, c2, c3], after_c)) =
                                        cursor.split_first_chunk::<5>()
                                    {
                                        let c_body = u32::from_be_bytes([c0, c1, c2, c3]);
                                        if let Some(c_u32) = c_body.checked_sub(4)
                                            && let Ok(c_len) = usize::try_from(c_u32)
                                            && c_len <= max_frame_payload
                                            && let Some((c_payload, _)) =
                                                after_c.split_at_checked(c_len)
                                            && let Ok(cc) = parse_command_complete(c_payload)
                                        {
                                            if cc.static_tag.is_none()
                                                && cc.tag.invalidates_statements()
                                            {
                                                panic_guard.statements_invalidated = true;
                                            }
                                            let _ = spend_buffered_frame(&mut coop_bytes, c_len);
                                            controls += 1;
                                            consumed += 5 + c_len;
                                            #[cfg(feature = "diagnostics")]
                                            {
                                                frames_count += 1;
                                            }
                                            stop = FetchStop::Completed {
                                                tag: Some(CommandTagText::from_static_or_str(
                                                    cc.static_tag,
                                                    cc.raw,
                                                )),
                                                rows_affected: cc.tag.rows_affected(),
                                            };
                                            stop_now = true;
                                        }
                                    }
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
                                let _ = DropGuard::dismiss(panic_guard);
                                quantum.set_remaining_bytes(coop_bytes);
                                cancel_guard.mark_broken();
                                self.phase = PortalPhase::Closed;
                                return Err(err);
                            }
                        }
                    }
                    let res = if fast_stopped || !self.transport.as_transport().has_buffered_rx() {
                        Ok(())
                    } else {
                        self.transport
                            .as_transport_mut()
                            .drain_buffered_frames(|frame| {
                            let tag = frame.tag;
                            let quantum_exhausted =
                                spend_buffered_frame(&mut coop_bytes, frame.payload.len());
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
                                        bytes_left = 0;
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
                                    if quantum_exhausted {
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
                                            if quantum_exhausted {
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
                        })
                    };
                    let _ = DropGuard::dismiss(panic_guard);
                    res
                };
                quantum.set_remaining_bytes(coop_bytes);
                if let Err(err) = drain_res {
                    cancel_guard.mark_broken();
                    self.phase = PortalPhase::Closed;
                    return Err(err);
                }
                match stop {
                    FetchStop::None => {}
                    FetchStop::Broken(err) => {
                        cancel_guard.mark_broken();
                        self.transport.as_transport_mut().break_connection();
                        self.phase = PortalPhase::Closed;
                        return Err(err);
                    }
                    FetchStop::Fatal(dbe) => {
                        cancel_guard.mark_broken();
                        self.transport.as_transport_mut().break_connection();
                        self.phase = PortalPhase::Closed;
                        return Err(Error::Database(dbe));
                    }
                    FetchStop::Immediate(err) => {
                        self.phase = PortalPhase::Closed;
                        return Err(err);
                    }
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
                        // 仅当调用方显式指定了有界批次行数（`max_rows > 0`）时按剩余批行放宽排空上限；
                        // 无界拉取（`max_rows == 0`）中途报错中止时保留绑定时配置的 `drain_limits.max_rows` 防护上限，避免无限吞吐排空。
                        if max_rows_limit > 0 {
                            drain_limits.max_rows = drain_limits
                                .max_rows
                                .max(row_cap.saturating_sub(rows_returned));
                        }
                        drain_limits.max_row_bytes = drain_limits.max_row_bytes.max(bytes_left);
                        match self.on_error {
                            OnError::Discard => {
                                cancel_guard.exclusive_exchange = false;
                                cancel_guard.mark_discard_only();
                                self.phase = PortalPhase::Closed;
                                let _ = DropGuard::dismiss(cancel_guard);
                                return Err(primary);
                            }
                            OnError::RecoverExplicitly => {
                                let portal_name = (!server_rejected).then_some(name.as_bytes());
                                if stage_portal_sync_sync(self.transport, portal_name).is_ok() {
                                    cancel_guard.submitted_portal_cleanup(server_rejected);
                                    let mut recovery = drain_limits;
                                    if !server_rejected {
                                        // 本地错误中止同时入队了 Close('P') + Sync：显式恢复需跨过 Execute 尾帧与 CloseComplete 两个阶段。
                                        recovery.max_control_messages =
                                            recovery.max_control_messages.saturating_mul(2).max(2);
                                    }
                                    cancel_guard.record_recovery_limits(recovery);
                                    self.drain_limits = drain_limits;
                                    self.halted_controls = controls;
                                    self.halted_server_rejected = server_rejected;
                                    self.phase = PortalPhase::RecoverableHalted;
                                } else {
                                    cancel_guard.exclusive_exchange = false;
                                    cancel_guard.mark_discard_only();
                                    self.phase = PortalPhase::Closed;
                                }
                                let _ = DropGuard::dismiss(cancel_guard);
                                return Err(primary);
                            }
                            OnError::DrainToReady => {
                                let close_res = Box::pin(close_portal_drain_to_ready(
                                    self.transport,
                                    *cancel_guard,
                                    PortalErrorCleanup {
                                        portal_name: (!server_rejected).then_some(name.as_bytes()),
                                        drain_limits,
                                        primary,
                                        server_rejected,
                                        controls,
                                    },
                                    &mut quantum,
                                ))
                                .await;
                                self.phase = PortalPhase::Closed;
                                return match close_res {
                                    Ok(primary_err) => {
                                        let _ = DropGuard::dismiss(cancel_guard);
                                        Err(primary_err)
                                    }
                                    Err(cleanup_err) => Err(cleanup_err),
                                };
                            }
                        }
                    }
                }
            }
        }
    }

    /// 拉取一批行并收集为新的拥有型 [`OwnedBatch`]（批次内存上限取 `limits.max_row_bytes`）。
    pub async fn fetch_collect(
        &mut self,
        limits: PortalFetchLimits,
    ) -> Result<(OwnedBatch, PortalFetchCompletion), Error> {
        let mut batch = OwnedBatch::new(limits.max_row_bytes, AllocationPolicy::Grow);
        let completion = self.fetch_into(limits, &mut batch).await?;
        Ok((batch, completion))
    }

    /// 拉取一批行并收集至可复用的 [`OwnedBatch<A>`]。
    pub async fn fetch_into<A: Allocator>(
        &mut self,
        limits: PortalFetchLimits,
        batch: &mut OwnedBatch<A>,
    ) -> Result<PortalFetchCompletion, Error> {
        if !self.prepare_fetch(limits)? {
            batch.clear_rows_for_layout(&self.layout);
            return Ok(PortalFetchCompletion {
                rows_returned: 0,
                suspended: false,
                tag: None,
                rows_affected: None,
            });
        }
        batch.clear_rows_for_layout(&self.layout);
        let mut batch_guard = DropGuard::new(batch, OwnedBatch::clear_for_reuse);
        let completion = self
            .drive_fetch_for_each(limits, |row| batch_guard.push_row_view(row))
            .await?;
        let _ = DropGuard::dismiss(batch_guard);
        Ok(completion)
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
            PortalPhase::RecoverableHalted => {}
            PortalPhase::Open | PortalPhase::Exhausted => {
                let name = PortalName::numbered(self.portal_id);
                stage_and_commit_portal_sync(self.transport, Some(name.as_bytes())).await?;
                self.core.submitted_closes(1);
                self.core.exclusive_exchange = false;
                if self.on_error != OnError::Discard {
                    self.core.record_recovery_limits(self.drain_limits);
                    self.phase = PortalPhase::RecoverableHalted;
                }
            }
        }

        let mut quantum = ExecutionQuantum::new(self.scheduling);
        let mut completion = DrainCompletion::default();
        if let Err(err) = drain_management_to_ready(
            self.transport,
            self.core,
            self.drain_limits,
            &mut quantum,
            Some(&mut completion),
            ManagementDrain {
                limit: self.drain_limits.max_control_messages,
                spent: self.halted_controls,
                seen_nonfatal_error: self.halted_server_rejected,
            },
        )
        .await
        {
            if self.on_error == OnError::Discard {
                self.core.mark_discard_only();
                self.phase = PortalPhase::Closed;
            }
            return Err(err);
        }
        self.phase = PortalPhase::Closed;
        if let Some(dbe) = completion.error {
            return Err(Error::Database(dbe));
        }
        Ok(())
    }
}

impl<T: WireTransport> Drop for Portal<'_, T> {
    fn drop(&mut self) {
        // 未经 close().await 同步至 ReadyForQuery 即丢弃活动/已穷尽游标时，标记 DiscardOnly 防止泄露服务端游标；
        // RecoverableHalted 已入队收尾报文，保留 ReuseState::Recoverable 供调用方显式调用 recover_to_ready。
        if matches!(
            self.phase,
            PortalPhase::Open | PortalPhase::Fetching | PortalPhase::Exhausted
        ) {
            self.core.exclusive_exchange = false;
            self.core.mark_discard_only();
        }
    }
}

struct PortalErrorCleanup<'a> {
    portal_name: Option<&'a [u8]>,
    drain_limits: QueryLimits,
    primary: Error,
    server_rejected: bool,
    controls: usize,
}

fn encode_portal_sync_step<T: WireTransport>(
    transport: &mut T,
    portal_name: Option<&[u8]>,
) -> Result<(), Error> {
    let tr = transport.as_transport_mut();
    tr.discard_staged();
    let raw_max = tr.max_request_len();
    let (stage, read_offset) = tr.stage_with_read_offset();
    let max_req = read_offset.saturating_add(raw_max);
    if let Some(name) = portal_name {
        encode_close_portal_validated(stage, name, max_req)?;
    }
    encode_sync(stage, max_req)
}

fn stage_portal_sync_sync<T: WireTransport>(
    transport: &mut T,
    portal_name: Option<&[u8]>,
) -> Result<(), Error> {
    match encode_portal_sync_step(transport, portal_name)
        .and_then(|()| transport.as_transport_mut().commit_staged().map(|_| ()))
    {
        Ok(()) => {
            transport.as_transport_mut().clear_optimistic_recv();
            Ok(())
        }
        Err(Error::Limit(_)) if transport.as_transport().has_committed_tail() => {
            let tr = transport.as_transport_mut();
            tr.discard_staged();
            tr.tx_mut().seal_committed_tail()?;
            let res = encode_portal_sync_step(transport, portal_name)
                .and_then(|()| transport.as_transport_mut().commit_staged().map(|_| ()));
            if res.is_ok() {
                transport.as_transport_mut().clear_optimistic_recv();
            } else {
                transport.as_transport_mut().discard_staged();
            }
            res
        }
        Err(err) => {
            transport.as_transport_mut().discard_staged();
            Err(err)
        }
    }
}

async fn stage_and_commit_portal_sync<T: WireTransport>(
    transport: &mut T,
    portal_name: Option<&[u8]>,
) -> Result<(), Error> {
    match stage_portal_sync_sync(transport, portal_name) {
        Ok(()) => Ok(()),
        Err(Error::Busy | Error::Limit(_)) if transport.as_transport().has_tx_unsent() => {
            let tr = transport.as_transport_mut();
            tr.discard_staged();
            tr.flush_sends_after_owner_check().await?;
            stage_portal_sync_sync(transport, portal_name)
        }
        Err(err) => Err(err),
    }
}

/// 在游标拉取遇错后按 `OnError::DrainToReady` 策略发出收尾报文并排空至 `ReadyForQuery`。
#[cold]
async fn close_portal_drain_to_ready<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    cleanup_spec: PortalErrorCleanup<'_>,
    quantum: &mut ExecutionQuantum,
) -> Result<Error, Error> {
    let PortalErrorCleanup {
        portal_name,
        drain_limits,
        primary,
        server_rejected,
        controls,
    } = cleanup_spec;
    if let Err(cleanup) = stage_and_commit_portal_sync(transport, portal_name).await {
        return Err(management_cleanup(primary, cleanup));
    }
    core.submitted_portal_cleanup(server_rejected);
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
