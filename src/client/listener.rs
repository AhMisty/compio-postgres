//! PostgreSQL `LISTEN` / `UNLISTEN` 异步通知监听模式。
//!
//! - [`Listener::unlisten_all`] 发出原始 `UNLISTEN *`，取消订阅当前连接上的全部通道。
//! - `CommandComplete` 之后若紧跟服务端 `FATAL` `ErrorResponse`，正确映射为 [`Error::Database`]。

use crate::{
    Error,
    client::{
        Connection, Executor, ReuseState, ServerInfo,
        boundary::{Notification, flush_trailing_sends},
    },
    config::{ConnectionOptions, ListenerLimits},
    error::DatabaseError,
    scheduler::ExecutionQuantum,
    transport::WireTransport,
    wire::{BackendMessage, TransactionStatus, parse_backend},
};

/// 独占一条空闲连接用于接收 PostgreSQL `NOTIFY` 异步通知的监听器。
#[derive(Debug)]
pub struct Listener<T: WireTransport> {
    conn: Connection<T>,
    queued_bytes: usize,
}

fn check_backlog(
    limits: ListenerLimits,
    count: usize,
    current: usize,
    extra: usize,
) -> Result<usize, Error> {
    if count > limits.max_notifications {
        return Err(Error::Limit("listener exceeded max_notifications"));
    }
    current
        .checked_add(extra)
        .filter(|&bytes| bytes <= limits.max_notification_bytes)
        .ok_or_else(|| Error::Limit("listener exceeded max_notification_bytes"))
}

/// 栈上零分配格式化 `LISTEN`/`UNLISTEN` 带双引号通道名命令（通道名最多 63 字节，转义后总长不超过 137 字节）。
fn format_channel_command<'a>(
    prefix: &str,
    channel: &str,
    buf: &'a mut [u8; 144],
) -> Result<&'a str, Error> {
    if channel.len() > super::MAX_IDENTIFIER_BYTES {
        return Err(Error::InvalidInput(
            "notification channel name exceeds 63 bytes",
        ));
    }
    if channel.is_empty() || channel.contains('\0') {
        return Err(Error::InvalidInput("invalid LISTEN/UNLISTEN channel name"));
    }
    let total_len = buf.len();
    let mut cursor = &mut buf[..];
    let mut push_bytes = |bytes: &[u8]| -> Result<(), Error> {
        let Some((dst, rest)) = std::mem::take(&mut cursor).split_at_mut_checked(bytes.len())
        else {
            return Err(Error::InvalidInput("channel command exceeds stack buffer"));
        };
        dst.copy_from_slice(bytes);
        cursor = rest;
        Ok(())
    };
    push_bytes(prefix.as_bytes())?;
    push_bytes(b"\"")?;
    for (idx, part) in channel.split('"').enumerate() {
        if idx > 0 {
            push_bytes(b"\"\"")?;
        }
        if !part.is_empty() {
            push_bytes(part.as_bytes())?;
        }
    }
    push_bytes(b"\"")?;
    let remaining = cursor.len();
    let written = total_len.saturating_sub(remaining);
    let slice = buf
        .get(..written)
        .ok_or_else(|| Error::InvalidInput("channel command length overflow"))?;
    std::str::from_utf8(slice).map_err(|_| Error::InvalidInput("invalid UTF-8 channel command"))
}

impl<T: WireTransport> Listener<T> {
    #[expect(
        clippy::result_large_err,
        reason = "Ok 变体 Listener<T> 本身按值持有 Connection<T>，Err 直接归还原连接免除冷路径堆分配"
    )]
    pub(crate) fn from_connection(conn: Connection<T>) -> Result<Self, (Connection<T>, Error)> {
        if let Err(err) = conn.transport.as_transport().check_owner() {
            return Err((conn, err));
        }
        if conn.core.broken || conn.core.discard_only || conn.transport.as_transport().is_broken() {
            return Err((conn, Error::Broken));
        }
        if conn.core.has_pending_exchange()
            || conn.core.tx_status != TransactionStatus::Idle
            || conn.transport.as_transport().has_unsent()
        {
            return Err((conn, Error::Busy));
        }
        let mut queued_bytes = 0;
        let listener_limits = conn.options().listener_limits;
        let backlog_len = conn.core.notifications().len();
        for note in conn.core.notifications() {
            let Some(note_bytes) = note.channel.len().checked_add(note.payload.len()) else {
                return Err((
                    conn,
                    Error::Limit("listener exceeded max_notification_bytes"),
                ));
            };
            match check_backlog(listener_limits, backlog_len, queued_bytes, note_bytes) {
                Ok(updated) => queued_bytes = updated,
                Err(err) => return Err((conn, err)),
            }
        }
        Ok(Self { conn, queued_bytes })
    }

    /// 订阅指定通知通道。通道名区分大小写，UTF-8 编码为 1 至 63 字节，不含 NUL。
    pub async fn listen(&mut self, channel: &str) -> Result<(), Error> {
        self.precheck_ready()?;
        {
            let mut buf = [0_u8; 144];
            let sql = format_channel_command("LISTEN ", channel, &mut buf)?;
            self.submit_listen_command_unchecked(sql)?;
        }
        self.finish_listen_command("LISTEN").await
    }

    /// 取消订阅指定通知通道，名称遵循 [`Self::listen`] 的约束。
    pub async fn unlisten(&mut self, channel: &str) -> Result<(), Error> {
        self.precheck_ready()?;
        {
            let mut buf = [0_u8; 144];
            let sql = format_channel_command("UNLISTEN ", channel, &mut buf)?;
            self.submit_listen_command_unchecked(sql)?;
        }
        self.finish_listen_command("UNLISTEN").await
    }

    /// 取消订阅当前连接上的全部通知通道（发出原始 `UNLISTEN *`）。
    pub async fn unlisten_all(&mut self) -> Result<(), Error> {
        self.precheck_ready()?;
        self.submit_listen_command_unchecked("UNLISTEN *")?;
        self.finish_listen_command("UNLISTEN").await
    }

    fn precheck_ready(&self) -> Result<(), Error> {
        let tr = self.conn.transport.as_transport();
        tr.check_owner()?;
        if self.conn.core.broken || self.conn.core.discard_only || tr.is_broken() {
            return Err(Error::Broken);
        }
        if self.conn.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    fn submit_listen_command_unchecked(&mut self, sql: &str) -> Result<(), Error> {
        let tr = self.conn.transport.as_transport_mut();
        self.conn
            .core
            .submit_simple_query(tr, &mut self.conn.registry, sql)
    }

    async fn finish_listen_command(&mut self, expected_tag: &str) -> Result<(), Error> {
        let mut pending = std::mem::DropGuard::new(self, |listener| {
            listener.conn.core.mark_discard_only();
        });
        let listener_limits = pending.conn.options().listener_limits;
        let mut quantum = ExecutionQuantum::new(pending.conn.default_query.scheduling);
        let mut db_error: Option<DatabaseError> = None;
        let mut acknowledged = false;
        let mut controls = 0;
        while pending.conn.core.remaining_boundaries > 0 {
            if quantum.is_exhausted() {
                quantum
                    .yield_on_worker(pending.conn.transport.as_transport().owner())
                    .await?;
            }
            let suspended = pending
                .conn
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await?;
            quantum.refill_if(suspended);
            while pending.conn.core.remaining_boundaries > 0 && !quantum.is_exhausted() {
                let this = &mut **pending;
                let tr = this.conn.transport.as_transport_mut();
                let had_db_error = db_error.is_some();
                let tag;
                let frame_len = {
                    let Some(frame) = tr.try_current_frame()? else {
                        break;
                    };
                    tag = frame.tag;
                    if let Err(err) = this.conn.core.check_query_response(tag) {
                        tr.break_connection();
                        return Err(err);
                    }
                    let frame_len = frame.payload.len().saturating_add(5);
                    let msg = match parse_backend(frame) {
                        Ok(m) => m,
                        Err(err) => {
                            this.conn.core.mark_broken();
                            tr.break_connection();
                            return Err(Error::protocol(err));
                        }
                    };
                    let res = match msg {
                        BackendMessage::NotificationResponse {
                            process_id,
                            channel,
                            payload,
                        } => {
                            let note_bytes =
                                channel.len().checked_add(payload.len()).ok_or_else(|| {
                                    this.conn.core.mark_discard_only();
                                    Error::Limit("listener exceeded max_notification_bytes")
                                })?;
                            let budget = check_backlog(
                                listener_limits,
                                this.conn.core.notifications().len().saturating_add(1),
                                this.queued_bytes,
                                note_bytes,
                            )
                            .inspect_err(|_| this.conn.core.mark_discard_only())?;
                            let cloned = crate::error::try_clone_str(channel)
                                .and_then(|ch| Ok((ch, crate::error::try_clone_str(payload)?)));
                            match cloned {
                                Ok((ch, pl)) => {
                                    if let Err(err) =
                                        this.conn.core.notifications_mut().try_reserve(1)
                                    {
                                        this.conn.core.mark_discard_only();
                                        Err(Error::Allocation(err))
                                    } else {
                                        this.conn.core.notifications_mut().push_back(
                                            Notification {
                                                process_id,
                                                channel: ch,
                                                payload: pl,
                                            },
                                        );
                                        this.queued_bytes = budget;
                                        Ok(())
                                    }
                                }
                                Err(err) => {
                                    this.conn.core.mark_discard_only();
                                    Err(Error::Allocation(err))
                                }
                            }
                        }
                        BackendMessage::CommandComplete(tag)
                            if !acknowledged && tag == expected_tag =>
                        {
                            acknowledged = true;
                            Ok(())
                        }
                        BackendMessage::NoticeResponse(_)
                        | BackendMessage::ParameterStatus { .. } => {
                            if let Err(err) = this.conn.core.handle_async_message(&msg) {
                                if this.conn.core.broken {
                                    tr.break_connection();
                                }
                                Err(err)
                            } else {
                                Ok(())
                            }
                        }
                        // CommandComplete 之后若紧跟 FATAL ErrorResponse，应映射为 Error::Database。
                        BackendMessage::ErrorResponse(err) => {
                            let dbe = DatabaseError::from_response(err);
                            if dbe.is_fatal() {
                                this.conn.core.mark_broken();
                                tr.break_connection();
                                Err(Error::Database(dbe))
                            } else {
                                let _ = db_error.get_or_insert(dbe);
                                Ok(())
                            }
                        }
                        BackendMessage::ReadyForQuery(status)
                            if status == TransactionStatus::Idle
                                && (acknowledged || db_error.is_some()) =>
                        {
                            this.conn.core.observe_ready(status);
                            this.conn.core.remaining_boundaries =
                                this.conn.core.remaining_boundaries.saturating_sub(1);
                            Ok(())
                        }
                        _ => {
                            this.conn.core.mark_broken();
                            tr.break_connection();
                            Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "unexpected message during LISTEN/UNLISTEN",
                            )))
                        }
                    };
                    res?;
                    frame_len
                };
                this.conn.transport.as_transport_mut().consume_frame()?;
                quantum.spend_bytes(frame_len);
                // 异步通知已由上方 check_backlog 按 ListenerLimits 严格计费，其余控制帧计入管理命令预算。
                if tag != b'A' {
                    this.conn
                        .core
                        .charge_management(&mut controls, tag, had_db_error)?;
                }
            }
        }

        let res = {
            let this = &mut **pending;
            flush_trailing_sends(&mut this.conn.transport, &mut this.conn.core, db_error).await
        };
        let _ = std::mem::DropGuard::dismiss(pending);
        res
    }

    /// 立即取出已缓冲的下一条通知（无网络 I/O）。
    #[inline]
    pub fn try_next_notification(&mut self) -> Option<Notification> {
        let note = self.conn.try_next_notification()?;
        self.queued_bytes = self
            .queued_bytes
            .saturating_sub(note.channel.len().saturating_add(note.payload.len()));
        Some(note)
    }

    /// 异步等待下一条 `NotificationResponse` 到达。
    pub async fn next_notification(&mut self) -> Result<Notification, Error> {
        self.conn.transport.as_transport().check_owner()?;
        if let Some(queued) = self.try_next_notification() {
            return Ok(queued);
        }
        if self.conn.core.broken
            || self.conn.core.discard_only
            || self.conn.transport.as_transport().is_broken()
        {
            return Err(Error::Broken);
        }
        if self.conn.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        let mut quantum = ExecutionQuantum::new(self.conn.default_query.scheduling);
        loop {
            if quantum.is_exhausted() {
                quantum
                    .yield_on_worker(self.conn.transport.as_transport().owner())
                    .await?;
            }
            let tr = self.conn.transport.as_transport_mut();
            let suspended = tr.next_frame_after_owner_check().await?;
            quantum.refill_if(suspended);
            enum NextNoteStep {
                Note(Notification),
                Continue,
                Immediate(Error),
            }
            let (frame_len, outcome) = {
                let frame = tr
                    .try_current_frame()?
                    .ok_or_else(|| Error::InvalidInput("missing frame in Listener"))?;
                let frame_len = frame.payload.len().saturating_add(5);
                let msg = match parse_backend(frame) {
                    Ok(m) => m,
                    Err(err) => {
                        self.conn.core.mark_broken();
                        tr.break_connection();
                        return Err(Error::protocol(err));
                    }
                };
                let step = match msg {
                    BackendMessage::NotificationResponse {
                        process_id,
                        channel,
                        payload,
                    } => {
                        let cloned = crate::error::try_clone_str(channel)
                            .and_then(|ch| Ok((ch, crate::error::try_clone_str(payload)?)));
                        match cloned {
                            Ok((ch, pl)) => NextNoteStep::Note(Notification {
                                process_id,
                                channel: ch,
                                payload: pl,
                            }),
                            // 保留未消费帧，允许调用方在释放内存后重试而不会静默丢失通知。
                            Err(err) => NextNoteStep::Immediate(Error::Allocation(err)),
                        }
                    }
                    // 空闲监听期间不会出现可恢复命令错误；无论严重级别均毒化连接防止协议流失步。
                    BackendMessage::ErrorResponse(err) => {
                        let dbe = DatabaseError::from_response(err);
                        self.conn.core.mark_broken();
                        tr.break_connection();
                        NextNoteStep::Immediate(Error::Database(dbe))
                    }
                    BackendMessage::ParameterStatus { .. } | BackendMessage::NoticeResponse(_) => {
                        match self.conn.core.handle_async_message(&msg) {
                            Ok(_) => NextNoteStep::Continue,
                            Err(err) => {
                                if self.conn.core.broken {
                                    tr.break_connection();
                                }
                                NextNoteStep::Immediate(err)
                            }
                        }
                    }
                    _ => {
                        self.conn.core.mark_broken();
                        tr.break_connection();
                        NextNoteStep::Immediate(Error::protocol(
                            crate::wire::ProtocolError::InvalidField(
                                "unexpected message while listening for notifications",
                            ),
                        ))
                    }
                };
                (frame_len, step)
            };
            let note = match outcome {
                NextNoteStep::Immediate(err) => return Err(err),
                NextNoteStep::Continue => None,
                NextNoteStep::Note(note) => Some(note),
            };
            self.conn.transport.as_transport_mut().consume_frame()?;
            quantum.spend_bytes(frame_len);
            if let Some(note) = note {
                flush_trailing_sends(&mut self.conn.transport, &mut self.conn.core, None).await?;
                return Ok(note);
            }
        }
    }

    /// 返回底层连接当前的复用健康状态。
    #[inline]
    pub fn reuse_state(&self) -> ReuseState {
        self.conn.reuse_state()
    }

    /// 返回底层连接当前已知的服务端事务状态。
    #[inline]
    pub fn transaction_status(&self) -> TransactionStatus {
        self.conn.transaction_status()
    }

    /// 读取当前连接配置选项。
    #[inline]
    pub fn options(&self) -> &ConnectionOptions {
        self.conn.options()
    }

    /// 返回当前连接上已登记的命名预备语句数量。
    #[inline]
    pub fn prepared_statement_count(&self) -> usize {
        self.conn.prepared_statement_count()
    }

    /// 返回当前连接上已登记预备语句占用的元数据估算字节数。
    #[inline]
    pub fn prepared_metadata_bytes(&self) -> usize {
        self.conn.prepared_metadata_bytes()
    }

    /// 返回当前连接的发送顺序策略。
    #[inline]
    pub fn send_policy(&self) -> crate::config::SendPolicy {
        self.conn.send_policy()
    }

    /// 动态切换当前连接的发送顺序策略。
    #[inline]
    pub fn set_send_policy(&mut self, policy: crate::config::SendPolicy) -> Result<(), Error> {
        self.conn.set_send_policy(policy)
    }

    /// 主动收缩底层连接收发缓冲至配置基线（大通知峰值或长空闲后调用）。
    #[inline]
    pub fn trim_buffers(&mut self) -> Result<(), Error> {
        self.conn.trim_buffers()
    }

    /// 读取服务端版本与启动参数信息。
    #[inline]
    pub fn server_info(&self) -> &ServerInfo {
        self.conn.server_info()
    }

    /// 按键名零往返查询已缓存的服务端运行时参数。
    #[inline]
    pub fn parameter_status(&self, name: &str) -> Option<&str> {
        self.conn.parameter_status(name)
    }

    /// 返回查询取消句柄（若服务端在握手期下发了 `BackendKeyData`）。
    #[inline]
    pub fn cancel_handle(&self) -> Option<&super::CancelHandle> {
        self.conn.cancel_handle()
    }

    /// 返回建连前显式配置了 `SO_RCVBUF`/`SO_SNDBUF` 时的内核回读快照。
    #[inline]
    pub fn socket_buffer_snapshot(&self) -> Option<crate::config::SocketBufferSnapshot> {
        self.conn.socket_buffer_snapshot()
    }

    /// 返回 TLS 握手协商信息（明文连接返回 `None`）。
    #[cfg(feature = "tls-custom")]
    #[inline]
    pub fn tls_info(&self) -> Option<&crate::transport::tls::TlsInfo> {
        self.conn.tls_info()
    }

    /// 优雅关闭监听连接（若底层协议空闲则发送 `Terminate`）。
    pub async fn close(self) -> Result<(), Error> {
        self.conn.close().await
    }

    /// 立即在本地撤销在途 I/O 并关闭套接字，不发送 `Terminate`。
    pub async fn close_local(self) -> Result<(), Error> {
        self.conn.close_local().await
    }

    /// 归还底层 [`Connection`] 以恢复普通查询使用。
    pub fn into_connection(self) -> Connection<T> {
        self.conn
    }
}
