//! 显式生命周期数据库事务（与 [`crate::Connection`] 共享 [`crate::Executor`] 契约）。
//!
//! - 支持标准事务属性（隔离级别、读写模式、延迟检查）、保存点（`SAVEPOINT`/`RELEASE`/`ROLLBACK TO`）
//!   及 `COMMIT AND CHAIN` / `ROLLBACK AND CHAIN`。
//! - 未提交即被丢弃时不会在 `Drop` 中隐式发包，而是将连接保留于 `Recoverable` 事务态由调用方显式处置。

use std::{alloc::Allocator, mem::DropGuard};

#[cfg(feature = "tls-custom")]
use crate::transport::tls::TlsInfo;
use crate::{
    Error, OnError,
    client::{
        CancelHandle, Connection, Executor, Notification, ServerInfo,
        boundary::{
            PipelinePhase, ProtocolCore, ReuseState, drain_to_ready, flush_trailing_sends,
            flush_trailing_sends_with_error, merge_query_limits, yield_on_transport,
        },
        copy::{CopyIn, CopyOut},
        pipeline::{
            PipelineControl, PipelineItemOutcome, PipelineMemberEvent, PipelineOptions,
            PipelineRequest, PipelineStage, PipelineSupply,
        },
        portal::Portal,
        query::{CommandTagText, QueryCompletion, QueryOptions, RowStream},
        statement::{PrepareSpec, PreparedStatement, PreparedStatementStorage},
    },
    config::{
        ConnectionOptions, CopyInLimits, CopyOutLimits, QueryLimits, SendPolicy,
        SocketBufferSnapshot, TransactionOptions, charge_control,
    },
    error::DatabaseError,
    result::{AllocationPolicy, OwnedBatch, ResultFormats, RowLayout, RowView},
    scheduler::{ExecutionQuantum, spend_buffered_frame},
    transport::{DrainAction, WireTransport},
    types::{Decode, Oid, Parameter, RawValue},
    wire::{
        BackendMessage, ProtocolError, TransactionStatus, match_fused_exec_group_member,
        match_fused_one_row_group_member, match_fused_single_tx_exec,
        match_fused_single_tx_one_row, parse_backend, parse_command_complete, parse_data_row,
        parse_ready_for_query, parse_scalar_data_row, parse_single_column_data_row,
    },
};

/// 单往返流水线事务预备句柄：一次性在当前连接上预备 `BEGIN ...`、`COMMIT` 与 `ROLLBACK` 三条命名语句，
/// 供 [`Connection::execute_transaction`]、[`Connection::query_transaction_one`]、[`Connection::query_transaction_for_each`]
/// 与 [`Connection::pipeline_transaction_collect`] 等入口在单次网络往返内原子执行完整事务块。
///
/// 协议语义：
/// - 客户端在单次合并发包中连续发送 `BEGIN`、全部业务预备语句、`COMMIT` 与末尾单一 `Sync`，
///   省去中间 `Sync` 触发的服务端额外 `pq_flush` 分包，使正常提交在单次响应包与单次接收完成内收尾。
/// - 若 `COMMIT` 阶段触发延迟约束等非致命 SQL 错误，PostgreSQL 在同一往返内自动回滚事务并回到 [`TransactionStatus::Idle`]；
///   若业务语句触发非致命 SQL 错误使服务端跳过同批 `COMMIT` 并返回 [`TransactionStatus::FailedTransaction`]，
///   在 [`OnError::DrainToReady`] 下自动执行已预备的 `ROLLBACK` 命名语句恢复 [`TransactionStatus::Idle`]（[`ReuseState::ProtocolIdle`]），
///   在 [`OnError::RecoverExplicitly`] 下保留 [`TransactionStatus::FailedTransaction`]（[`ReuseState::Recoverable`]）交由调用方显式处置，
///   在 [`OnError::Discard`] 下直接将连接标记为 [`ReuseState::DiscardOnly`] 而不发送二次往返。
/// - 本地行预算或单成员结果预算超限发生在客户端读取响应阶段；此时服务端可能已执行同批到达的 `COMMIT`。
#[derive(Debug, Clone)]
pub struct PreparedTransaction {
    begin: PreparedStatement,
    commit: PreparedStatement,
    rollback: PreparedStatement,
    options: TransactionOptions,
}

impl PreparedTransaction {
    /// 返回预备本事务句柄时指定的事务属性配置。
    #[must_use]
    #[inline]
    pub const fn options(&self) -> TransactionOptions {
        self.options
    }

    /// 借用底层已预备的 `BEGIN` 命名语句句柄。
    #[must_use]
    #[inline]
    pub const fn begin_statement(&self) -> &PreparedStatement {
        &self.begin
    }

    /// 借用底层已预备的 `COMMIT` 命名语句句柄。
    #[must_use]
    #[inline]
    pub const fn commit_statement(&self) -> &PreparedStatement {
        &self.commit
    }

    /// 借用底层已预备的 `ROLLBACK` 命名语句句柄。
    #[must_use]
    #[inline]
    pub const fn rollback_statement(&self) -> &PreparedStatement {
        &self.rollback
    }
}

/// 借用底层 [`Connection`] 的活跃事务句柄。请通过本类型的提交、回滚与续接方法管理生命周期。
/// 收到事务已结束的 `ReadyForQuery` 后，该句柄拒绝后续请求。一次简单查询中的多条语句共用最终边界，
/// 同一请求自行结束事务再开启新事务时，客户端无法区分这两个事务。
#[derive(Debug)]
pub struct Transaction<'c, T: WireTransport> {
    conn: &'c mut Connection<T>,
}

pub(super) const fn transaction_ended_error() -> Error {
    Error::InvalidInput("transaction handle has ended")
}

fn submit_transaction_command<
    const CHECK_OWNER: bool,
    const PREVALIDATED: bool,
    T: WireTransport,
>(
    conn: &mut Connection<T>,
    sql: &str,
    limits: &QueryLimits,
) -> Result<(), Error> {
    super::query::submit_simple_query_checked::<CHECK_OWNER, PREVALIDATED, _>(
        &mut conn.transport,
        &mut conn.core,
        &mut conn.registry,
        sql,
        limits,
    )
}

/// 事务命令与单往返流水线事务在途期间 Future 被中途丢弃时的零分配栈守卫：
/// 按本次调用的 `OnError` 与缩放后的 `QueryLimits` 登记连接恢复策略。
struct TxCancelGuard<'a, T: WireTransport> {
    conn: &'a mut Connection<T>,
    limits: QueryLimits,
    on_error: OnError,
    armed: bool,
}

impl<'a, T: WireTransport> TxCancelGuard<'a, T> {
    #[inline(always)]
    const fn new(conn: &'a mut Connection<T>, limits: QueryLimits, on_error: OnError) -> Self {
        Self {
            conn,
            limits,
            on_error,
            armed: true,
        }
    }

    #[inline(always)]
    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<T: WireTransport> Drop for TxCancelGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if self.armed
            && self.conn.core.remaining_boundaries > 0
            && !self.conn.core.broken
            && !self.conn.core.discard_only
        {
            if self.on_error == OnError::Discard {
                self.conn.core.mark_discard_only();
            } else {
                self.conn.core.record_recovery_limits(self.limits);
            }
        }
    }
}

async fn finish_transaction_command<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    expected_tag: &'static str,
    expected_status: TransactionStatus,
    options: QueryOptions,
) -> Result<(), Error> {
    let mut guard = TxCancelGuard::new(conn, options.limits, options.on_error);
    let completion = {
        let conn = &mut *guard.conn;
        super::query::finish_simple_query_collect_into::<T, std::alloc::Global, _, PREVALIDATED>(
            &mut conn.transport,
            &mut conn.core,
            &mut conn.registry,
            super::query::QueryExecOptions {
                limits: &options.limits,
                scheduling: options.scheduling,
                on_error: options.on_error,
            },
            None,
        )
        .await?
    };
    guard.disarm();
    let conn = &mut *guard.conn;
    if conn.transaction_status() == expected_status {
        if completion.tag.as_deref() == Some(expected_tag) {
            return Ok(());
        }
        if expected_tag == "COMMIT" && completion.tag.as_deref() == Some("ROLLBACK") {
            return Err(Error::InvalidInput(
                "transaction was in failed state and rolled back instead of committing",
            ));
        }
    }
    conn.mark_broken();
    Err(Error::protocol(ProtocolError::InvalidField(
        "transaction command completion or status mismatch",
    )))
}

async fn transaction_command<
    const CHECK_OWNER: bool,
    const PREVALIDATED: bool,
    T: WireTransport,
>(
    conn: &mut Connection<T>,
    sql: &str,
    expected_tag: &'static str,
    expected_status: TransactionStatus,
    options: QueryOptions,
) -> Result<(), Error> {
    submit_transaction_command::<CHECK_OWNER, PREVALIDATED, _>(conn, sql, &options.limits)?;
    finish_transaction_command::<PREVALIDATED, _>(conn, expected_tag, expected_status, options)
        .await
}

fn validate_savepoint_name(name: &str) -> Result<(), Error> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > super::MAX_IDENTIFIER_BYTES {
        return Err(Error::InvalidInput(
            "savepoint identifier must be 1..=63 bytes",
        ));
    }
    let Some((&first, rest)) = bytes.split_first() else {
        return Err(Error::InvalidInput("empty savepoint name"));
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(Error::InvalidInput(
            "savepoint name must start with ASCII letter or underscore",
        ));
    }
    if !rest
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    {
        return Err(Error::InvalidInput(
            "savepoint name contains invalid identifier characters",
        ));
    }
    Ok(())
}

/// 将已通过标识符校验的保存点 `'Q'` 简单查询帧一步直接编码进发送缓冲，超限时回滚 `saved_len`。
fn encode_savepoint_query_frame(
    stage: &mut Vec<u8>,
    prefix: &str,
    name: &str,
    max_bytes: usize,
) -> Result<(), Error> {
    // 保存点按调用方提供的名字区分大小写；经校验的 ASCII 标识符不含双引号或 NUL，
    // 载荷为 `prefix + '"' + name + '"' + '\0'`，帧总长 = 1('Q') + 4(len_i32) + sql_with_nul。
    let saved_len = stage.len();
    let sql_with_nul = prefix
        .len()
        .checked_add(name.len())
        .and_then(|n| n.checked_add(3))
        .ok_or_else(|| Error::Limit("savepoint query frame length overflow"))?;
    let wire_len = sql_with_nul
        .checked_add(5)
        .ok_or_else(|| Error::Limit("savepoint query frame length overflow"))?;
    let body_len = sql_with_nul
        .checked_add(4)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| Error::Limit("savepoint query frame exceeds i32::MAX"))?;
    let target_len = saved_len
        .checked_add(wire_len)
        .ok_or_else(|| Error::Limit("savepoint query frame length overflow"))?;
    if target_len > max_bytes {
        stage.truncate(saved_len);
        return Err(Error::Limit("simple query exceeds max_request_len"));
    }
    if stage.capacity() < target_len
        && let Err(err) = stage.try_reserve(target_len - saved_len)
    {
        stage.truncate(saved_len);
        return Err(Error::from(err));
    }
    stage.push(b'Q');
    stage.extend_from_slice(&body_len.to_be_bytes());
    stage.extend_from_slice(prefix.as_bytes());
    stage.push(b'"');
    stage.extend_from_slice(name.as_bytes());
    stage.extend_from_slice(b"\"\0");
    Ok(())
}

fn submit_savepoint_command<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    prefix: &str,
    name: &str,
    limits: &QueryLimits,
) -> Result<(), Error> {
    conn.transport.as_transport().check_owner()?;
    validate_savepoint_name(name)?;
    let tr = conn.transport.as_transport_mut();
    if conn.core.broken || conn.core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    if conn.core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if !PREVALIDATED {
        limits.validate()?;
    }
    tr.discard_staged();
    let max_req = tr.max_request_len();
    let enc_res = {
        let (stage, read_offset) = tr.stage_with_read_offset();
        let stage_max = read_offset.saturating_add(max_req);
        encode_savepoint_query_frame(stage, prefix, name, stage_max)
    }
    .and_then(|()| tr.commit_staged().map(|_| ()));
    if let Err(err) = enc_res {
        tr.discard_staged();
        return Err(err);
    }
    tr.clear_optimistic_recv();
    conn.core.published_simple_query(&mut conn.registry);
    Ok(())
}

impl<'c, T: WireTransport> Transaction<'c, T> {
    #[inline]
    pub(crate) async fn begin(
        conn: &'c mut Connection<T>,
        options: TransactionOptions,
    ) -> Result<Self, Error> {
        let query_options = conn.default_query;
        Self::begin_inner::<true>(conn, options, query_options).await
    }

    pub(super) async fn begin_inner<const PREVALIDATED: bool>(
        conn: &'c mut Connection<T>,
        tx_options: TransactionOptions,
        query_options: QueryOptions,
    ) -> Result<Self, Error> {
        conn.transport.as_transport().check_owner()?;
        if conn.core.broken || conn.core.discard_only || conn.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if conn.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        if !PREVALIDATED {
            query_options.validate()?;
        }
        if conn.core.tx_status != TransactionStatus::Idle {
            return Err(Error::InvalidInput(
                "cannot begin transaction while already inside a transaction block",
            ));
        }
        let sql = tx_options.format_begin_sql();
        transaction_command::<false, true, _>(
            conn,
            sql,
            "BEGIN",
            TransactionStatus::InTransaction,
            query_options,
        )
        .await?;
        conn.core.transaction_ended = false;
        Ok(Self { conn })
    }

    #[inline]
    fn active_connection(&mut self) -> Result<&mut Connection<T>, Error> {
        if self.conn.core.transaction_ended {
            self.conn.transport.as_transport().check_owner()?;
            return Err(transaction_ended_error());
        }
        Ok(self.conn)
    }

    /// 读取事务内普通查询所继承的默认限额、协作调度与错误恢复策略。
    #[must_use]
    #[inline]
    pub fn default_query_options(&self) -> QueryOptions {
        self.conn.default_query_options()
    }

    /// 查询底层连接当前是否处于可复用边界。
    #[inline]
    pub fn reuse_state(&self) -> ReuseState {
        self.conn.reuse_state()
    }

    /// 查询服务端最近一次 `ReadyForQuery` 报告的事务状态。
    #[must_use]
    #[inline]
    pub fn transaction_status(&self) -> TransactionStatus {
        self.conn.transaction_status()
    }

    /// 查询服务端握手元数据与 `ParameterStatus` 缓存。
    #[must_use]
    #[inline]
    pub fn server_info(&self) -> &ServerInfo {
        self.conn.server_info()
    }

    /// 零往返读取已缓存的服务端运行时参数（如 `in_hot_standby`、`TimeZone`）。
    #[must_use]
    #[inline]
    pub fn parameter_status(&self, name: &str) -> Option<&str> {
        self.conn.parameter_status(name)
    }

    /// 读取底层连接当前生效的发送顺序策略。
    #[must_use]
    #[inline]
    pub fn send_policy(&self) -> SendPolicy {
        self.conn.send_policy()
    }

    /// 在没有未完成请求的边界动态切换底层连接的发送顺序策略。事务结束后仍沿用该值。
    #[inline]
    pub fn set_send_policy(&mut self, policy: SendPolicy) -> Result<(), Error> {
        self.active_connection()?.set_send_policy(policy)
    }

    /// 底层连接的不可变配置视图。
    #[must_use]
    #[inline]
    pub fn options(&self) -> &ConnectionOptions {
        self.conn.options()
    }

    /// 返回建连前显式配置了 `SO_RCVBUF`/`SO_SNDBUF` 时的内核回读快照。
    #[must_use]
    #[inline]
    pub fn socket_buffer_snapshot(&self) -> Option<SocketBufferSnapshot> {
        self.conn.socket_buffer_snapshot()
    }

    /// 返回 TLS 握手协商信息（明文连接返回 `None`）。
    #[cfg(feature = "tls-custom")]
    #[must_use]
    #[inline]
    pub fn tls_info(&self) -> Option<&TlsInfo> {
        self.conn.tls_info()
    }

    /// 获取可跨线程发送的查询取消句柄（若服务端已通告取消密钥）。
    #[must_use]
    #[inline]
    pub fn cancel_handle(&self) -> Option<&CancelHandle> {
        self.conn.cancel_handle()
    }

    /// 当前已缓存的命名预备语句条数。
    #[must_use]
    #[inline]
    pub fn prepared_statement_count(&self) -> usize {
        self.conn.prepared_statement_count()
    }

    /// 当前已缓存的预备语句元数据总字节数。
    #[must_use]
    #[inline]
    pub fn prepared_metadata_bytes(&self) -> usize {
        self.conn.prepared_metadata_bytes()
    }

    /// 取出当前连接上已缓冲的下一条异步通知（无网络 I/O）。
    #[inline]
    pub fn try_next_notification(&mut self) -> Option<Notification> {
        self.conn.try_next_notification()
    }

    /// 显式排空事务内未消费完的残留响应回到 `ReadyForQuery` 边界（用于 [`crate::OnError::RecoverExplicitly`]）。
    #[inline]
    pub async fn recover_to_ready(&mut self) -> Result<(), Error> {
        self.active_connection()?.recover_to_ready().await
    }

    /// 使用显式 [`QueryOptions`]（含限额与协作调度策略）排空事务内残留协议响应。
    #[inline]
    pub async fn recover_to_ready_with(&mut self, options: QueryOptions) -> Result<(), Error> {
        self.active_connection()?
            .recover_to_ready_with(options)
            .await
    }

    async fn run_savepoint_command<const PREVALIDATED: bool>(
        &mut self,
        prefix: &str,
        expected_tag: &'static str,
        name: &str,
        options: QueryOptions,
    ) -> Result<(), Error> {
        let conn = self.active_connection()?;
        submit_savepoint_command::<PREVALIDATED, _>(conn, prefix, name, &options.limits)?;
        finish_transaction_command::<true, _>(
            conn,
            expected_tag,
            TransactionStatus::InTransaction,
            options,
        )
        .await
    }

    /// 创建命名保存点。名字区分大小写，支持 SQL 关键字；
    /// 长度为 1 至 63 字节，由 ASCII 字母、数字、下划线或美元符组成，且以字母或下划线开头。
    #[inline]
    pub async fn savepoint(&mut self, name: &str) -> Result<(), Error> {
        let options = self.conn.default_query;
        self.run_savepoint_command::<true>("SAVEPOINT ", "SAVEPOINT", name, options)
            .await
    }

    /// 使用显式 [`QueryOptions`] 创建命名保存点。
    #[inline]
    pub async fn savepoint_with(&mut self, name: &str, options: QueryOptions) -> Result<(), Error> {
        self.run_savepoint_command::<false>("SAVEPOINT ", "SAVEPOINT", name, options)
            .await
    }

    /// 释放命名保存点（`RELEASE SAVEPOINT <name>`）。
    #[inline]
    pub async fn release_savepoint(&mut self, name: &str) -> Result<(), Error> {
        let options = self.conn.default_query;
        self.run_savepoint_command::<true>("RELEASE SAVEPOINT ", "RELEASE", name, options)
            .await
    }

    /// 使用显式 [`QueryOptions`] 释放命名保存点（`RELEASE SAVEPOINT <name>`）。
    #[inline]
    pub async fn release_savepoint_with(
        &mut self,
        name: &str,
        options: QueryOptions,
    ) -> Result<(), Error> {
        self.run_savepoint_command::<false>("RELEASE SAVEPOINT ", "RELEASE", name, options)
            .await
    }

    /// 回滚到命名保存点（`ROLLBACK TO SAVEPOINT <name>`），可在 `FailedTransaction` 下恢复事务块。
    #[inline]
    pub async fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), Error> {
        let options = self.conn.default_query;
        self.run_savepoint_command::<true>("ROLLBACK TO SAVEPOINT ", "ROLLBACK", name, options)
            .await
    }

    /// 使用显式 [`QueryOptions`] 回滚到命名保存点（`ROLLBACK TO SAVEPOINT <name>`）。
    #[inline]
    pub async fn rollback_to_savepoint_with(
        &mut self,
        name: &str,
        options: QueryOptions,
    ) -> Result<(), Error> {
        self.run_savepoint_command::<false>("ROLLBACK TO SAVEPOINT ", "ROLLBACK", name, options)
            .await
    }

    /// 提交事务（`COMMIT`）；若事务此前已失败而被服务端实际回滚（返回 `ROLLBACK` 标签），返回错误提示提交未生效。
    #[inline]
    pub async fn commit(mut self) -> Result<(), Error> {
        let options = self.conn.default_query;
        transaction_command::<true, true, _>(
            self.active_connection()?,
            "COMMIT",
            "COMMIT",
            TransactionStatus::Idle,
            options,
        )
        .await
    }

    /// 使用显式 [`QueryOptions`] 提交事务（`COMMIT`）。
    #[inline]
    pub async fn commit_with(mut self, options: QueryOptions) -> Result<(), Error> {
        transaction_command::<true, false, _>(
            self.active_connection()?,
            "COMMIT",
            "COMMIT",
            TransactionStatus::Idle,
            options,
        )
        .await
    }

    /// 提交当前事务并立刻开启同属性的新事务（`COMMIT AND CHAIN`）；若原事务处于失败态被服务端回滚则返回错误。
    #[inline]
    pub async fn commit_and_chain(&mut self) -> Result<(), Error> {
        let options = self.conn.default_query;
        transaction_command::<true, true, _>(
            self.active_connection()?,
            "COMMIT AND CHAIN",
            "COMMIT",
            TransactionStatus::InTransaction,
            options,
        )
        .await
    }

    /// 使用显式 [`QueryOptions`] 提交当前事务并立刻开启同属性的新事务（`COMMIT AND CHAIN`）。
    #[inline]
    pub async fn commit_and_chain_with(&mut self, options: QueryOptions) -> Result<(), Error> {
        transaction_command::<true, false, _>(
            self.active_connection()?,
            "COMMIT AND CHAIN",
            "COMMIT",
            TransactionStatus::InTransaction,
            options,
        )
        .await
    }

    /// 回滚事务（`ROLLBACK`）。
    #[inline]
    pub async fn rollback(mut self) -> Result<(), Error> {
        let options = self.conn.default_query;
        transaction_command::<true, true, _>(
            self.active_connection()?,
            "ROLLBACK",
            "ROLLBACK",
            TransactionStatus::Idle,
            options,
        )
        .await
    }

    /// 使用显式 [`QueryOptions`] 回滚事务（`ROLLBACK`）。
    #[inline]
    pub async fn rollback_with(mut self, options: QueryOptions) -> Result<(), Error> {
        transaction_command::<true, false, _>(
            self.active_connection()?,
            "ROLLBACK",
            "ROLLBACK",
            TransactionStatus::Idle,
            options,
        )
        .await
    }

    /// 回滚当前事务并立刻开启同属性的新事务（`ROLLBACK AND CHAIN`）。
    #[inline]
    pub async fn rollback_and_chain(&mut self) -> Result<(), Error> {
        let options = self.conn.default_query;
        transaction_command::<true, true, _>(
            self.active_connection()?,
            "ROLLBACK AND CHAIN",
            "ROLLBACK",
            TransactionStatus::InTransaction,
            options,
        )
        .await
    }

    /// 使用显式 [`QueryOptions`] 回滚当前事务并立刻开启同属性的新事务（`ROLLBACK AND CHAIN`）。
    #[inline]
    pub async fn rollback_and_chain_with(&mut self, options: QueryOptions) -> Result<(), Error> {
        transaction_command::<true, false, _>(
            self.active_connection()?,
            "ROLLBACK AND CHAIN",
            "ROLLBACK",
            TransactionStatus::InTransaction,
            options,
        )
        .await
    }

    /// 在事务内使用连接默认查询选项打开零拷贝流式行读取器。
    ///
    /// 创建 [`RowStream`] 时即同步将 `Bind + Execute + Sync` 提交至发送环；
    /// 若未轮询或未调用 [`RowStream::finish`] 即丢弃该流，在非 [`OnError::Discard`] 策略下须先调用 [`Self::recover_to_ready`] 方可继续复用事务连接。
    #[inline]
    pub fn query_stream(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<RowStream<'_, T>, Error> {
        self.active_connection()?.query_stream(stmt, params)
    }

    /// 在事务内按显式 [`QueryOptions`] 打开零拷贝流式行读取器。
    ///
    /// 创建 [`RowStream`] 时即同步将 `Bind + Execute + Sync` 提交至发送环；
    /// 若未轮询或未调用 [`RowStream::finish`] 即丢弃该流，在非 [`OnError::Discard`] 策略下须先调用 [`Self::recover_to_ready`] 方可继续复用事务连接。
    #[inline]
    pub fn query_stream_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<RowStream<'_, T>, Error> {
        self.active_connection()?
            .query_stream_with(stmt, params, options)
    }

    /// 在事务内绑定命名游标（[`Portal`]）。
    #[inline]
    pub async fn bind_portal(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<Portal<'_, T>, Error> {
        self.active_connection()?.bind_portal(stmt, params).await
    }

    /// 在事务内按显式 [`QueryOptions`] 绑定命名游标（[`Portal`]）。
    #[inline]
    pub async fn bind_portal_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<Portal<'_, T>, Error> {
        self.active_connection()?
            .bind_portal_with(stmt, params, options)
            .await
    }

    /// 在事务内启动 `COPY ... FROM STDIN`。
    /// 分片校验失败后可更正并重试，或显式调用 [`CopyIn::abort`] 中止本次 COPY。
    /// 丢弃尚未完结的句柄将使该连接不可复用。
    #[inline]
    pub async fn copy_in(
        &mut self,
        sql: &str,
        limits: CopyInLimits,
    ) -> Result<CopyIn<'_, T>, Error> {
        self.active_connection()?.copy_in(sql, limits).await
    }

    /// 在事务内为单次 `COPY ... FROM STDIN` 显式指定调度、错误处置与控制帧预算。
    #[inline]
    pub async fn copy_in_with(
        &mut self,
        sql: &str,
        limits: CopyInLimits,
        options: QueryOptions,
    ) -> Result<CopyIn<'_, T>, Error> {
        self.active_connection()?
            .copy_in_with(sql, limits, options)
            .await
    }

    /// 在事务内使用已预备的 `COPY ... FROM STDIN` 语句启动批量导入（继承连接默认 [`QueryOptions`]）。
    #[inline]
    pub async fn copy_in_prepared(
        &mut self,
        stmt: &PreparedStatement,
        limits: CopyInLimits,
    ) -> Result<CopyIn<'_, T>, Error> {
        self.active_connection()?
            .copy_in_prepared(stmt, limits)
            .await
    }

    /// 在事务内使用已预备的 `COPY ... FROM STDIN` 语句启动批量导入，并显式指定调度、错误处置与控制帧预算。
    #[inline]
    pub async fn copy_in_prepared_with(
        &mut self,
        stmt: &PreparedStatement,
        limits: CopyInLimits,
        options: QueryOptions,
    ) -> Result<CopyIn<'_, T>, Error> {
        self.active_connection()?
            .copy_in_prepared_with(stmt, limits, options)
            .await
    }

    /// 在事务内启动 `COPY ... TO STDOUT`（继承连接默认 [`QueryOptions`]）。
    #[inline]
    pub async fn copy_out(
        &mut self,
        sql: &str,
        limits: CopyOutLimits,
    ) -> Result<CopyOut<'_, T>, Error> {
        self.active_connection()?.copy_out(sql, limits).await
    }

    /// 在事务内为单次 `COPY ... TO STDOUT` 指定调度、错误处置和排空预算。
    #[inline]
    pub async fn copy_out_with(
        &mut self,
        sql: &str,
        limits: CopyOutLimits,
        options: QueryOptions,
    ) -> Result<CopyOut<'_, T>, Error> {
        self.active_connection()?
            .copy_out_with(sql, limits, options)
            .await
    }

    /// 在事务内使用已预备的 `COPY ... TO STDOUT` 语句启动批量导出（继承连接默认 [`QueryOptions`]）。
    #[inline]
    pub async fn copy_out_prepared(
        &mut self,
        stmt: &PreparedStatement,
        limits: CopyOutLimits,
    ) -> Result<CopyOut<'_, T>, Error> {
        self.active_connection()?
            .copy_out_prepared(stmt, limits)
            .await
    }

    /// 在事务内使用已预备的 `COPY ... TO STDOUT` 语句启动批量导出，并显式指定调度、错误处置与排空预算。
    #[inline]
    pub async fn copy_out_prepared_with(
        &mut self,
        stmt: &PreparedStatement,
        limits: CopyOutLimits,
        options: QueryOptions,
    ) -> Result<CopyOut<'_, T>, Error> {
        self.active_connection()?
            .copy_out_prepared_with(stmt, limits, options)
            .await
    }
}

impl<T: WireTransport> Executor for Transaction<'_, T> {
    #[inline]
    fn default_query_options(&self) -> QueryOptions {
        Transaction::default_query_options(self)
    }

    #[inline]
    async fn prepare(&mut self, sql: &str) -> Result<PreparedStatement, Error> {
        self.active_connection()?.prepare(sql).await
    }

    #[inline]
    async fn prepare_with(
        &mut self,
        sql: &str,
        param_types: &[Oid],
        storage: PreparedStatementStorage,
        result_formats: ResultFormats,
    ) -> Result<PreparedStatement, Error> {
        self.active_connection()?
            .prepare_with(sql, param_types, storage, result_formats)
            .await
    }

    #[inline]
    async fn prepare_with_options(
        &mut self,
        sql: &str,
        param_types: &[Oid],
        storage: PreparedStatementStorage,
        result_formats: ResultFormats,
        options: QueryOptions,
    ) -> Result<PreparedStatement, Error> {
        self.active_connection()?
            .prepare_with_options(sql, param_types, storage, result_formats, options)
            .await
    }

    #[inline]
    async fn prepare_batch(
        &mut self,
        specs: &[PrepareSpec<'_>],
    ) -> Result<Vec<PreparedStatement>, Error> {
        self.active_connection()?.prepare_batch(specs).await
    }

    #[inline]
    async fn prepare_batch_with(
        &mut self,
        specs: &[PrepareSpec<'_>],
        options: QueryOptions,
    ) -> Result<Vec<PreparedStatement>, Error> {
        self.active_connection()?
            .prepare_batch_with(specs, options)
            .await
    }

    #[inline]
    async fn close_statement(&mut self, stmt: &PreparedStatement) -> Result<(), Error> {
        self.active_connection()?.close_statement(stmt).await
    }

    #[inline]
    async fn close_statement_with(
        &mut self,
        stmt: &PreparedStatement,
        options: QueryOptions,
    ) -> Result<(), Error> {
        self.active_connection()?
            .close_statement_with(stmt, options)
            .await
    }

    #[inline]
    async fn close_statements<S: std::borrow::Borrow<PreparedStatement>>(
        &mut self,
        stmts: &[S],
    ) -> Result<(), Error> {
        self.active_connection()?.close_statements(stmts).await
    }

    #[inline]
    async fn close_statements_with<S: std::borrow::Borrow<PreparedStatement>>(
        &mut self,
        stmts: &[S],
        options: QueryOptions,
    ) -> Result<(), Error> {
        self.active_connection()?
            .close_statements_with(stmts, options)
            .await
    }

    #[inline]
    async fn execute(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()?.execute(stmt, params).await
    }

    #[inline]
    async fn execute_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()?
            .execute_with(stmt, params, options)
            .await
    }

    #[inline]
    async fn query_one<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<V, Error> {
        self.active_connection()?.query_one(stmt, params).await
    }

    #[inline]
    async fn query_one_with<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<V, Error> {
        self.active_connection()?
            .query_one_with(stmt, params, options)
            .await
    }

    #[inline]
    async fn query_opt<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<Option<V>, Error> {
        self.active_connection()?.query_opt(stmt, params).await
    }

    #[inline]
    async fn query_opt_with<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<Option<V>, Error> {
        self.active_connection()?
            .query_opt_with(stmt, params, options)
            .await
    }

    #[inline]
    async fn query_for_each<F>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        visitor: F,
    ) -> Result<QueryCompletion, Error>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>,
    {
        self.active_connection()?
            .query_for_each(stmt, params, visitor)
            .await
    }

    #[inline]
    async fn query_for_each_with<F>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
        visitor: F,
    ) -> Result<QueryCompletion, Error>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>,
    {
        self.active_connection()?
            .query_for_each_with(stmt, params, options, visitor)
            .await
    }

    #[inline]
    async fn query_collect_into<A: Allocator>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        batch: &mut OwnedBatch<A>,
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()
            .inspect_err(|err| {
                if !matches!(err, Error::WrongRuntime) {
                    batch.clear_for_reuse();
                }
            })?
            .query_collect_into(stmt, params, batch)
            .await
    }

    #[inline]
    async fn query_collect_into_with<A: Allocator>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
        batch: &mut OwnedBatch<A>,
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()
            .inspect_err(|err| {
                if !matches!(err, Error::WrongRuntime) {
                    batch.clear_for_reuse();
                }
            })?
            .query_collect_into_with(stmt, params, options, batch)
            .await
    }

    #[inline]
    async fn simple_execute(&mut self, sql: &str) -> Result<QueryCompletion, Error> {
        self.active_connection()?.simple_execute(sql).await
    }

    #[inline]
    async fn simple_execute_with(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()?
            .simple_execute_with(sql, options)
            .await
    }

    #[inline]
    async fn simple_collect_into<A: Allocator>(
        &mut self,
        sql: &str,
        batch: &mut OwnedBatch<A>,
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()
            .inspect_err(|err| {
                if !matches!(err, Error::WrongRuntime) {
                    batch.clear_for_reuse();
                }
            })?
            .simple_collect_into(sql, batch)
            .await
    }

    #[inline]
    async fn simple_collect_into_with<A: Allocator>(
        &mut self,
        sql: &str,
        options: QueryOptions,
        batch: &mut OwnedBatch<A>,
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()
            .inspect_err(|err| {
                if !matches!(err, Error::WrongRuntime) {
                    batch.clear_for_reuse();
                }
            })?
            .simple_collect_into_with(sql, options, batch)
            .await
    }

    #[inline]
    async fn pipeline_collect(
        &mut self,
        requests: &[PipelineRequest<'_>],
        options: PipelineOptions,
        max_result_bytes_per_member: usize,
    ) -> Result<Vec<PipelineItemOutcome>, Error> {
        let conn = self.active_connection()?;
        super::pipeline::execute_pipeline_collect::<true, _>(
            &mut conn.transport,
            &mut conn.core,
            &mut conn.registry,
            requests,
            options,
            max_result_bytes_per_member,
        )
        .await
    }

    #[inline]
    async fn pipeline_collect_into(
        &mut self,
        requests: &[PipelineRequest<'_>],
        options: PipelineOptions,
        max_result_bytes_per_member: usize,
        out: &mut Vec<PipelineItemOutcome>,
    ) -> Result<(), Error> {
        let conn = self.active_connection().inspect_err(|err| {
            if !matches!(err, Error::WrongRuntime) {
                out.clear();
            }
        })?;
        super::pipeline::execute_pipeline_collect_into::<true, _>(
            &mut conn.transport,
            &mut conn.core,
            &mut conn.registry,
            requests,
            options,
            max_result_bytes_per_member,
            out,
        )
        .await
    }

    #[inline]
    async fn pipeline_window<S, R, C>(
        &mut self,
        options: PipelineOptions,
        source: S,
        on_row: R,
        on_member_done: C,
    ) -> Result<(), Error>
    where
        S: FnMut(&mut PipelineStage<'_>) -> Result<PipelineSupply, Error>,
        R: FnMut(usize, RowView<'_>) -> Result<PipelineControl, Error>,
        C: FnMut(usize, PipelineMemberEvent) -> Result<PipelineControl, Error>,
    {
        let conn = self.active_connection()?;
        super::pipeline::execute_pipeline_window::<true, _, _, _, _>(
            &mut conn.transport,
            &mut conn.core,
            &mut conn.registry,
            options,
            source,
            on_row,
            on_member_done,
        )
        .await
    }

    #[inline]
    fn reuse_state(&self) -> ReuseState {
        Transaction::reuse_state(self)
    }

    #[inline]
    fn transaction_status(&self) -> TransactionStatus {
        Transaction::transaction_status(self)
    }

    #[inline]
    fn server_info(&self) -> &ServerInfo {
        Transaction::server_info(self)
    }

    #[inline]
    fn parameter_status(&self, name: &str) -> Option<&str> {
        Transaction::parameter_status(self, name)
    }

    #[inline]
    fn send_policy(&self) -> SendPolicy {
        Transaction::send_policy(self)
    }

    #[inline]
    fn set_send_policy(&mut self, policy: SendPolicy) -> Result<(), Error> {
        Transaction::set_send_policy(self, policy)
    }

    #[inline]
    async fn recover_to_ready(&mut self) -> Result<(), Error> {
        Transaction::recover_to_ready(self).await
    }

    #[inline]
    async fn recover_to_ready_with(&mut self, options: QueryOptions) -> Result<(), Error> {
        Transaction::recover_to_ready_with(self, options).await
    }

    #[inline]
    fn options(&self) -> &ConnectionOptions {
        Transaction::options(self)
    }

    #[inline]
    fn socket_buffer_snapshot(&self) -> Option<SocketBufferSnapshot> {
        Transaction::socket_buffer_snapshot(self)
    }

    #[cfg(feature = "tls-custom")]
    #[inline]
    fn tls_info(&self) -> Option<&TlsInfo> {
        Transaction::tls_info(self)
    }

    #[inline]
    fn prepared_statement_count(&self) -> usize {
        Transaction::prepared_statement_count(self)
    }

    #[inline]
    fn prepared_metadata_bytes(&self) -> usize {
        Transaction::prepared_metadata_bytes(self)
    }

    #[inline]
    fn cancel_handle(&self) -> Option<&CancelHandle> {
        Transaction::cancel_handle(self)
    }

    #[inline]
    fn try_next_notification(&mut self) -> Option<Notification> {
        Transaction::try_next_notification(self)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitOutcome {
    Committed,
    RolledBack,
    Other,
}

pub(super) async fn prepare_transaction_on<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    options: TransactionOptions,
    query_options: QueryOptions,
) -> Result<PreparedTransaction, Error> {
    let begin_sql = options.format_begin_sql();
    let specs = [
        PrepareSpec::new(begin_sql),
        PrepareSpec::new("COMMIT"),
        PrepareSpec::new("ROLLBACK"),
    ];
    let mut stmts = if PREVALIDATED {
        conn.prepare_batch(&specs).await?
    } else {
        conn.prepare_batch_with(&specs, query_options).await?
    };
    let Some(rollback) = stmts.pop() else {
        return Err(Error::InvalidInput("missing prepared ROLLBACK statement"));
    };
    let Some(commit) = stmts.pop() else {
        if PREVALIDATED {
            drop(conn.close_statement(&rollback).await);
        } else {
            drop(conn.close_statement_with(&rollback, query_options).await);
        }
        return Err(Error::InvalidInput("missing prepared COMMIT statement"));
    };
    let Some(begin) = stmts.pop() else {
        if PREVALIDATED {
            drop(conn.close_statements(&[&commit, &rollback]).await);
        } else {
            drop(
                conn.close_statements_with(&[&commit, &rollback], query_options)
                    .await,
            );
        }
        return Err(Error::InvalidInput("missing prepared BEGIN statement"));
    };
    Ok(PreparedTransaction {
        begin,
        commit,
        rollback,
        options,
    })
}

pub(super) async fn close_transaction_on<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    options: QueryOptions,
) -> Result<(), Error> {
    super::statement::close_statements::<PREVALIDATED, _, _>(
        &mut conn.transport,
        &mut conn.core,
        &mut conn.registry,
        &[&tx.begin, &tx.commit, &tx.rollback],
        options,
    )
    .await
}

pub(super) async fn rollback_connection_on<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    options: QueryOptions,
) -> Result<(), Error> {
    conn.transport.as_transport().check_owner()?;
    if conn.core.broken || conn.core.discard_only || conn.transport.as_transport().is_broken() {
        return Err(Error::Broken);
    }
    if conn.core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if !PREVALIDATED {
        options.validate()?;
    }
    if conn.core.tx_status == TransactionStatus::Idle {
        return Err(Error::InvalidInput(
            "cannot rollback while not inside a transaction block",
        ));
    }
    transaction_command::<false, true, _>(
        conn,
        "ROLLBACK",
        "ROLLBACK",
        TransactionStatus::Idle,
        options,
    )
    .await
}

pub(super) async fn rollback_prepared_transaction_on<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    options: QueryOptions,
) -> Result<(), Error> {
    if conn.core.tx_status == TransactionStatus::Idle {
        conn.transport.as_transport().check_owner()?;
        if conn.core.broken || conn.core.discard_only || conn.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if conn.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        if !PREVALIDATED {
            options.validate()?;
        }
        return Err(Error::InvalidInput(
            "cannot rollback while not inside a transaction block",
        ));
    }
    let rb = super::query::execute_prepared(
        &mut conn.transport,
        &mut conn.core,
        &mut conn.registry,
        &tx.rollback,
        &[],
        super::query::QueryExecOptions::<_, PREVALIDATED> {
            limits: &options.limits,
            scheduling: options.scheduling,
            on_error: options.on_error,
        },
    )
    .await?;
    if conn.core.tx_status == TransactionStatus::Idle && rb.tag.as_deref() == Some("ROLLBACK") {
        Ok(())
    } else {
        conn.mark_broken();
        Err(Error::protocol(ProtocolError::InvalidField(
            "transaction rollback completion or status mismatch",
        )))
    }
}

#[cold]
async fn cleanup_pipelined_tx_with_rollback<T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    options: QueryOptions,
    primary: Error,
) -> Error {
    let rollback_limits = merge_query_limits(conn.default_query.limits, options.limits);
    conn.core.sync_statements(&mut conn.registry);
    if conn.registry.check_owner(&tx.rollback).is_ok() {
        match super::query::execute_prepared(
            &mut conn.transport,
            &mut conn.core,
            &mut conn.registry,
            &tx.rollback,
            &[],
            super::query::QueryExecOptions::prevalidated(
                &rollback_limits,
                options.scheduling,
                OnError::DrainToReady,
            ),
        )
        .await
        {
            Ok(rb)
                if conn.core.tx_status == TransactionStatus::Idle
                    && rb.tag.as_deref() == Some("ROLLBACK") =>
            {
                primary
            }
            Ok(_) => {
                conn.mark_broken();
                Error::Cleanup {
                    primary: Box::new(primary),
                    cleanup: Box::new(Error::protocol(ProtocolError::InvalidField(
                        "transaction rollback completion or status mismatch",
                    ))),
                }
            }
            Err(cleanup) => {
                if conn.core.tx_status != TransactionStatus::Idle {
                    conn.core.mark_discard_only();
                }
                Error::Cleanup {
                    primary: Box::new(primary),
                    cleanup: Box::new(cleanup),
                }
            }
        }
    } else {
        // 事务体若执行了 DEALLOCATE ALL 清空预备语句，回退发送简单查询 ROLLBACK 恢复协议空闲边界。
        match rollback_connection_on::<true, _>(
            conn,
            QueryOptions::new(rollback_limits, options.scheduling, OnError::DrainToReady),
        )
        .await
        {
            Ok(()) => primary,
            Err(cleanup) => {
                if conn.core.tx_status != TransactionStatus::Idle {
                    conn.core.mark_discard_only();
                }
                Error::Cleanup {
                    primary: Box::new(primary),
                    cleanup: Box::new(cleanup),
                }
            }
        }
    }
}

enum TxDrainStop {
    None,
    Broken(Error),
    Immediate(Error),
    LocalErr(Error),
}

struct SingleTxState<'a> {
    member_cursor: &'a mut usize,
    begin_ok: &'a mut bool,
    commit_outcome: &'a mut Option<CommitOutcome>,
    first_db_error: &'a mut Option<DatabaseError>,
    controls: &'a mut usize,
}

#[cold]
#[inline(never)]
fn handle_cold_single_tx_frame(
    core: &mut ProtocolCore,
    frame: crate::wire::Frame<'_>,
    state: SingleTxState<'_>,
    max_controls: usize,
) -> TxDrainStop {
    let msg = match parse_backend(frame) {
        Ok(m) => m,
        Err(err) => return TxDrainStop::Broken(Error::protocol(err)),
    };
    let had_err = state.first_db_error.is_some();
    match core.handle_async_message(&msg) {
        Err(err) => {
            if core.broken {
                TxDrainStop::Broken(err)
            } else {
                TxDrainStop::Immediate(err)
            }
        }
        Ok(true) => {
            if let Some(err) = charge_control(max_controls, state.controls) {
                TxDrainStop::LocalErr(err)
            } else {
                TxDrainStop::None
            }
        }
        Ok(false) => match msg {
            BackendMessage::EmptyQueryResponse => {
                if let Some(err) = charge_control(max_controls, state.controls) {
                    return TxDrainStop::LocalErr(err);
                }
                if *state.member_cursor >= 3 {
                    return TxDrainStop::Broken(Error::protocol(ProtocolError::InvalidField(
                        "extra CommandComplete in pipelined transaction",
                    )));
                }
                if *state.member_cursor == 0 {
                    *state.begin_ok = false;
                } else if *state.member_cursor == 2 {
                    *state.commit_outcome = Some(CommitOutcome::Other);
                }
                *state.member_cursor = state.member_cursor.saturating_add(1);
                *state.controls = 0;
                TxDrainStop::None
            }
            BackendMessage::ErrorResponse(err) => {
                let dbe = DatabaseError::from_response(err);
                if dbe.is_fatal() {
                    return TxDrainStop::Broken(Error::Database(dbe));
                }
                if had_err {
                    return TxDrainStop::Broken(Error::protocol(ProtocolError::InvalidField(
                        "multiple ErrorResponse frames in single-Sync transaction",
                    )));
                }
                *state.first_db_error = Some(dbe);
                *state.controls = 0;
                TxDrainStop::None
            }
            _ => TxDrainStop::Broken(Error::protocol(ProtocolError::InvalidField(
                "unexpected backend message in pipelined transaction",
            ))),
        },
    }
}

#[inline]
fn scaled_tx_drain_limits(limits: QueryLimits, body_members: usize) -> QueryLimits {
    let row_scale = body_members.max(1);
    let ctrl_scale = body_members.saturating_add(2);
    QueryLimits {
        max_rows: limits.max_rows.saturating_mul(row_scale),
        max_columns: limits.max_columns,
        max_row_bytes: limits.max_row_bytes.saturating_mul(row_scale),
        max_control_messages: limits.max_control_messages.saturating_mul(ctrl_scale),
    }
}

#[cold]
async fn abort_pipelined_tx_local_err<T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    options: QueryOptions,
    body_members: usize,
    primary: Error,
    quantum: &mut ExecutionQuantum,
) -> Error {
    match options.on_error {
        OnError::Discard => {
            conn.core.mark_discard_only();
            primary
        }
        OnError::RecoverExplicitly => {
            if conn.core.remaining_boundaries > 0 {
                let drain_limits = scaled_tx_drain_limits(options.limits, body_members);
                conn.core.record_recovery_limits(drain_limits);
            }
            if !conn.transport.as_transport().has_unsent() {
                return primary;
            }
            Box::pin(flush_trailing_sends_with_error(
                &mut conn.transport,
                &mut conn.core,
                primary,
            ))
            .await
        }
        OnError::DrainToReady => {
            let drain_limits = scaled_tx_drain_limits(options.limits, body_members);
            Box::pin(abort_pipelined_tx_drain_to_ready(
                conn,
                tx,
                options,
                drain_limits,
                primary,
                quantum,
            ))
            .await
        }
    }
}

#[cold]
async fn abort_pipelined_tx_drain_to_ready<T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    options: QueryOptions,
    drain_limits: QueryLimits,
    primary: Error,
    quantum: &mut ExecutionQuantum,
) -> Error {
    if let Err(cleanup) =
        drain_to_ready(&mut conn.transport, &mut conn.core, drain_limits, quantum).await
    {
        conn.core.mark_discard_only();
        flush_trailing_sends_with_error(
            &mut conn.transport,
            &mut conn.core,
            Error::Cleanup {
                primary: Box::new(primary),
                cleanup: Box::new(cleanup),
            },
        )
        .await
    } else if conn.core.tx_status == TransactionStatus::Idle {
        flush_trailing_sends_with_error(&mut conn.transport, &mut conn.core, primary).await
    } else {
        let flushed_primary =
            flush_trailing_sends_with_error(&mut conn.transport, &mut conn.core, primary).await;
        if conn.core.discard_only || conn.core.broken {
            return flushed_primary;
        }
        cleanup_pipelined_tx_with_rollback(conn, tx, options, flushed_primary).await
    }
}

#[cold]
async fn finish_pipelined_tx_db_error<T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    options: QueryOptions,
    dbe: DatabaseError,
) -> Error {
    match conn.core.tx_status {
        TransactionStatus::Idle => Error::Database(dbe),
        TransactionStatus::FailedTransaction => match options.on_error {
            OnError::DrainToReady => {
                Box::pin(cleanup_pipelined_tx_with_rollback(
                    conn,
                    tx,
                    options,
                    Error::Database(dbe),
                ))
                .await
            }
            OnError::RecoverExplicitly => Error::Database(dbe),
            OnError::Discard => {
                conn.core.mark_discard_only();
                Error::Database(dbe)
            }
        },
        TransactionStatus::InTransaction => {
            conn.mark_broken();
            Error::Database(dbe)
        }
    }
}

#[inline]
fn verify_pipelined_tx_committed<T: WireTransport>(
    conn: &mut Connection<T>,
    begin_ok: bool,
    body_ended_tx: bool,
    commit_outcome: Option<CommitOutcome>,
) -> Result<(), Error> {
    if conn.transaction_status() == TransactionStatus::Idle {
        if begin_ok && !body_ended_tx && commit_outcome == Some(CommitOutcome::Committed) {
            conn.core.clear_recovery_limits();
            return Ok(());
        }
        if commit_outcome == Some(CommitOutcome::RolledBack) {
            return Err(Error::InvalidInput(
                "transaction was in failed state and rolled back instead of committing",
            ));
        }
        if begin_ok && body_ended_tx {
            return Err(Error::InvalidInput(
                "statement inside pipelined transaction ended the transaction block",
            ));
        }
    }
    conn.mark_broken();
    Err(Error::protocol(ProtocolError::InvalidField(
        "pipelined transaction completion or status mismatch",
    )))
}

#[inline]
fn submit_single_pipelined_tx<
    const PREVALIDATED: bool,
    const REQUIRE_SINGLE_COL: bool,
    T: WireTransport,
>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    options: &QueryOptions,
) -> Result<(), Error> {
    conn.transport.as_transport().check_owner()?;
    let tr = conn.transport.as_transport_mut();
    if conn.core.broken || conn.core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    if conn.core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if conn.core.tx_status != TransactionStatus::Idle {
        return Err(Error::InvalidInput(
            "cannot execute pipelined transaction while already inside a transaction block",
        ));
    }
    if !PREVALIDATED {
        options.validate()?;
    }
    conn.core.sync_statements(&mut conn.registry);
    conn.registry.check_owner(&tx.begin)?;
    conn.registry.check_owner(&tx.commit)?;
    conn.registry.check_owner(&tx.rollback)?;
    conn.registry.check_owner(stmt)?;
    stmt.check_column_limit(options.limits.max_columns)?;
    if REQUIRE_SINGLE_COL && stmt.col_count() != 1 {
        return Err(Error::InvalidInput(
            "scalar query requires a 1-column result set",
        ));
    }

    let raw_max = tr.max_request_len();
    tr.discard_staged();
    let enc_res = {
        let (stage, read_offset) = tr.stage_with_read_offset();
        let max_req = read_offset.saturating_add(raw_max);
        (|| -> Result<(), Error> {
            tx.begin.validate_and_encode(stage, &[], false, max_req)?;
            stmt.validate_and_encode(stage, params, false, max_req)?;
            tx.commit.validate_and_encode(stage, &[], true, max_req)?;
            Ok(())
        })()
    }
    .and_then(|()| tr.commit_staged().map(|_| ()));
    if let Err(err) = enc_res {
        tr.discard_staged();
        return Err(err);
    }
    tr.clear_optimistic_recv();
    conn.core.published_transaction_pipeline(1);
    Ok(())
}

pub(super) async fn execute_transaction_on<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    options: QueryOptions,
) -> Result<QueryCompletion, Error> {
    submit_single_pipelined_tx::<PREVALIDATED, false, _>(conn, tx, stmt, params, &options)?;
    let mut guard = TxCancelGuard::new(
        conn,
        scaled_tx_drain_limits(options.limits, 1),
        options.on_error,
    );
    let has_rows = stmt.has_rows();
    let expected_cols = stmt.col_count();

    let mut quantum = ExecutionQuantum::new(options.scheduling);
    let mut member_cursor = 0_usize;
    let mut rows_returned = 0_usize;
    let mut row_bytes = 0_usize;
    let mut controls = 0_usize;
    let mut static_tag: Option<&'static str> = None;
    let mut fallback_tag: Option<CommandTagText> = None;
    let mut rows_affected: Option<u64> = None;
    let mut begin_ok = false;
    let mut body_ended_tx = false;
    let mut commit_outcome: Option<CommitOutcome> = None;
    let mut first_db_error: Option<DatabaseError> = None;

    while guard.conn.core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            let conn = &mut *guard.conn;
            yield_on_transport(&mut quantum, &mut conn.transport, &mut conn.core).await?;
        }
        let suspended = {
            let conn = &mut *guard.conn;
            conn.transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| conn.core.mark_broken())?
        };
        quantum.refill_if(suspended);

        let conn = &mut *guard.conn;
        let init_coop_bytes = quantum.remaining_bytes();
        if !has_rows
            && conn.core.group_phase() == Some((PipelinePhase::Bind, 3))
            && conn.core.remaining_boundaries == 1
            && member_cursor == 0
            && first_db_error.is_none()
            && options.limits.max_control_messages >= 2
        {
            let mut fused_done = false;
            let fast_res =
                conn.transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let Some((body_c_payload, consumed)) =
                            match_fused_single_tx_exec(unread, max_frame_len.saturating_sub(5))
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        let Ok(cc) = parse_command_complete(body_c_payload) else {
                            return (0, false);
                        };
                        if cc.static_tag.is_none() && cc.tag.invalidates_statements() {
                            conn.registry.clear_all();
                        }
                        if matches!(cc.raw, "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION") {
                            body_ended_tx = true;
                        }
                        if let Some(s) = cc.static_tag {
                            static_tag = Some(s);
                        } else {
                            fallback_tag = Some(CommandTagText::from_static_or_str(None, cc.raw));
                        }
                        rows_affected = cc.tag.rows_affected();
                        begin_ok = true;
                        commit_outcome = Some(CommitOutcome::Committed);
                        member_cursor = 3;
                        conn.core.set_group_phase(PipelinePhase::Inactive, 0);
                        conn.core.remaining_boundaries = 0;
                        conn.core.observe_ready(TransactionStatus::Idle);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(7);
                        fused_done = true;
                        (consumed, true)
                    });
            if let Err(err) = fast_res {
                conn.mark_broken();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        let mut stop = TxDrainStop::None;
        let mut phase_opt = conn.core.group_phase();
        let mut remaining_boundaries = conn.core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res = {
            let mut core_guard = DropGuard::new(&mut conn.core, ProtocolCore::mark_broken);
            let res = conn
                .transport
                .as_transport_mut()
                .drain_buffered_frames(|frame| {
                    let tag = frame.tag;
                    let quantum_exhausted =
                        spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                    match (tag, phase_opt) {
                        (b'2', Some((PipelinePhase::Bind, n))) => {
                            phase_opt = Some((PipelinePhase::Execute, n));
                            if !frame.payload.is_empty() {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::TrailingBytes("BindComplete"),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        (b'D', Some((PipelinePhase::Execute | PipelinePhase::Inactive, _))) => {
                            if member_cursor != 1 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "unexpected DataRow in BEGIN or COMMIT stage",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if !has_rows {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "transaction DataRow on NoData statement",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            let row = match parse_data_row(frame.payload) {
                                Ok(r) => r,
                                Err(err) => {
                                    stop = TxDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if row.len() != expected_cols {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "transaction DataRow column count mismatch",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            rows_returned = rows_returned.saturating_add(1);
                            row_bytes = row_bytes.saturating_add(frame.payload.len());
                            if rows_returned > options.limits.max_rows {
                                stop = TxDrainStop::LocalErr(Error::Limit(
                                    "transaction statement exceeded max_rows",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if row_bytes > options.limits.max_row_bytes {
                                stop = TxDrainStop::LocalErr(Error::Limit(
                                    "transaction statement exceeded max_row_bytes",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        (b'C', Some((PipelinePhase::Execute, n))) if n >= 1 => {
                            phase_opt = if n > 1 {
                                Some((PipelinePhase::Bind, n - 1))
                            } else {
                                Some((PipelinePhase::Ready, 0))
                            };
                            if member_cursor >= 3 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "extra CommandComplete in pipelined transaction",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            match (member_cursor, frame.payload) {
                                (0, b"BEGIN\0") => begin_ok = true,
                                (2, b"COMMIT\0") => {
                                    commit_outcome = Some(CommitOutcome::Committed);
                                }
                                _ => {
                                    let cc = match parse_command_complete(frame.payload) {
                                        Ok(cc) => cc,
                                        Err(err) => {
                                            stop = TxDrainStop::Broken(Error::protocol(err));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                    };
                                    if cc.static_tag.is_none() && cc.tag.invalidates_statements() {
                                        conn.registry.clear_all();
                                    }
                                    if member_cursor == 0 {
                                        begin_ok = cc.raw == "BEGIN";
                                    } else if member_cursor == 1 {
                                        if matches!(
                                            cc.raw,
                                            "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION"
                                        ) {
                                            body_ended_tx = true;
                                        }
                                        if let Some(s) = cc.static_tag {
                                            static_tag = Some(s);
                                            if fallback_tag.is_some() {
                                                fallback_tag = None;
                                            }
                                        } else {
                                            static_tag = None;
                                            fallback_tag = Some(
                                                CommandTagText::from_static_or_str(None, cc.raw),
                                            );
                                        }
                                        rows_affected = cc.tag.rows_affected();
                                    } else {
                                        commit_outcome = Some(match cc.raw {
                                            "COMMIT" => CommitOutcome::Committed,
                                            "ROLLBACK" => CommitOutcome::RolledBack,
                                            _ => CommitOutcome::Other,
                                        });
                                    }
                                }
                            }
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            member_cursor = member_cursor.saturating_add(1);
                            controls = 0;
                        }
                        (b'Z', Some((PipelinePhase::Ready | PipelinePhase::Inactive, _))) => {
                            let status = match parse_ready_for_query(frame.payload) {
                                Ok(s) => s,
                                Err(err) => {
                                    stop = TxDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if first_db_error.is_none() && member_cursor != 3 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "ReadyForQuery arrived before transaction completed",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            phase_opt = Some((PipelinePhase::Inactive, 0));
                            remaining_boundaries = remaining_boundaries.saturating_sub(1);
                            core_guard.observe_ready(status);
                            controls = 0;
                            if remaining_boundaries == 0 {
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        _ => {
                            if let Some((phase, n)) = phase_opt {
                                core_guard.set_group_phase(phase, n);
                            }
                            core_guard.remaining_boundaries = remaining_boundaries;
                            if !core_guard.advance_query_response(tag) {
                                stop = TxDrainStop::Broken(core_guard.unexpected_query_response());
                                return DrainAction::KeepAndStop;
                            }
                            phase_opt = core_guard.group_phase();
                            remaining_boundaries = core_guard.remaining_boundaries;
                            let was_body = member_cursor == 1 && tag == b'I';
                            let cold_stop = handle_cold_single_tx_frame(
                                &mut core_guard,
                                frame,
                                SingleTxState {
                                    member_cursor: &mut member_cursor,
                                    begin_ok: &mut begin_ok,
                                    commit_outcome: &mut commit_outcome,
                                    first_db_error: &mut first_db_error,
                                    controls: &mut controls,
                                },
                                options.limits.max_control_messages,
                            );
                            if was_body {
                                static_tag = None;
                                fallback_tag = None;
                                rows_affected = None;
                            }
                            if !matches!(cold_stop, TxDrainStop::None) {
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
            if let Some((phase, n)) = phase_opt {
                core_guard.set_group_phase(phase, n);
            }
            core_guard.remaining_boundaries = remaining_boundaries;
            let _ = DropGuard::dismiss(core_guard);
            res
        };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            conn.mark_broken();
            return Err(err);
        }
        match stop {
            TxDrainStop::None => {}
            TxDrainStop::Broken(err) => {
                conn.mark_broken();
                return Err(err);
            }
            TxDrainStop::Immediate(err) => return Err(err),
            TxDrainStop::LocalErr(primary) => {
                let err =
                    abort_pipelined_tx_local_err(conn, tx, options, 1, primary, &mut quantum).await;
                guard.disarm();
                return Err(err);
            }
        }
    }

    guard.disarm();
    let conn = &mut *guard.conn;
    flush_trailing_sends(&mut conn.transport, &mut conn.core, None).await?;
    if let Some(dbe) = first_db_error {
        return Err(finish_pipelined_tx_db_error(conn, tx, options, dbe).await);
    }
    verify_pipelined_tx_committed(conn, begin_ok, body_ended_tx, commit_outcome)?;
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

pub(super) async fn query_transaction_scalar_on<const PREVALIDATED: bool, T, V, M>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    options: QueryOptions,
) -> Result<M::Output, Error>
where
    T: WireTransport,
    V: for<'a> Decode<'a>,
    M: super::query::ScalarMode<V>,
{
    submit_single_pipelined_tx::<PREVALIDATED, true, _>(conn, tx, stmt, params, &options)?;
    let mut guard = TxCancelGuard::new(
        conn,
        scaled_tx_drain_limits(options.limits, 1),
        options.on_error,
    );
    let (col_oid, col_fmt) = (stmt.first_col_oid, stmt.first_col_format);

    let mut quantum = ExecutionQuantum::new(options.scheduling);
    let mut member_cursor = 0_usize;
    let mut controls = 0_usize;
    let mut decoded: Option<V> = None;
    let mut begin_ok = false;
    let mut body_ended_tx = false;
    let mut commit_outcome: Option<CommitOutcome> = None;
    let mut first_db_error: Option<DatabaseError> = None;

    while guard.conn.core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            let conn = &mut *guard.conn;
            yield_on_transport(&mut quantum, &mut conn.transport, &mut conn.core).await?;
        }
        let suspended = {
            let conn = &mut *guard.conn;
            conn.transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| conn.core.mark_broken())?
        };
        quantum.refill_if(suspended);

        let conn = &mut *guard.conn;
        let init_coop_bytes = quantum.remaining_bytes();
        if conn.core.group_phase() == Some((PipelinePhase::Bind, 3))
            && conn.core.remaining_boundaries == 1
            && member_cursor == 0
            && decoded.is_none()
            && first_db_error.is_none()
            && options.limits.max_control_messages >= 2
        {
            let mut fused_done = false;
            let mut codec_local_err: Option<(Error, usize)> = None;
            let fast_res =
                conn.transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let max_frame_payload = max_frame_len.saturating_sub(5);
                        let max_row_payload = max_frame_payload.min(options.limits.max_row_bytes);
                        if options.limits.max_rows >= 1
                            && let Some((d_payload, c_payload, consumed)) =
                                match_fused_single_tx_one_row(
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
                            let mut ended = false;
                            if !matches!(
                                c_payload,
                                b"SELECT 1\0" | b"UPDATE 1\0" | b"INSERT 0 1\0" | b"DELETE 1\0"
                            ) {
                                let Ok(cc) = parse_command_complete(c_payload) else {
                                    return (0, false);
                                };
                                invalidates =
                                    cc.static_tag.is_none() && cc.tag.invalidates_statements();
                                ended =
                                    matches!(cc.raw, "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION");
                            }
                            let raw = RawValue {
                                oid: col_oid,
                                format: col_fmt,
                                bytes: raw_bytes,
                            };
                            return match V::decode(raw) {
                                Ok(val) => {
                                    if invalidates {
                                        conn.registry.clear_all();
                                    }
                                    if ended {
                                        body_ended_tx = true;
                                    }
                                    decoded = Some(val);
                                    begin_ok = true;
                                    commit_outcome = Some(CommitOutcome::Committed);
                                    member_cursor = 3;
                                    conn.core.set_group_phase(PipelinePhase::Inactive, 0);
                                    conn.core.remaining_boundaries = 0;
                                    conn.core.observe_ready(TransactionStatus::Idle);
                                    #[cfg(feature = "diagnostics")]
                                    crate::diagnostics::frames(8);
                                    fused_done = true;
                                    (consumed, true)
                                }
                                Err(codec_err) => {
                                    let prefix_len = 26 + d_payload.len();
                                    begin_ok = true;
                                    member_cursor = 1;
                                    controls = 1;
                                    conn.core.set_group_phase(PipelinePhase::Execute, 2);
                                    #[cfg(feature = "diagnostics")]
                                    crate::diagnostics::frames(4);
                                    codec_local_err = Some((Error::from(codec_err), prefix_len));
                                    (prefix_len, true)
                                }
                            };
                        }
                        let Some((c_payload, consumed)) =
                            match_fused_single_tx_exec(unread, max_frame_payload)
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        let mut invalidates = false;
                        let mut ended = false;
                        if c_payload != b"SELECT 0\0" {
                            let Ok(cc) = parse_command_complete(c_payload) else {
                                return (0, false);
                            };
                            invalidates =
                                cc.static_tag.is_none() && cc.tag.invalidates_statements();
                            ended = matches!(cc.raw, "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION");
                        }
                        if invalidates {
                            conn.registry.clear_all();
                        }
                        if ended {
                            body_ended_tx = true;
                        }
                        begin_ok = true;
                        commit_outcome = Some(CommitOutcome::Committed);
                        member_cursor = 3;
                        conn.core.set_group_phase(PipelinePhase::Inactive, 0);
                        conn.core.remaining_boundaries = 0;
                        conn.core.observe_ready(TransactionStatus::Idle);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(7);
                        fused_done = true;
                        (consumed, true)
                    });
            if let Err(err) = fast_res {
                conn.mark_broken();
                return Err(err);
            }
            if let Some((primary, prefix_len)) = codec_local_err {
                quantum.spend_bytes(prefix_len);
                let err =
                    abort_pipelined_tx_local_err(conn, tx, options, 1, primary, &mut quantum).await;
                guard.disarm();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        let mut stop = TxDrainStop::None;
        let mut phase_opt = conn.core.group_phase();
        let mut remaining_boundaries = conn.core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res = {
            let mut core_guard = DropGuard::new(&mut conn.core, ProtocolCore::mark_broken);
            let res = conn
                .transport
                .as_transport_mut()
                .drain_buffered_frames(|frame| {
                    let tag = frame.tag;
                    let quantum_exhausted =
                        spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                    match (tag, phase_opt) {
                        (b'2', Some((PipelinePhase::Bind, n))) => {
                            phase_opt = Some((PipelinePhase::Execute, n));
                            if !frame.payload.is_empty() {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::TrailingBytes("BindComplete"),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        (b'D', Some((PipelinePhase::Execute | PipelinePhase::Inactive, _))) => {
                            if member_cursor != 1 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "unexpected DataRow in BEGIN or COMMIT stage",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            let raw_bytes = match parse_scalar_data_row(frame.payload) {
                                Ok(v) => v,
                                Err(err) => {
                                    stop = TxDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if options.limits.max_rows == 0 {
                                stop = TxDrainStop::LocalErr(Error::Limit(
                                    "transaction statement exceeded max_rows",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if decoded.is_some() {
                                stop = TxDrainStop::LocalErr(Error::InvalidInput(
                                    "expected at most one row, received more",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if frame.payload.len() > options.limits.max_row_bytes {
                                stop = TxDrainStop::LocalErr(Error::Limit(
                                    "transaction statement exceeded max_row_bytes",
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
                                    stop = TxDrainStop::LocalErr(Error::from(codec_err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                        }
                        (b'C', Some((PipelinePhase::Execute, n))) if n >= 1 => {
                            phase_opt = if n > 1 {
                                Some((PipelinePhase::Bind, n - 1))
                            } else {
                                Some((PipelinePhase::Ready, 0))
                            };
                            if member_cursor >= 3 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "extra CommandComplete in pipelined transaction",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            match (member_cursor, frame.payload) {
                                (0, b"BEGIN\0") => begin_ok = true,
                                (1, b"SELECT 1\0" | b"SELECT 0\0") => {}
                                (2, b"COMMIT\0") => {
                                    commit_outcome = Some(CommitOutcome::Committed);
                                }
                                _ => {
                                    let cc = match parse_command_complete(frame.payload) {
                                        Ok(cc) => cc,
                                        Err(err) => {
                                            stop = TxDrainStop::Broken(Error::protocol(err));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                    };
                                    if cc.static_tag.is_none() && cc.tag.invalidates_statements() {
                                        conn.registry.clear_all();
                                    }
                                    if member_cursor == 0 {
                                        begin_ok = cc.raw == "BEGIN";
                                    } else if member_cursor == 1 {
                                        if matches!(
                                            cc.raw,
                                            "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION"
                                        ) {
                                            body_ended_tx = true;
                                        }
                                    } else {
                                        commit_outcome = Some(match cc.raw {
                                            "COMMIT" => CommitOutcome::Committed,
                                            "ROLLBACK" => CommitOutcome::RolledBack,
                                            _ => CommitOutcome::Other,
                                        });
                                    }
                                }
                            }
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            member_cursor = member_cursor.saturating_add(1);
                            controls = 0;
                        }
                        (b'Z', Some((PipelinePhase::Ready | PipelinePhase::Inactive, _))) => {
                            let status = match parse_ready_for_query(frame.payload) {
                                Ok(s) => s,
                                Err(err) => {
                                    stop = TxDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if first_db_error.is_none() && member_cursor != 3 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "ReadyForQuery arrived before transaction completed",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            phase_opt = Some((PipelinePhase::Inactive, 0));
                            remaining_boundaries = remaining_boundaries.saturating_sub(1);
                            core_guard.observe_ready(status);
                            controls = 0;
                            if remaining_boundaries == 0 {
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        _ => {
                            if let Some((phase, n)) = phase_opt {
                                core_guard.set_group_phase(phase, n);
                            }
                            core_guard.remaining_boundaries = remaining_boundaries;
                            if !core_guard.advance_query_response(tag) {
                                stop = TxDrainStop::Broken(core_guard.unexpected_query_response());
                                return DrainAction::KeepAndStop;
                            }
                            phase_opt = core_guard.group_phase();
                            remaining_boundaries = core_guard.remaining_boundaries;
                            let cold_stop = handle_cold_single_tx_frame(
                                &mut core_guard,
                                frame,
                                SingleTxState {
                                    member_cursor: &mut member_cursor,
                                    begin_ok: &mut begin_ok,
                                    commit_outcome: &mut commit_outcome,
                                    first_db_error: &mut first_db_error,
                                    controls: &mut controls,
                                },
                                options.limits.max_control_messages,
                            );
                            if !matches!(cold_stop, TxDrainStop::None) {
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
            if let Some((phase, n)) = phase_opt {
                core_guard.set_group_phase(phase, n);
            }
            core_guard.remaining_boundaries = remaining_boundaries;
            let _ = DropGuard::dismiss(core_guard);
            res
        };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            conn.mark_broken();
            return Err(err);
        }
        match stop {
            TxDrainStop::None => {}
            TxDrainStop::Broken(err) => {
                conn.mark_broken();
                return Err(err);
            }
            TxDrainStop::Immediate(err) => return Err(err),
            TxDrainStop::LocalErr(primary) => {
                let err =
                    abort_pipelined_tx_local_err(conn, tx, options, 1, primary, &mut quantum).await;
                guard.disarm();
                return Err(err);
            }
        }
    }

    guard.disarm();
    let conn = &mut *guard.conn;
    flush_trailing_sends(&mut conn.transport, &mut conn.core, None).await?;
    if let Some(dbe) = first_db_error {
        return Err(finish_pipelined_tx_db_error(conn, tx, options, dbe).await);
    }
    verify_pipelined_tx_committed(conn, begin_ok, body_ended_tx, commit_outcome)?;
    M::finalize(decoded)
}

pub(super) async fn query_transaction_for_each_on<const PREVALIDATED: bool, T, F>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    options: QueryOptions,
    mut visitor: F,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    F: FnMut(RowView<'_>) -> Result<(), Error>,
{
    submit_single_pipelined_tx::<PREVALIDATED, false, _>(conn, tx, stmt, params, &options)?;
    let mut guard = TxCancelGuard::new(
        conn,
        scaled_tx_drain_limits(options.limits, 1),
        options.on_error,
    );
    let layout = stmt.layout();
    let has_rows = stmt.has_rows();
    let expected_cols = stmt.col_count();
    let is_single_col = expected_cols == 1;

    let mut quantum = ExecutionQuantum::new(options.scheduling);
    let mut member_cursor = 0_usize;
    let mut rows_returned = 0_usize;
    let mut row_bytes = 0_usize;
    let mut controls = 0_usize;
    let mut static_tag: Option<&'static str> = None;
    let mut fallback_tag: Option<CommandTagText> = None;
    let mut rows_affected: Option<u64> = None;
    let mut begin_ok = false;
    let mut body_ended_tx = false;
    let mut commit_outcome: Option<CommitOutcome> = None;
    let mut first_db_error: Option<DatabaseError> = None;

    while guard.conn.core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            let conn = &mut *guard.conn;
            yield_on_transport(&mut quantum, &mut conn.transport, &mut conn.core).await?;
        }
        let suspended = {
            let conn = &mut *guard.conn;
            conn.transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| conn.core.mark_broken())?
        };
        quantum.refill_if(suspended);

        let conn = &mut *guard.conn;
        let init_coop_bytes = quantum.remaining_bytes();
        if has_rows
            && conn.core.group_phase() == Some((PipelinePhase::Bind, 3))
            && conn.core.remaining_boundaries == 1
            && member_cursor == 0
            && rows_returned == 0
            && first_db_error.is_none()
            && options.limits.max_rows >= 1
            && options.limits.max_control_messages >= 2
        {
            let mut fused_done = false;
            let mut visitor_err: Option<(Error, usize)> = None;
            let mut core_guard = DropGuard::new(&mut conn.core, ProtocolCore::mark_broken);
            let fast_res =
                conn.transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let max_frame_payload = max_frame_len.saturating_sub(5);
                        let max_row_payload = max_frame_payload.min(options.limits.max_row_bytes);
                        let Some((d_payload, c_payload, consumed)) = match_fused_single_tx_one_row(
                            unread,
                            max_row_payload,
                            max_frame_payload,
                        ) else {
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
                        let (parsed_static, parsed_dynamic, parsed_affected, invalidates, ended) =
                            if c_payload == b"UPDATE 1\0" {
                                (Some("UPDATE 1"), None, Some(1), false, false)
                            } else if c_payload == b"INSERT 0 1\0" {
                                (Some("INSERT 0 1"), None, Some(1), false, false)
                            } else if c_payload == b"DELETE 1\0" {
                                (Some("DELETE 1"), None, Some(1), false, false)
                            } else if c_payload == b"SELECT 1\0" {
                                (Some("SELECT 1"), None, Some(1), false, false)
                            } else {
                                let Ok(cc) = parse_command_complete(c_payload) else {
                                    return (0, false);
                                };
                                let inv =
                                    cc.static_tag.is_none() && cc.tag.invalidates_statements();
                                let end =
                                    matches!(cc.raw, "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION");
                                let dyn_tag = if cc.static_tag.is_none() {
                                    Some(CommandTagText::from_static_or_str(None, cc.raw))
                                } else {
                                    None
                                };
                                (cc.static_tag, dyn_tag, cc.tag.rows_affected(), inv, end)
                            };
                        if let Err(err) = visitor(RowView::new(layout, data_row)) {
                            let prefix_len = 26 + d_payload.len();
                            begin_ok = true;
                            member_cursor = 1;
                            controls = 1;
                            rows_returned = 1;
                            row_bytes = d_payload.len();
                            core_guard.set_group_phase(PipelinePhase::Execute, 2);
                            #[cfg(feature = "diagnostics")]
                            crate::diagnostics::frames(4);
                            visitor_err = Some((err, prefix_len));
                            return (prefix_len, true);
                        }
                        if invalidates {
                            conn.registry.clear_all();
                        }
                        if ended {
                            body_ended_tx = true;
                        }
                        static_tag = parsed_static;
                        fallback_tag = parsed_dynamic;
                        rows_affected = parsed_affected;
                        rows_returned = 1;
                        begin_ok = true;
                        commit_outcome = Some(CommitOutcome::Committed);
                        member_cursor = 3;
                        core_guard.set_group_phase(PipelinePhase::Inactive, 0);
                        core_guard.remaining_boundaries = 0;
                        core_guard.observe_ready(TransactionStatus::Idle);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(8);
                        fused_done = true;
                        (consumed, true)
                    });
            let _ = DropGuard::dismiss(core_guard);
            if let Err(err) = fast_res {
                conn.mark_broken();
                return Err(err);
            }
            if let Some((primary, prefix_len)) = visitor_err {
                quantum.spend_bytes(prefix_len);
                let err =
                    abort_pipelined_tx_local_err(conn, tx, options, 1, primary, &mut quantum).await;
                guard.disarm();
                return Err(err);
            }
            if fused_done {
                break;
            }
        }

        let mut stop = TxDrainStop::None;
        let mut phase_opt = conn.core.group_phase();
        let mut remaining_boundaries = conn.core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res = {
            let mut core_guard = DropGuard::new(&mut conn.core, ProtocolCore::mark_broken);
            let res = conn
                .transport
                .as_transport_mut()
                .drain_buffered_frames(|frame| {
                    let tag = frame.tag;
                    let quantum_exhausted =
                        spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                    match (tag, phase_opt) {
                        (b'2', Some((PipelinePhase::Bind, n))) => {
                            phase_opt = Some((PipelinePhase::Execute, n));
                            if !frame.payload.is_empty() {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::TrailingBytes("BindComplete"),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        (b'D', Some((PipelinePhase::Execute | PipelinePhase::Inactive, _))) => {
                            if member_cursor != 1 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "unexpected DataRow in BEGIN or COMMIT stage",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if !has_rows {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "transaction DataRow on NoData statement",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            let parsed_row = if is_single_col {
                                parse_single_column_data_row(frame.payload)
                            } else {
                                parse_data_row(frame.payload).and_then(|r| {
                                    if r.len() == expected_cols {
                                        Ok(r)
                                    } else {
                                        Err(ProtocolError::InvalidField(
                                            "transaction DataRow column count mismatch",
                                        ))
                                    }
                                })
                            };
                            let data_row = match parsed_row {
                                Ok(r) => r,
                                Err(err) => {
                                    stop = TxDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            rows_returned = rows_returned.saturating_add(1);
                            row_bytes = row_bytes.saturating_add(frame.payload.len());
                            if rows_returned > options.limits.max_rows {
                                stop = TxDrainStop::LocalErr(Error::Limit(
                                    "transaction statement exceeded max_rows",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if row_bytes > options.limits.max_row_bytes {
                                stop = TxDrainStop::LocalErr(Error::Limit(
                                    "transaction statement exceeded max_row_bytes",
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            if let Err(err) = visitor(RowView::new(layout, data_row)) {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        (b'C', Some((PipelinePhase::Execute, n))) if n >= 1 => {
                            phase_opt = if n > 1 {
                                Some((PipelinePhase::Bind, n - 1))
                            } else {
                                Some((PipelinePhase::Ready, 0))
                            };
                            if member_cursor >= 3 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "extra CommandComplete in pipelined transaction",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            match (member_cursor, frame.payload) {
                                (0, b"BEGIN\0") => begin_ok = true,
                                (2, b"COMMIT\0") => {
                                    commit_outcome = Some(CommitOutcome::Committed);
                                }
                                _ => {
                                    let cc = match parse_command_complete(frame.payload) {
                                        Ok(cc) => cc,
                                        Err(err) => {
                                            stop = TxDrainStop::Broken(Error::protocol(err));
                                            return DrainAction::ConsumeAndStop;
                                        }
                                    };
                                    if cc.static_tag.is_none() && cc.tag.invalidates_statements() {
                                        conn.registry.clear_all();
                                    }
                                    if member_cursor == 0 {
                                        begin_ok = cc.raw == "BEGIN";
                                    } else if member_cursor == 1 {
                                        if matches!(
                                            cc.raw,
                                            "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION"
                                        ) {
                                            body_ended_tx = true;
                                        }
                                        if let Some(s) = cc.static_tag {
                                            static_tag = Some(s);
                                            if fallback_tag.is_some() {
                                                fallback_tag = None;
                                            }
                                        } else {
                                            static_tag = None;
                                            fallback_tag = Some(
                                                CommandTagText::from_static_or_str(None, cc.raw),
                                            );
                                        }
                                        rows_affected = cc.tag.rows_affected();
                                    } else {
                                        commit_outcome = Some(match cc.raw {
                                            "COMMIT" => CommitOutcome::Committed,
                                            "ROLLBACK" => CommitOutcome::RolledBack,
                                            _ => CommitOutcome::Other,
                                        });
                                    }
                                }
                            }
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            member_cursor = member_cursor.saturating_add(1);
                            controls = 0;
                        }
                        (b'Z', Some((PipelinePhase::Ready | PipelinePhase::Inactive, _))) => {
                            let status = match parse_ready_for_query(frame.payload) {
                                Ok(s) => s,
                                Err(err) => {
                                    stop = TxDrainStop::Broken(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                            };
                            if first_db_error.is_none() && member_cursor != 3 {
                                stop = TxDrainStop::Broken(Error::protocol(
                                    ProtocolError::InvalidField(
                                        "ReadyForQuery arrived before transaction completed",
                                    ),
                                ));
                                return DrainAction::ConsumeAndStop;
                            }
                            phase_opt = Some((PipelinePhase::Inactive, 0));
                            remaining_boundaries = remaining_boundaries.saturating_sub(1);
                            core_guard.observe_ready(status);
                            controls = 0;
                            if remaining_boundaries == 0 {
                                return DrainAction::ConsumeAndStop;
                            }
                        }
                        _ => {
                            if let Some((phase, n)) = phase_opt {
                                core_guard.set_group_phase(phase, n);
                            }
                            core_guard.remaining_boundaries = remaining_boundaries;
                            if !core_guard.advance_query_response(tag) {
                                stop = TxDrainStop::Broken(core_guard.unexpected_query_response());
                                return DrainAction::KeepAndStop;
                            }
                            phase_opt = core_guard.group_phase();
                            remaining_boundaries = core_guard.remaining_boundaries;
                            let was_body = member_cursor == 1 && tag == b'I';
                            let cold_stop = handle_cold_single_tx_frame(
                                &mut core_guard,
                                frame,
                                SingleTxState {
                                    member_cursor: &mut member_cursor,
                                    begin_ok: &mut begin_ok,
                                    commit_outcome: &mut commit_outcome,
                                    first_db_error: &mut first_db_error,
                                    controls: &mut controls,
                                },
                                options.limits.max_control_messages,
                            );
                            if was_body {
                                static_tag = None;
                                fallback_tag = None;
                                rows_affected = None;
                            }
                            if !matches!(cold_stop, TxDrainStop::None) {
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
            if let Some((phase, n)) = phase_opt {
                core_guard.set_group_phase(phase, n);
            }
            core_guard.remaining_boundaries = remaining_boundaries;
            let _ = DropGuard::dismiss(core_guard);
            res
        };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            conn.mark_broken();
            return Err(err);
        }
        match stop {
            TxDrainStop::None => {}
            TxDrainStop::Broken(err) => {
                conn.mark_broken();
                return Err(err);
            }
            TxDrainStop::Immediate(err) => return Err(err),
            TxDrainStop::LocalErr(primary) => {
                let err =
                    abort_pipelined_tx_local_err(conn, tx, options, 1, primary, &mut quantum).await;
                guard.disarm();
                return Err(err);
            }
        }
    }

    guard.disarm();
    let conn = &mut *guard.conn;
    flush_trailing_sends(&mut conn.transport, &mut conn.core, None).await?;
    if let Some(dbe) = first_db_error {
        return Err(finish_pipelined_tx_db_error(conn, tx, options, dbe).await);
    }
    verify_pipelined_tx_committed(conn, begin_ok, body_ended_tx, commit_outcome)?;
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

pub(super) async fn query_transaction_collect_into_on<const PREVALIDATED: bool, T, A>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    stmt: &PreparedStatement,
    params: &[Parameter<'_>],
    options: QueryOptions,
    batch: &mut OwnedBatch<A>,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    A: Allocator,
{
    conn.transport.as_transport().check_owner()?;
    batch.clear_rows_only();
    batch.set_layout_if_changed(stmt.layout());
    let mut batch_guard = DropGuard::new(batch, OwnedBatch::clear_for_reuse);
    let completion = query_transaction_for_each_on::<PREVALIDATED, _, _>(
        conn,
        tx,
        stmt,
        params,
        options,
        |row| batch_guard.push_row_view(row),
    )
    .await?;
    let _ = DropGuard::dismiss(batch_guard);
    Ok(completion)
}

pub(super) async fn pipeline_transaction_collect_into_on<
    const PREVALIDATED: bool,
    T: WireTransport,
>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    requests: &[PipelineRequest<'_>],
    options: QueryOptions,
    max_result_bytes_per_member: usize,
    out: &mut Vec<(OwnedBatch, QueryCompletion)>,
) -> Result<(), Error> {
    conn.transport.as_transport().check_owner()?;
    if requests.len() > out.len()
        && let Err(err) = out.try_reserve(requests.len() - out.len())
    {
        out.clear();
        return Err(Error::Allocation(err));
    }
    let mut out_guard = DropGuard::new(out, Vec::clear);
    drop(
        run_pipelined_transaction::<PREVALIDATED, _, _>(
            conn,
            tx,
            requests,
            options,
            max_result_bytes_per_member,
            Some(&mut *out_guard),
            |_| Ok(()),
        )
        .await?,
    );
    let out = DropGuard::dismiss(out_guard);
    out.truncate(requests.len());
    Ok(())
}

pub(super) async fn pipeline_transaction_collect_on<const PREVALIDATED: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    requests: &[PipelineRequest<'_>],
    options: QueryOptions,
    max_result_bytes_per_member: usize,
) -> Result<Vec<(OwnedBatch, QueryCompletion)>, Error> {
    let mut out = Vec::new();
    pipeline_transaction_collect_into_on::<PREVALIDATED, _>(
        conn,
        tx,
        requests,
        options,
        max_result_bytes_per_member,
        &mut out,
    )
    .await?;
    Ok(out)
}

#[inline(always)]
fn body_member_meta<'a>(
    requests: &[PipelineRequest<'a>],
    member_cursor: usize,
) -> Option<(bool, &'a RowLayout, bool)> {
    let idx = member_cursor.checked_sub(1)?;
    let stmt = requests.get(idx)?.statement;
    Some((stmt.has_rows(), stmt.layout(), stmt.col_count() == 1))
}

async fn run_pipelined_transaction<const PREVALIDATED: bool, T, F>(
    conn: &mut Connection<T>,
    tx: &PreparedTransaction,
    requests: &[PipelineRequest<'_>],
    options: QueryOptions,
    max_result_bytes_per_member: usize,
    mut collect_out: Option<&mut Vec<(OwnedBatch, QueryCompletion)>>,
    mut row_visitor: F,
) -> Result<QueryCompletion, Error>
where
    T: WireTransport,
    F: FnMut(RowView<'_>) -> Result<(), Error>,
{
    conn.transport.as_transport().check_owner()?;
    {
        let tr = conn.transport.as_transport_mut();
        if conn.core.broken || conn.core.discard_only || tr.is_broken() {
            return Err(Error::Broken);
        }
        if conn.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        if conn.core.tx_status != TransactionStatus::Idle {
            return Err(Error::InvalidInput(
                "cannot execute pipelined transaction while already inside a transaction block",
            ));
        }
        if !PREVALIDATED {
            options.validate()?;
        }
        conn.core.sync_statements(&mut conn.registry);
        conn.registry.check_owner(&tx.begin)?;
        conn.registry.check_owner(&tx.commit)?;
        conn.registry.check_owner(&tx.rollback)?;
        for req in requests {
            conn.registry.check_owner(req.statement)?;
            req.statement
                .check_column_limit(options.limits.max_columns)?;
        }

        let raw_max = tr.max_request_len();
        tr.discard_staged();
        let enc_res = {
            let (stage, read_offset) = tr.stage_with_read_offset();
            let max_req = read_offset.saturating_add(raw_max);
            (|| -> Result<(), Error> {
                tx.begin.validate_and_encode(stage, &[], false, max_req)?;
                for req in requests {
                    req.statement
                        .validate_and_encode(stage, req.params, false, max_req)?;
                }
                tx.commit.validate_and_encode(stage, &[], true, max_req)?;
                Ok(())
            })()
        }
        .and_then(|()| tr.commit_staged().map(|_| ()));
        if let Err(err) = enc_res {
            tr.discard_staged();
            return Err(err);
        }
        tr.clear_optimistic_recv();
        conn.core.published_transaction_pipeline(requests.len());
    }

    let total_members = requests.len().saturating_add(2);
    let mut guard = TxCancelGuard::new(
        conn,
        scaled_tx_drain_limits(options.limits, requests.len()),
        options.on_error,
    );

    let mut quantum = ExecutionQuantum::new(options.scheduling);
    let mut member_cursor = 0_usize;
    let mut out_written = 0_usize;
    let commit_idx = requests.len().saturating_add(1);
    let mut active_rows_returned = 0_usize;
    let mut active_row_bytes = 0_usize;
    let mut controls = 0_usize;
    let mut active_batch: Option<OwnedBatch> = None;
    let mut single_completion = QueryCompletion {
        tag: None,
        rows_affected: None,
        rows_returned: 0,
    };
    let mut begin_ok = false;
    let mut body_ended_tx = false;
    let mut commit_outcome: Option<CommitOutcome> = None;
    let mut first_db_error: Option<DatabaseError> = None;
    let mut active_body_stmt: Option<(bool, &RowLayout, bool)> = None;

    while guard.conn.core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            let conn = &mut *guard.conn;
            yield_on_transport(&mut quantum, &mut conn.transport, &mut conn.core).await?;
        }
        let suspended = {
            let conn = &mut *guard.conn;
            conn.transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| conn.core.mark_broken())?
        };
        quantum.refill_if(suspended);

        let conn = &mut *guard.conn;
        let init_coop_bytes = quantum.remaining_bytes();
        if requests.len() <= 16
            && collect_out.is_some()
            && conn.core.group_phase() == Some((PipelinePhase::Bind, total_members))
            && conn.core.remaining_boundaries == 1
            && member_cursor == 0
            && first_db_error.is_none()
            && options.limits.max_control_messages >= 2
        {
            #[derive(Clone, Copy)]
            struct FusedTxItem<'a> {
                fields_bytes: Option<&'a [u8]>,
                c_payload: &'a [u8],
            }

            let mut fused_done = false;
            let fast_res =
                conn.transport
                    .as_transport_mut()
                    .drain_unread_prefix(|unread, max_frame_len| {
                        let max_frame_payload = max_frame_len.saturating_sub(5);
                        let max_row_payload = max_frame_payload.min(options.limits.max_row_bytes);
                        let Some(mut cursor) =
                            unread.strip_prefix(b"2\0\0\0\x04C\0\0\0\x0aBEGIN\0")
                        else {
                            return (0, false);
                        };
                        let mut total_consumed = 16_usize;
                        #[cfg(feature = "diagnostics")]
                        let mut total_frames = 5_usize;
                        let mut items = [FusedTxItem {
                            fields_bytes: None,
                            c_payload: &[],
                        }; 16];
                        for (idx, req) in requests.iter().enumerate() {
                            let Some(slot) = items.get_mut(idx) else {
                                return (0, false);
                            };
                            if let Some((c_payload, step_len)) =
                                match_fused_exec_group_member(cursor, max_frame_payload)
                            {
                                *slot = FusedTxItem {
                                    fields_bytes: None,
                                    c_payload,
                                };
                                total_consumed += step_len;
                                #[cfg(feature = "diagnostics")]
                                {
                                    total_frames += 2;
                                }
                                cursor = cursor.get(step_len..).unwrap_or_default();
                            } else if req.statement.has_rows()
                                && options.limits.max_rows >= 1
                                && let Some((d_payload, c_payload, step_len)) =
                                    match_fused_one_row_group_member(
                                        cursor,
                                        max_row_payload,
                                        max_frame_payload,
                                    )
                            {
                                let expected_cols = req.statement.col_count();
                                let data_row = if expected_cols == 1 {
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
                                if data_row.fields_bytes().len() > max_result_bytes_per_member {
                                    return (0, false);
                                }
                                *slot = FusedTxItem {
                                    fields_bytes: Some(data_row.fields_bytes()),
                                    c_payload,
                                };
                                total_consumed += step_len;
                                #[cfg(feature = "diagnostics")]
                                {
                                    total_frames += 3;
                                }
                                cursor = cursor.get(step_len..).unwrap_or_default();
                            } else {
                                return (0, false);
                            }
                        }
                        if !cursor.starts_with(b"2\0\0\0\x04C\0\0\0\x0bCOMMIT\0Z\0\0\0\x05I") {
                            return (0, false);
                        }
                        total_consumed += 23;
                        if total_consumed > init_coop_bytes {
                            return (0, false);
                        }

                        // 先完成全部标签解析校验，确保中途绝无半提交副作用。
                        let mut parsed_tags: [(Option<CommandTagText>, Option<u64>, bool, bool);
                            16] = [const { (None, None, false, false) }; 16];
                        for (idx, item) in items.iter().take(requests.len()).enumerate() {
                            let Some(dst) = parsed_tags.get_mut(idx) else {
                                return (0, false);
                            };
                            *dst = match item.c_payload {
                                b"UPDATE 1\0" => (
                                    Some(CommandTagText::from_static("UPDATE 1")),
                                    Some(1),
                                    false,
                                    false,
                                ),
                                b"INSERT 0 1\0" => (
                                    Some(CommandTagText::from_static("INSERT 0 1")),
                                    Some(1),
                                    false,
                                    false,
                                ),
                                b"DELETE 1\0" => (
                                    Some(CommandTagText::from_static("DELETE 1")),
                                    Some(1),
                                    false,
                                    false,
                                ),
                                b"SELECT 1\0" => (
                                    Some(CommandTagText::from_static("SELECT 1")),
                                    Some(1),
                                    false,
                                    false,
                                ),
                                b"SELECT 0\0" => (
                                    Some(CommandTagText::from_static("SELECT 0")),
                                    Some(0),
                                    false,
                                    false,
                                ),
                                b"UPDATE 0\0" => (
                                    Some(CommandTagText::from_static("UPDATE 0")),
                                    Some(0),
                                    false,
                                    false,
                                ),
                                b"INSERT 0 0\0" => (
                                    Some(CommandTagText::from_static("INSERT 0 0")),
                                    Some(0),
                                    false,
                                    false,
                                ),
                                b"DELETE 0\0" => (
                                    Some(CommandTagText::from_static("DELETE 0")),
                                    Some(0),
                                    false,
                                    false,
                                ),
                                other => {
                                    let Ok(cc) = parse_command_complete(other) else {
                                        return (0, false);
                                    };
                                    let inv =
                                        cc.static_tag.is_none() && cc.tag.invalidates_statements();
                                    let ended = matches!(
                                        cc.raw,
                                        "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION"
                                    );
                                    (
                                        Some(CommandTagText::from_static_or_str(
                                            cc.static_tag,
                                            cc.raw,
                                        )),
                                        cc.tag.rows_affected(),
                                        inv,
                                        ended,
                                    )
                                }
                            };
                        }

                        let Some(out) = collect_out.as_deref_mut() else {
                            return (0, false);
                        };
                        // 若需要写入 1 行载荷但首次分配失败则安全回退慢路径（先预留全部槽位容量）。
                        if out.len() < requests.len()
                            && out.try_reserve(requests.len() - out.len()).is_err()
                        {
                            return (0, false);
                        }
                        let mut any_invalidated = false;
                        let mut any_ended_tx = false;
                        for (idx, req) in requests.iter().enumerate() {
                            let Some(item) = items.get(idx) else {
                                return (0, false);
                            };
                            let Some(tag_slot) = parsed_tags.get_mut(idx) else {
                                return (0, false);
                            };
                            let (tag, rows_affected, inv, ended) = std::mem::take(tag_slot);
                            any_invalidated |= inv;
                            any_ended_tx |= ended;
                            let rows_returned = usize::from(item.fields_bytes.is_some());
                            let comp = QueryCompletion {
                                tag,
                                rows_affected,
                                rows_returned,
                            };
                            if let Some((existing_batch, existing_comp)) = out.get_mut(idx) {
                                if existing_batch
                                    .reconfigure_for_reuse(max_result_bytes_per_member)
                                    .is_err()
                                {
                                    return (0, false);
                                }
                                existing_batch.set_layout_if_changed(req.statement.layout());
                                if let Some(fb) = item.fields_bytes
                                    && existing_batch.push_validated_fields(fb).is_err()
                                {
                                    return (0, false);
                                }
                                *existing_comp = comp;
                            } else {
                                let mut b = OwnedBatch::new(
                                    max_result_bytes_per_member,
                                    AllocationPolicy::Grow,
                                );
                                b.set_layout_if_changed(req.statement.layout());
                                if let Some(fb) = item.fields_bytes
                                    && b.push_validated_fields(fb).is_err()
                                {
                                    return (0, false);
                                }
                                out.push((b, comp));
                            }
                        }
                        if any_invalidated {
                            conn.registry.clear_all();
                        }
                        if any_ended_tx {
                            body_ended_tx = true;
                        }
                        out_written = requests.len();
                        begin_ok = true;
                        commit_outcome = Some(CommitOutcome::Committed);
                        member_cursor = total_members;
                        conn.core.set_group_phase(PipelinePhase::Inactive, 0);
                        conn.core.remaining_boundaries = 0;
                        conn.core.observe_ready(TransactionStatus::Idle);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(total_frames);
                        fused_done = true;
                        (total_consumed, true)
                    });
            if let Err(err) = fast_res {
                conn.mark_broken();
                return Err(err);
            }
            if fused_done {
                let _ = out_written;
                break;
            }
        }

        let mut stop = TxDrainStop::None;
        let mut phase_opt = conn.core.group_phase();
        let mut remaining_boundaries = conn.core.remaining_boundaries;
        let mut coop_bytes = quantum.remaining_bytes();
        let drain_res = {
            let mut core_guard = DropGuard::new(&mut conn.core, ProtocolCore::mark_broken);
            let res = conn.transport.as_transport_mut().drain_buffered_frames(|frame| {
                let tag = frame.tag;
                let quantum_exhausted =
                    spend_buffered_frame(&mut coop_bytes, frame.payload.len());

                match (tag, phase_opt) {
                    (b'2', Some((PipelinePhase::Bind, n))) => {
                        phase_opt = Some((PipelinePhase::Execute, n));
                        if !frame.payload.is_empty() {
                            stop = TxDrainStop::Broken(Error::protocol(
                                ProtocolError::TrailingBytes("BindComplete"),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Some(err) =
                            charge_control(options.limits.max_control_messages, &mut controls)
                        {
                            stop = TxDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'D', Some((PipelinePhase::Execute | PipelinePhase::Inactive, _))) => {
                        let Some((has_rows, layout, is_single_col)) = active_body_stmt else {
                            stop = TxDrainStop::Broken(Error::protocol(
                                ProtocolError::InvalidField(
                                    "unexpected DataRow in BEGIN or COMMIT stage",
                                ),
                            ));
                            return DrainAction::ConsumeAndStop;
                        };
                        if !has_rows {
                            stop = TxDrainStop::Broken(Error::protocol(
                                ProtocolError::InvalidField(
                                    "transaction DataRow on NoData statement",
                                ),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        let parsed_row = if is_single_col {
                            parse_single_column_data_row(frame.payload)
                        } else {
                            parse_data_row(frame.payload).and_then(|r| {
                                if r.len() == layout.len() {
                                    Ok(r)
                                } else {
                                    Err(ProtocolError::InvalidField(
                                        "transaction DataRow column count mismatch",
                                    ))
                                }
                            })
                        };
                        let data_row = match parsed_row {
                            Ok(r) => r,
                            Err(err) => {
                                stop = TxDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        };
                        active_rows_returned = active_rows_returned.saturating_add(1);
                        active_row_bytes =
                            active_row_bytes.saturating_add(frame.payload.len());
                        if active_rows_returned > options.limits.max_rows {
                            stop = TxDrainStop::LocalErr(Error::Limit(
                                "transaction statement exceeded max_rows",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if active_row_bytes > options.limits.max_row_bytes {
                            stop = TxDrainStop::LocalErr(Error::Limit(
                                "transaction statement exceeded max_row_bytes",
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if let Some(out) = collect_out.as_deref_mut() {
                            let push_res = if let Some((existing_batch, _)) =
                                out.get_mut(out_written)
                            {
                                if active_rows_returned == 1 {
                                    if let Err(err) = existing_batch
                                        .reconfigure_for_reuse(max_result_bytes_per_member)
                                    {
                                        stop = TxDrainStop::LocalErr(err);
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    existing_batch.set_layout_if_changed(layout);
                                }
                                existing_batch.push_validated_fields(data_row.fields_bytes())
                            } else {
                                let batch = active_batch.get_or_insert_with(|| {
                                    let mut b = OwnedBatch::new(
                                        max_result_bytes_per_member,
                                        AllocationPolicy::Grow,
                                    );
                                    b.set_layout_if_changed(layout);
                                    b
                                });
                                batch.push_validated_fields(data_row.fields_bytes())
                            };
                            if let Err(err) = push_res {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                        } else if let Err(err) = row_visitor(RowView::new(layout, data_row)) {
                            stop = TxDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    (b'C' | b'I', Some((PipelinePhase::Execute, n))) if n >= 1 => {
                        phase_opt = if n > 1 {
                            Some((PipelinePhase::Bind, n - 1))
                        } else {
                            Some((PipelinePhase::Ready, 0))
                        };
                        // BEGIN 与 COMMIT 完成帧直判：省去通用标签切分与未使用的 CommandTagText 构造。
                        if tag == b'C' && member_cursor == 0 && frame.payload == b"BEGIN\0" {
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            begin_ok = true;
                            member_cursor = 1;
                            active_body_stmt = body_member_meta(requests, 1);
                            active_rows_returned = 0;
                            active_row_bytes = 0;
                            controls = 0;
                            if quantum_exhausted {
                                return DrainAction::ConsumeAndStop;
                            }
                            return DrainAction::Continue;
                        }
                        if tag == b'C'
                            && member_cursor == commit_idx
                            && commit_idx < total_members
                            && frame.payload == b"COMMIT\0"
                        {
                            if let Some(err) =
                                charge_control(options.limits.max_control_messages, &mut controls)
                            {
                                stop = TxDrainStop::LocalErr(err);
                                return DrainAction::ConsumeAndStop;
                            }
                            commit_outcome = Some(CommitOutcome::Committed);
                            member_cursor = member_cursor.saturating_add(1);
                            active_body_stmt = None;
                            active_rows_returned = 0;
                            active_row_bytes = 0;
                            controls = 0;
                            if quantum_exhausted {
                                return DrainAction::ConsumeAndStop;
                            }
                            return DrainAction::Continue;
                        }
                        let (tag_text, rows_affected, raw_is_begin, ends_tx, commit_kind) =
                            if tag == b'C' {
                                let cc = match parse_command_complete(frame.payload) {
                                    Ok(cc) => cc,
                                    Err(err) => {
                                        stop = TxDrainStop::Broken(Error::protocol(err));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                };
                                if cc.static_tag.is_none() && cc.tag.invalidates_statements() {
                                    conn.registry.clear_all();
                                }
                                let is_begin = cc.raw == "BEGIN";
                                let ends_tx = matches!(
                                    cc.raw,
                                    "COMMIT" | "ROLLBACK" | "PREPARE TRANSACTION"
                                );
                                let c_kind = match cc.raw {
                                    "COMMIT" => CommitOutcome::Committed,
                                    "ROLLBACK" => CommitOutcome::RolledBack,
                                    _ => CommitOutcome::Other,
                                };
                                (
                                    Some(CommandTagText::from_static_or_str(cc.static_tag, cc.raw)),
                                    cc.tag.rows_affected(),
                                    is_begin,
                                    ends_tx,
                                    c_kind,
                                )
                            } else {
                                if !frame.payload.is_empty() {
                                    stop = TxDrainStop::Broken(Error::protocol(
                                        ProtocolError::TrailingBytes("EmptyQueryResponse"),
                                    ));
                                    return DrainAction::ConsumeAndStop;
                                }
                                (None, None, false, false, CommitOutcome::Other)
                            };
                        if let Some(err) =
                            charge_control(options.limits.max_control_messages, &mut controls)
                        {
                            stop = TxDrainStop::LocalErr(err);
                            return DrainAction::ConsumeAndStop;
                        }
                        if member_cursor >= total_members {
                            stop = TxDrainStop::Broken(Error::protocol(
                                ProtocolError::InvalidField(
                                    "extra CommandComplete in pipelined transaction",
                                ),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        if member_cursor == 0 {
                            begin_ok = raw_is_begin;
                        } else if member_cursor < commit_idx {
                            if ends_tx {
                                body_ended_tx = true;
                            }
                            let comp = QueryCompletion {
                                tag: tag_text,
                                rows_affected,
                                rows_returned: active_rows_returned,
                            };
                            if let Some(out) = collect_out.as_deref_mut() {
                                if let Some((existing_batch, existing_comp)) =
                                    out.get_mut(out_written)
                                {
                                    if active_rows_returned == 0 {
                                        if let Err(err) = existing_batch
                                            .reconfigure_for_reuse(max_result_bytes_per_member)
                                        {
                                            stop = TxDrainStop::LocalErr(err);
                                            return DrainAction::ConsumeAndStop;
                                        }
                                        if let Some((_, layout, _)) = active_body_stmt {
                                            existing_batch.set_layout_if_changed(layout);
                                        } else {
                                            existing_batch.clear_layout();
                                        }
                                    }
                                    *existing_comp = comp;
                                } else {
                                    let rows = if let Some(b) = active_batch.take() {
                                        b
                                    } else {
                                        let mut b = OwnedBatch::new(
                                            max_result_bytes_per_member,
                                            AllocationPolicy::Grow,
                                        );
                                        if let Some((_, layout, _)) = active_body_stmt {
                                            b.set_layout_if_changed(layout);
                                        }
                                        b
                                    };
                                    out.push((rows, comp));
                                }
                                out_written = out_written.saturating_add(1);
                            } else {
                                single_completion = comp;
                            }
                        } else {
                            commit_outcome = Some(commit_kind);
                        }
                        member_cursor = member_cursor.saturating_add(1);
                        active_body_stmt = body_member_meta(requests, member_cursor);
                        active_rows_returned = 0;
                        active_row_bytes = 0;
                        controls = 0;
                    }
                    (b'Z', Some((PipelinePhase::Ready | PipelinePhase::Inactive, _))) => {
                        let status = match parse_ready_for_query(frame.payload) {
                            Ok(s) => s,
                            Err(err) => {
                                stop = TxDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        };
                        if first_db_error.is_none() && member_cursor != total_members {
                            stop = TxDrainStop::Broken(Error::protocol(
                                ProtocolError::InvalidField(
                                    "ReadyForQuery arrived before transaction completed",
                                ),
                            ));
                            return DrainAction::ConsumeAndStop;
                        }
                        phase_opt = if remaining_boundaries > 1 {
                            Some((PipelinePhase::Bind, 1))
                        } else {
                            Some((PipelinePhase::Inactive, 0))
                        };
                        remaining_boundaries = remaining_boundaries.saturating_sub(1);
                        core_guard.observe_ready(status);
                        active_batch = None;
                        active_body_stmt = None;
                        active_rows_returned = 0;
                        active_row_bytes = 0;
                        controls = 0;
                        if remaining_boundaries == 0 {
                            return DrainAction::ConsumeAndStop;
                        }
                    }
                    _ => {
                        if let Some((phase, n)) = phase_opt {
                            core_guard.set_group_phase(phase, n);
                        }
                        core_guard.remaining_boundaries = remaining_boundaries;
                        if !core_guard.advance_query_response(tag) {
                            stop = TxDrainStop::Broken(core_guard.unexpected_query_response());
                            return DrainAction::KeepAndStop;
                        }
                        phase_opt = core_guard.group_phase();
                        remaining_boundaries = core_guard.remaining_boundaries;
                        let msg = match parse_backend(frame) {
                            Ok(m) => m,
                            Err(err) => {
                                stop = TxDrainStop::Broken(Error::protocol(err));
                                return DrainAction::ConsumeAndStop;
                            }
                        };
                        let had_err = first_db_error.is_some();
                        match core_guard.handle_async_message(&msg) {
                            Err(err) => {
                                stop = if core_guard.broken {
                                    TxDrainStop::Broken(err)
                                } else {
                                    TxDrainStop::Immediate(err)
                                };
                                return DrainAction::ConsumeAndStop;
                            }
                            Ok(true) => {
                                if let Some(err) =
                                    charge_control(options.limits.max_control_messages, &mut controls)
                                {
                                    stop = TxDrainStop::LocalErr(err);
                                    return DrainAction::ConsumeAndStop;
                                }
                            }
                            Ok(false) => match msg {
                                BackendMessage::ErrorResponse(err) => {
                                    let dbe = DatabaseError::from_response(err);
                                    if dbe.is_fatal() {
                                        stop = TxDrainStop::Broken(Error::Database(dbe));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    if had_err {
                                        stop = TxDrainStop::Broken(Error::protocol(
                                            ProtocolError::InvalidField(
                                                "multiple ErrorResponse frames in single-Sync transaction",
                                            ),
                                        ));
                                        return DrainAction::ConsumeAndStop;
                                    }
                                    first_db_error = Some(dbe);
                                    active_batch = None;
                                    controls = 0;
                                }
                                _ => {
                                    stop = TxDrainStop::Broken(Error::protocol(
                                        ProtocolError::InvalidField(
                                            "unexpected backend message in pipelined transaction",
                                        ),
                                    ));
                                    return DrainAction::ConsumeAndStop;
                                }
                            },
                        }
                    }
                }

                if quantum_exhausted {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            });
            if let Some((phase, n)) = phase_opt {
                core_guard.set_group_phase(phase, n);
            }
            core_guard.remaining_boundaries = remaining_boundaries;
            let _ = DropGuard::dismiss(core_guard);
            res
        };
        quantum.set_remaining_bytes(coop_bytes);
        if let Err(err) = drain_res {
            conn.mark_broken();
            return Err(err);
        }
        match stop {
            TxDrainStop::None => {}
            TxDrainStop::Broken(err) => {
                conn.mark_broken();
                return Err(err);
            }
            TxDrainStop::Immediate(err) => {
                return Err(err);
            }
            TxDrainStop::LocalErr(primary) => {
                let err = abort_pipelined_tx_local_err(
                    conn,
                    tx,
                    options,
                    requests.len(),
                    primary,
                    &mut quantum,
                )
                .await;
                guard.disarm();
                return Err(err);
            }
        }
    }

    guard.disarm();
    let conn = &mut *guard.conn;
    flush_trailing_sends(&mut conn.transport, &mut conn.core, None).await?;

    if let Some(dbe) = first_db_error {
        return Err(finish_pipelined_tx_db_error(conn, tx, options, dbe).await);
    }

    verify_pipelined_tx_committed(conn, begin_ok, body_ended_tx, commit_outcome)?;
    Ok(single_completion)
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "单元测试校验保存点直接编码帧布局")]
mod tests {
    use super::*;

    #[test]
    fn savepoint_direct_wire_frame_encoding_and_limit_rollback() {
        validate_savepoint_name("Sp_1$").expect("合法标识符应通过校验");
        assert!(validate_savepoint_name("").is_err());
        assert!(validate_savepoint_name("1bad").is_err());
        assert!(validate_savepoint_name("bad\"quote").is_err());

        for (prefix, name, expected_sql) in [
            ("SAVEPOINT ", "Sp_1$", b"SAVEPOINT \"Sp_1$\"\0".as_slice()),
            (
                "RELEASE SAVEPOINT ",
                "sp",
                b"RELEASE SAVEPOINT \"sp\"\0".as_slice(),
            ),
            (
                "ROLLBACK TO SAVEPOINT ",
                "sp",
                b"ROLLBACK TO SAVEPOINT \"sp\"\0".as_slice(),
            ),
        ] {
            let mut stage = vec![0xAA, 0xBB];
            encode_savepoint_query_frame(&mut stage, prefix, name, 256)
                .expect("充足预算内应成功编码");
            let expected_len = i32::try_from(4 + expected_sql.len()).expect("测试帧长可表示");
            let mut expected = vec![0xAA, 0xBB, b'Q'];
            expected.extend_from_slice(&expected_len.to_be_bytes());
            expected.extend_from_slice(expected_sql);
            assert_eq!(stage, expected);

            // 超出 max_bytes 时必须保留原有前缀且零残留字节。
            let tight_limit = expected.len() - 1;
            let mut rollback_stage = vec![0xCC, 0xDD, 0xEE];
            let err = encode_savepoint_query_frame(&mut rollback_stage, prefix, name, tight_limit)
                .expect_err("超出上限必须拒绝编码");
            assert!(matches!(err, Error::Limit(_)));
            assert_eq!(rollback_stage, vec![0xCC, 0xDD, 0xEE]);
        }
    }
}
