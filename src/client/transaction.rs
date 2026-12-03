//! 显式生命周期数据库事务（与 [`crate::Connection`] 共享 [`crate::Executor`] 契约）。
//!
//! - 支持标准事务属性（隔离级别、读写模式、延迟检查）、保存点（`SAVEPOINT`/`RELEASE`/`ROLLBACK TO`）
//!   及 `COMMIT AND CHAIN` / `ROLLBACK AND CHAIN`。
//! - 未提交即被丢弃时不会在 `Drop` 中隐式发包，而是将连接保留于 `Recoverable` 事务态由调用方显式处置。

use std::{alloc::Allocator, io::Write as _};

#[cfg(feature = "tls-custom")]
use crate::transport::tls::TlsInfo;
use crate::{
    Error,
    client::{
        CancelHandle, Connection, Executor, Notification,
        boundary::ReuseState,
        copy::{CopyIn, CopyOut},
        pipeline::{
            PipelineControl, PipelineItemOutcome, PipelineMemberEvent, PipelineOptions,
            PipelineRequest, PipelineStage, PipelineSupply,
        },
        portal::Portal,
        query::{QueryCompletion, QueryOptions, RowStream},
        statement::{PrepareSpec, PreparedStatement, PreparedStatementStorage},
    },
    config::{
        ConnectionOptions, CopyInLimits, CopyOutLimits, QueryLimits, SocketBufferSnapshot,
        TransactionOptions,
    },
    result::{OwnedBatch, ResultFormats, RowView},
    scheduler::ExecutionScheduling,
    transport::WireTransport,
    types::{Decode, Oid, Parameter},
    wire::TransactionStatus,
};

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

fn submit_transaction_command<const CHECK_OWNER: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    sql: &str,
) -> Result<(), Error> {
    super::query::submit_simple_query_checked::<CHECK_OWNER, _>(
        &mut conn.transport,
        &mut conn.core,
        &mut conn.registry,
        sql,
        &conn.default_query.limits,
    )
}

async fn finish_transaction_command<T: WireTransport>(
    conn: &mut Connection<T>,
    expected_tag: &'static str,
    expected_status: TransactionStatus,
) -> Result<(), Error> {
    let completion = super::query::finish_simple_query_collect_into::<T, std::alloc::Global, _>(
        &mut conn.transport,
        &mut conn.core,
        &mut conn.registry,
        super::query::QueryExecOptions {
            limits: &conn.default_query.limits,
            scheduling: conn.default_query.scheduling,
            on_error: conn.default_query.on_error,
        },
        None,
    )
    .await?;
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
    Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
        "transaction command completion or status mismatch",
    )))
}

async fn transaction_command<const CHECK_OWNER: bool, T: WireTransport>(
    conn: &mut Connection<T>,
    sql: &str,
    expected_tag: &'static str,
    expected_status: TransactionStatus,
) -> Result<(), Error> {
    submit_transaction_command::<CHECK_OWNER, _>(conn, sql)?;
    finish_transaction_command(conn, expected_tag, expected_status).await
}

fn validate_savepoint_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.len() > super::MAX_IDENTIFIER_BYTES {
        return Err(Error::InvalidInput(
            "savepoint identifier must be 1..=63 bytes",
        ));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(Error::InvalidInput("empty savepoint name"));
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(Error::InvalidInput(
            "savepoint name must start with ASCII letter or underscore",
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return Err(Error::InvalidInput(
            "savepoint name contains invalid identifier characters",
        ));
    }
    Ok(())
}

fn format_savepoint_sql<'a>(
    prefix: &str,
    name: &str,
    buf: &'a mut [u8; 96],
) -> Result<&'a str, Error> {
    // 保存点按调用方提供的名字区分大小写；经校验的 ASCII 名字中没有需要转义的双引号。
    let capacity = buf.len();
    let mut remaining = buf.as_mut_slice();
    remaining.write_all(prefix.as_bytes())?;
    remaining.write_all(b"\"")?;
    remaining.write_all(name.as_bytes())?;
    remaining.write_all(b"\"")?;
    let length = capacity - remaining.len();
    let sql = buf
        .get(..length)
        .ok_or_else(|| Error::InvalidInput("savepoint SQL length overflow"))?;
    std::str::from_utf8(sql).map_err(|_| Error::InvalidInput("invalid UTF-8 in savepoint SQL"))
}

impl<'c, T: WireTransport> Transaction<'c, T> {
    pub(crate) async fn begin(
        conn: &'c mut Connection<T>,
        options: TransactionOptions,
    ) -> Result<Self, Error> {
        conn.transport.as_transport().check_owner()?;
        if conn.core.broken || conn.core.discard_only || conn.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if conn.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        if conn.transaction_status() != TransactionStatus::Idle {
            return Err(Error::InvalidInput(
                "cannot begin transaction while already inside a transaction block",
            ));
        }
        let sql = options.format_begin_sql();
        transaction_command::<false, _>(conn, sql, "BEGIN", TransactionStatus::InTransaction)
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
    pub async fn recover_to_ready(&mut self) -> Result<(), Error> {
        self.active_connection()?.recover_to_ready().await
    }

    /// 使用显式限额排空事务内残留协议响应。
    pub async fn recover_to_ready_with(&mut self, limits: QueryLimits) -> Result<(), Error> {
        self.active_connection()?
            .recover_to_ready_with(limits)
            .await
    }

    /// 创建命名保存点。名字区分大小写，支持 SQL 关键字；
    /// 长度为 1 至 63 字节，由 ASCII 字母、数字、下划线或美元符组成，且以字母或下划线开头。
    pub async fn savepoint(&mut self, name: &str) -> Result<(), Error> {
        let conn = self.active_connection()?;
        conn.transport.as_transport().check_owner()?;
        validate_savepoint_name(name)?;
        {
            let mut buf = [0_u8; 96];
            let sql = format_savepoint_sql("SAVEPOINT ", name, &mut buf)?;
            submit_transaction_command::<false, _>(conn, sql)?;
        }
        finish_transaction_command(conn, "SAVEPOINT", TransactionStatus::InTransaction).await
    }

    /// 释放命名保存点（`RELEASE SAVEPOINT <name>`）。
    pub async fn release_savepoint(&mut self, name: &str) -> Result<(), Error> {
        let conn = self.active_connection()?;
        conn.transport.as_transport().check_owner()?;
        validate_savepoint_name(name)?;
        {
            let mut buf = [0_u8; 96];
            let sql = format_savepoint_sql("RELEASE SAVEPOINT ", name, &mut buf)?;
            submit_transaction_command::<false, _>(conn, sql)?;
        }
        finish_transaction_command(conn, "RELEASE", TransactionStatus::InTransaction).await
    }

    /// 回滚到命名保存点（`ROLLBACK TO SAVEPOINT <name>`），可在 `FailedTransaction` 下恢复事务块。
    pub async fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), Error> {
        let conn = self.active_connection()?;
        conn.transport.as_transport().check_owner()?;
        validate_savepoint_name(name)?;
        {
            let mut buf = [0_u8; 96];
            let sql = format_savepoint_sql("ROLLBACK TO SAVEPOINT ", name, &mut buf)?;
            submit_transaction_command::<false, _>(conn, sql)?;
        }
        finish_transaction_command(conn, "ROLLBACK", TransactionStatus::InTransaction).await
    }

    /// 提交事务（`COMMIT`）；若事务此前已失败而被服务端实际回滚（返回 `ROLLBACK` 标签），返回错误提示提交未生效。
    pub async fn commit(mut self) -> Result<(), Error> {
        transaction_command::<true, _>(
            self.active_connection()?,
            "COMMIT",
            "COMMIT",
            TransactionStatus::Idle,
        )
        .await
    }

    /// 提交当前事务并立刻开启同属性的新事务（`COMMIT AND CHAIN`）；若原事务处于失败态被服务端回滚则返回错误。
    pub async fn commit_and_chain(&mut self) -> Result<(), Error> {
        transaction_command::<true, _>(
            self.active_connection()?,
            "COMMIT AND CHAIN",
            "COMMIT",
            TransactionStatus::InTransaction,
        )
        .await
    }

    /// 回滚事务（`ROLLBACK`）。
    pub async fn rollback(mut self) -> Result<(), Error> {
        transaction_command::<true, _>(
            self.active_connection()?,
            "ROLLBACK",
            "ROLLBACK",
            TransactionStatus::Idle,
        )
        .await
    }

    /// 回滚当前事务并立刻开启同属性的新事务（`ROLLBACK AND CHAIN`）。
    pub async fn rollback_and_chain(&mut self) -> Result<(), Error> {
        transaction_command::<true, _>(
            self.active_connection()?,
            "ROLLBACK AND CHAIN",
            "ROLLBACK",
            TransactionStatus::InTransaction,
        )
        .await
    }

    /// 在事务内使用连接默认查询选项打开零拷贝流式行读取器。
    #[inline]
    pub fn query_stream(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<RowStream<'_, T>, Error> {
        self.active_connection()?.query_stream(stmt, params)
    }

    /// 在事务内按显式 [`QueryOptions`] 打开零拷贝流式行读取器。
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
    pub async fn bind_portal(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<Portal<'_, T>, Error> {
        self.active_connection()?.bind_portal(stmt, params).await
    }

    /// 在事务内按显式 [`QueryOptions`] 绑定命名游标（[`Portal`]）。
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
    pub async fn copy_in(
        &mut self,
        sql: &str,
        limits: CopyInLimits,
    ) -> Result<CopyIn<'_, T>, Error> {
        self.active_connection()?.copy_in(sql, limits).await
    }

    /// 在事务内为单次 `COPY ... FROM STDIN` 显式指定协作调度策略。
    pub async fn copy_in_with(
        &mut self,
        sql: &str,
        limits: CopyInLimits,
        scheduling: ExecutionScheduling,
    ) -> Result<CopyIn<'_, T>, Error> {
        self.active_connection()?
            .copy_in_with(sql, limits, scheduling)
            .await
    }

    /// 在事务内启动 `COPY ... TO STDOUT`（继承连接默认 [`QueryOptions`]）。
    pub async fn copy_out(
        &mut self,
        sql: &str,
        limits: CopyOutLimits,
    ) -> Result<CopyOut<'_, T>, Error> {
        self.active_connection()?.copy_out(sql, limits).await
    }

    /// 在事务内为单次 `COPY ... TO STDOUT` 指定调度、错误处置和排空预算。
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
}

impl<T: WireTransport> Executor for Transaction<'_, T> {
    #[inline]
    fn default_query_options(&self) -> QueryOptions {
        self.conn.default_query_options()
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
    async fn prepare_batch(
        &mut self,
        specs: &[PrepareSpec<'_>],
    ) -> Result<Vec<PreparedStatement>, Error> {
        self.active_connection()?.prepare_batch(specs).await
    }

    #[inline]
    async fn close_statement(&mut self, stmt: &PreparedStatement) -> Result<(), Error> {
        self.active_connection()?.close_statement(stmt).await
    }

    #[inline]
    async fn close_statements(&mut self, stmts: &[&PreparedStatement]) -> Result<(), Error> {
        self.active_connection()?.close_statements(stmts).await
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
            .inspect_err(|_| batch.clear_for_reuse())?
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
            .inspect_err(|_| batch.clear_for_reuse())?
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
    async fn simple_collect_into_with<A: Allocator>(
        &mut self,
        sql: &str,
        options: QueryOptions,
        batch: &mut OwnedBatch<A>,
    ) -> Result<QueryCompletion, Error> {
        self.active_connection()
            .inspect_err(|_| batch.clear_for_reuse())?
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
        self.conn.reuse_state()
    }

    #[inline]
    fn transaction_status(&self) -> TransactionStatus {
        self.conn.transaction_status()
    }

    #[inline]
    fn server_info(&self) -> &crate::client::ServerInfo {
        self.conn.server_info()
    }

    #[inline]
    fn parameter_status(&self, name: &str) -> Option<&str> {
        self.conn.parameter_status(name)
    }

    #[inline]
    fn send_policy(&self) -> crate::config::SendPolicy {
        self.conn.send_policy()
    }

    #[inline]
    fn set_send_policy(&mut self, policy: crate::config::SendPolicy) -> Result<(), Error> {
        self.active_connection()?.set_send_policy(policy)
    }
}
