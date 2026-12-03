//! 数据库客户端连接（[`Connection<T>`]）与共享执行契约（[`Executor`]）。
//!
//! [`Connection<T>`] 与 [`Transaction<'_, T>`] 共同实现 [`Executor`]，
//! 业务数据访问逻辑可通过 `&mut impl Executor` 在普通连接与显式事务之间直接复用。

pub(crate) mod auth;
pub(crate) mod boundary;
pub(crate) mod cancel;
pub(crate) mod copy;
pub(crate) mod listener;
pub(crate) mod pipeline;
pub(crate) mod portal;
pub(crate) mod query;
pub(crate) mod statement;
pub(crate) mod transaction;

use std::{
    alloc::Allocator,
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

pub use auth::{ServerInfo, SessionParameters, SessionParametersIter};
pub use boundary::{Notification, ReuseState};
pub use cancel::CancelHandle;
pub use copy::{CopyColumnFormats, CopyCompletion, CopyDataBuffer, CopyIn, CopyInfo, CopyOut};
pub use listener::Listener;
#[cfg(feature = "service")]
pub(crate) use pipeline::PipelineVisitor;
pub use pipeline::{
    PipelineControl, PipelineItemOutcome, PipelineMemberEvent, PipelineOptions, PipelineRequest,
    PipelineStage, PipelineSupply, SyncMode,
};
pub use portal::{Portal, PortalFetchCompletion};
pub use query::{CommandTagText, QueryCompletion, QueryOptions, RowStream};
pub use statement::{PrepareSpec, PreparedStatement, PreparedStatementStorage};
pub use transaction::Transaction;

#[cfg(feature = "tls-custom")]
use crate::config::TlsConnectConfig;
#[cfg(unix)]
use crate::config::UnixConfig;
#[cfg(all(unix, feature = "tls-custom"))]
use crate::transport::TlsReadinessTransport;
#[cfg(unix)]
use crate::transport::{TcpReadinessTransport, UnixReadinessTransport, UnixTransport};
#[cfg(feature = "tls-custom")]
use crate::transport::{TlsTransport, tls::TlsInfo};
use crate::{
    Error,
    client::boundary::{ProtocolCore, drain_to_ready},
    client::statement::StatementRegistry,
    config::{
        ConnectionOptions, CopyInLimits, CopyOutLimits, QueryLimits, SendPolicy,
        SocketBufferSnapshot, TcpConfig, TransactionOptions,
    },
    result::{AllocationPolicy, OwnedBatch, ResultFormats, RowView},
    scheduler::{ExecutionQuantum, ExecutionScheduling},
    transport::{IoOwner, TcpTransport, WireTransport},
    types::{Decode, Oid, Parameter},
    wire::TransactionStatus,
};

/// 标准 PostgreSQL 构建保留一个终止字节，SQL 标识符最多使用 63 个字节。
const MAX_IDENTIFIER_BYTES: usize = 63;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// 完成式明文 TCP 连接别名。
pub type TcpConnection = Connection<TcpTransport>;
/// 跨平台完成式无缓冲 TLS 连接别名。
#[cfg(feature = "tls-custom")]
pub type TlsConnection = Connection<TlsTransport>;
/// Unix 乐观就绪式无缓冲 TLS 连接别名（支持 Linux、macOS 与 BSD）。
#[cfg(all(unix, feature = "tls-custom"))]
pub type TlsReadinessConnection = Connection<TlsReadinessTransport>;
/// Unix 域套接字完成式连接别名。
#[cfg(unix)]
pub type UnixConnection = Connection<UnixTransport>;
/// Unix 乐观就绪式 TCP 连接别名（支持 Linux、macOS 与 BSD）。
#[cfg(unix)]
pub type TcpReadinessConnection = Connection<TcpReadinessTransport>;
/// Unix 乐观就绪式 Unix 域套接字连接别名。
#[cfg(unix)]
pub type UnixReadinessConnection = Connection<UnixReadinessTransport>;

/// 连接与事务共享的核心数据库执行契约。
///
/// 业务函数只需编写 `async fn load_user(db: &mut impl Executor, id: i64)`，即可无缝在
/// [`Connection`] 与 [`Transaction`] 之间复用，零动态分发开销。
pub trait Executor {
    /// 读取普通查询所继承的限额、调度与错误策略，可据此覆盖单次查询。
    fn default_query_options(&self) -> QueryOptions;

    /// 以默认命名、二进制格式、服务端推断参数 OID 预备一条 SQL 语句。
    fn prepare(&mut self, sql: &str) -> impl Future<Output = Result<PreparedStatement, Error>>;

    /// 显式指定参数 OID、命名方式与结果格式预备 SQL 语句。
    fn prepare_with(
        &mut self,
        sql: &str,
        param_types: &[Oid],
        storage: PreparedStatementStorage,
        result_formats: ResultFormats,
    ) -> impl Future<Output = Result<PreparedStatement, Error>>;

    /// 批量流水线预备多条命名语句。
    fn prepare_batch(
        &mut self,
        specs: &[PrepareSpec<'_>],
    ) -> impl Future<Output = Result<Vec<PreparedStatement>, Error>>;

    /// 关闭单条预备语句（在正常态与 `FailedTransaction` 下均可调用）。
    fn close_statement(
        &mut self,
        stmt: &PreparedStatement,
    ) -> impl Future<Output = Result<(), Error>>;

    /// 批量关闭多条预备语句。
    fn close_statements(
        &mut self,
        stmts: &[&PreparedStatement],
    ) -> impl Future<Output = Result<(), Error>>;

    /// 执行预备语句并返回命令完成摘要（适合 `INSERT`/`UPDATE`/`DELETE` 等无行语句）。
    fn execute(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> impl Future<Output = Result<QueryCompletion, Error>>;

    /// 使用显式 [`QueryOptions`] 执行预备命令。
    fn execute_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>;

    /// 执行单列单行标量快路径查询；零行或多于一行返回错误。
    fn query_one<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> impl Future<Output = Result<V, Error>>;

    /// 使用显式 [`QueryOptions`] 执行单列单行标量快路径查询。
    fn query_one_with<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> impl Future<Output = Result<V, Error>>;

    /// 执行单列至多一行标量快路径查询；零行返回 `Ok(None)`，多于一行返回错误。
    fn query_opt<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> impl Future<Output = Result<Option<V>, Error>>;

    /// 使用显式 [`QueryOptions`] 执行单列至多一行标量快路径查询。
    fn query_opt_with<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> impl Future<Output = Result<Option<V>, Error>>;

    /// 零拷贝逐行回调遍历预备查询结果。
    fn query_for_each<F>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        visitor: F,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>;

    /// 使用显式 [`QueryOptions`] 零拷贝逐行遍历预备查询结果。
    fn query_for_each_with<F>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
        visitor: F,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>;

    /// 执行预备查询并将所有结果行收集为拥有型 [`OwnedBatch`]。
    fn query_collect(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> impl Future<Output = Result<(OwnedBatch, QueryCompletion), Error>> {
        self.query_collect_with(stmt, params, self.default_query_options())
    }

    /// 按本次查询选项收集拥有型结果，使用行字节限额作为批次内存预算。
    fn query_collect_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> impl Future<Output = Result<(OwnedBatch, QueryCompletion), Error>> {
        async move {
            let mut batch = OwnedBatch::new(options.limits.max_row_bytes, AllocationPolicy::Grow);
            let completion = self
                .query_collect_into_with(stmt, params, options, &mut batch)
                .await?;
            Ok((batch, completion))
        }
    }

    /// 执行预备查询并收集至调用方复用的 [`OwnedBatch<A>`]（支持自定义分配器）。
    fn query_collect_into<A: Allocator>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        batch: &mut OwnedBatch<A>,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>;

    /// 使用显式 [`QueryOptions`] 将查询结果收集进复用批次。
    fn query_collect_into_with<A: Allocator>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
        batch: &mut OwnedBatch<A>,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>;

    /// 使用简单查询协议执行单句 SQL（适合 DDL、`SET` 等）。
    fn simple_execute(&mut self, sql: &str)
    -> impl Future<Output = Result<QueryCompletion, Error>>;

    /// 使用本次查询的限额、调度与错误策略执行简单查询。
    fn simple_execute_with(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>;

    /// 使用简单查询协议执行 SQL。成功时返回最后一条语句的结果集与完成摘要。
    ///
    /// 最后一条语句没有行结果时返回空布局；返回零行的查询仍保留其列布局。
    /// 整条请求共用行数与行字节预算，任一语句出错时返回该错误。
    fn simple_collect(
        &mut self,
        sql: &str,
    ) -> impl Future<Output = Result<(OwnedBatch, QueryCompletion), Error>> {
        self.simple_collect_with(sql, self.default_query_options())
    }

    /// 按本次查询选项收集简单查询的最后一个结果集。
    fn simple_collect_with(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> impl Future<Output = Result<(OwnedBatch, QueryCompletion), Error>> {
        async move {
            let mut batch = OwnedBatch::new(options.limits.max_row_bytes, AllocationPolicy::Grow);
            let completion = self
                .simple_collect_into_with(sql, options, &mut batch)
                .await?;
            Ok((batch, completion))
        }
    }

    /// 复用调用方提供的批次，收集简单查询的最后一个结果集。
    fn simple_collect_into<A: Allocator>(
        &mut self,
        sql: &str,
        batch: &mut OwnedBatch<A>,
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        self.simple_collect_into_with(sql, self.default_query_options(), batch)
    }

    /// 使用本次查询选项，将简单查询的最后一个结果集写入调用方提供的批次。
    fn simple_collect_into_with<A: Allocator>(
        &mut self,
        sql: &str,
        options: QueryOptions,
        batch: &mut OwnedBatch<A>,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>;

    /// 按序收集多个预备查询的结果。最后一个参数限制每项拥有型结果的行数据和索引容量。
    fn pipeline_collect(
        &mut self,
        requests: &[PipelineRequest<'_>],
        options: PipelineOptions,
        max_result_bytes_per_member: usize,
    ) -> impl Future<Output = Result<Vec<PipelineItemOutcome>, Error>>;

    /// 运行流式有界双环窗口流水线（支持零参数分配 [`PipelineStage`]、持续滑动窗口、零拷贝行访客与即时逐项交付）。
    /// 单次调用最多接纳 `usize::MAX` 个成员，回调下标从零递增。达到上限后排空在途成员，剩余请求可在下一次调用中继续提交。
    fn pipeline_window<S, R, C>(
        &mut self,
        options: PipelineOptions,
        source: S,
        on_row: R,
        on_member_done: C,
    ) -> impl Future<Output = Result<(), Error>>
    where
        S: FnMut(&mut PipelineStage<'_>) -> Result<PipelineSupply, Error>,
        R: FnMut(usize, RowView<'_>) -> Result<PipelineControl, Error>,
        C: FnMut(usize, PipelineMemberEvent) -> Result<PipelineControl, Error>;

    /// 查询连接当前是否处于可复用边界。
    fn reuse_state(&self) -> ReuseState;

    /// 查询服务端最近一次 `ReadyForQuery` 报告的事务状态。
    fn transaction_status(&self) -> TransactionStatus;

    /// 查询服务端握手元数据与 `ParameterStatus` 缓存。
    fn server_info(&self) -> &ServerInfo;

    /// 零往返读取已缓存的服务端运行时参数（如 `in_hot_standby`、`TimeZone`）。
    fn parameter_status(&self, name: &str) -> Option<&str>;

    /// 读取底层连接当前生效的发送顺序策略。
    fn send_policy(&self) -> SendPolicy;

    /// 在没有未完成请求的边界切换连接的发送顺序。事务结束后仍沿用该值。
    fn set_send_policy(&mut self, policy: SendPolicy) -> Result<(), Error>;
}

/// 连接冷态配置与低频控制元数据（建连时一次性装箱，使热路径 [`Connection`] 内联体积紧凑）。
struct ConnectionCold {
    options: ConnectionOptions,
    cancel_handle: Option<CancelHandle>,
    next_portal_id: u64,
}

/// 绑定于当前 Compio worker runtime 的单线程 PostgreSQL 19 连接。
pub struct Connection<T: WireTransport> {
    pub(crate) transport: T,
    pub(crate) core: ProtocolCore,
    registry: StatementRegistry,
    pub(crate) default_query: QueryOptions,
    cold: Box<ConnectionCold>,
}

impl<T: WireTransport> fmt::Debug for Connection<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("reuse_state", &self.reuse_state())
            .field("transaction_status", &self.transaction_status())
            .field("prepared_statements", &self.prepared_statement_count())
            .finish_non_exhaustive()
    }
}

impl Connection<TcpTransport> {
    /// 建立明文完成式 TCP 连接并完成 PostgreSQL 19 / 协议 3.2 启动握手。
    pub async fn connect_tcp(config: TcpConfig) -> Result<Self, Error> {
        let startup = config.checked_startup()?.encode()?;
        let transport = IoOwner::bind_io(crate::transport::connect_tcp_transport(
            config.endpoint,
            &config.tcp,
            config.options.wire_limits,
        ))
        .await?;
        Self::startup_on_transport(transport, startup, &config.auth, config.options).await
    }
}

#[cfg(feature = "tls-custom")]
impl Connection<TlsTransport> {
    /// 建立全平台完成式无缓冲 TLS 连接并完成 PostgreSQL 19 / 协议 3.2 启动握手。
    pub async fn connect_tls(config: TlsConnectConfig) -> Result<Self, Error> {
        let startup = config.checked_startup()?.encode()?;
        let transport = IoOwner::bind_io(crate::transport::connect_tls_transport(
            config.endpoint,
            &config.tcp,
            &config.tls,
            config.options.wire_limits,
        ))
        .await?;
        Self::startup_on_transport(transport, startup, &config.auth, config.options).await
    }
}

#[cfg(all(unix, feature = "tls-custom"))]
impl Connection<TlsReadinessTransport> {
    /// 建立跨 Unix 平台（Linux/macOS/BSD）乐观就绪式无缓冲 TLS 连接并完成 PostgreSQL 19 / 协议 3.2 启动握手。
    pub async fn connect_tls_readiness(config: TlsConnectConfig) -> Result<Self, Error> {
        config.tcp.receive_mode.validate_single_shot()?;
        let startup = config.checked_startup()?.encode()?;
        let transport = IoOwner::bind_io(crate::transport::connect_tls_readiness_transport(
            config.endpoint,
            &config.tcp,
            &config.tls,
            config.options.wire_limits,
        ))
        .await?;
        Self::startup_on_transport(transport, startup, &config.auth, config.options).await
    }
}

#[cfg(unix)]
impl Connection<UnixTransport> {
    /// 建立 Unix 域套接字完成式连接并完成 PostgreSQL 19 / 协议 3.2 启动握手。
    pub async fn connect_unix(config: UnixConfig) -> Result<Self, Error> {
        let startup = config.checked_startup()?.encode()?;
        let transport = IoOwner::bind_io(crate::transport::connect_unix_transport(&config)).await?;
        Self::startup_on_transport(transport, startup, &config.auth, config.options).await
    }
}

#[cfg(unix)]
impl Connection<TcpReadinessTransport> {
    /// 建立跨 Unix 平台（Linux/macOS/BSD）乐观就绪式明文 TCP 连接。
    pub async fn connect_tcp_readiness(config: TcpConfig) -> Result<Self, Error> {
        config.tcp.receive_mode.validate_single_shot()?;
        let startup = config.checked_startup()?.encode()?;
        let transport = IoOwner::bind_io(crate::transport::connect_tcp_readiness_transport(
            config.endpoint,
            &config.tcp,
            config.options.wire_limits,
        ))
        .await?;
        Self::startup_on_transport(transport, startup, &config.auth, config.options).await
    }
}

#[cfg(unix)]
impl Connection<UnixReadinessTransport> {
    /// 建立跨 Unix 平台（Linux/macOS/BSD）乐观就绪式 Unix 域套接字连接。
    pub async fn connect_unix_readiness(config: UnixConfig) -> Result<Self, Error> {
        config.receive_mode.validate_single_shot()?;
        let startup = config.checked_startup()?.encode()?;
        let transport =
            IoOwner::bind_io(crate::transport::connect_unix_readiness_transport(&config)).await?;
        Self::startup_on_transport(transport, startup, &config.auth, config.options).await
    }
}

impl<T: WireTransport> Connection<T> {
    pub(crate) async fn startup_on_transport(
        mut transport: T,
        startup: zeroize::Zeroizing<Vec<u8>>,
        auth: &crate::config::AuthenticationPolicy,
        options: ConnectionOptions,
    ) -> Result<Self, Error> {
        let outcome =
            auth::perform_startup(&mut transport, startup, auth, options.session_limits).await?;
        let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let cancel_handle = outcome
            .cancel_key
            .map(|key| CancelHandle::new(outcome.server_info.backend_pid, key));
        let core = ProtocolCore::new(
            outcome.server_info,
            outcome.tx_status,
            &options,
            outcome.parameter_budget,
        );
        let registry = StatementRegistry::new(conn_id, options.statement_limits);
        let default_query = QueryOptions::new(
            options.query_limits,
            options.scheduling,
            options.default_on_error,
        );
        Ok(Self {
            transport,
            core,
            registry,
            default_query,
            cold: Box::new(ConnectionCold {
                options,
                cancel_handle,
                next_portal_id: 1,
            }),
        })
    }

    #[inline]
    pub(crate) fn mark_broken(&mut self) {
        self.core.mark_broken();
        self.transport.as_transport_mut().break_connection();
    }

    #[cfg(feature = "service")]
    #[inline]
    pub(crate) fn owner(&self) -> &IoOwner {
        self.transport.as_transport().owner()
    }

    /// 返回连接级默认配置。
    #[inline]
    pub fn options(&self) -> &ConnectionOptions {
        &self.cold.options
    }

    /// 返回建连前显式配置了 `SO_RCVBUF`/`SO_SNDBUF` 时的内核回读快照。
    #[inline]
    pub fn socket_buffer_snapshot(&self) -> Option<SocketBufferSnapshot> {
        self.transport.as_transport().buffer_snapshot()
    }

    /// 返回 TLS 握手协商信息（明文连接返回 `None`）。
    #[cfg(feature = "tls-custom")]
    #[inline]
    pub fn tls_info(&self) -> Option<&TlsInfo> {
        self.transport.as_transport().tls_info()
    }

    /// 返回当前已缓存的命名预备语句数量。
    #[inline]
    pub fn prepared_statement_count(&self) -> usize {
        if self.core.statements_invalidated {
            0
        } else {
            self.registry.count()
        }
    }

    /// 返回预备语句注册表当前消耗的元数据字节数。
    #[inline]
    pub fn prepared_metadata_bytes(&self) -> usize {
        if self.core.statements_invalidated {
            self.registry.unnamed_metadata_bytes()
        } else {
            self.registry.used_metadata_bytes()
        }
    }

    /// 借用服务端签发的查询取消句柄。独立任务可在发起查询前用 [`Option::cloned`] 取得自己的句柄。
    #[inline]
    pub fn cancel_handle(&self) -> Option<&CancelHandle> {
        self.cold.cancel_handle.as_ref()
    }

    /// 按到达顺序取出一条已缓存通知，保留其余通知和队列容量。此操作不执行网络 I/O。
    #[inline]
    pub fn try_next_notification(&mut self) -> Option<Notification> {
        self.core.notifications_mut().pop_front()
    }

    /// 使用连接默认查询选项打开零拷贝逐行借用流 [`RowStream`]。
    #[inline]
    pub fn query_stream(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<RowStream<'_, T>, Error> {
        let options = self.default_query;
        self.query_stream_with(stmt, params, options)
    }

    /// 按显式 [`QueryOptions`] 打开零拷贝逐行借用流 [`RowStream`]。
    pub fn query_stream_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<RowStream<'_, T>, Error> {
        RowStream::start_prepared(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            options,
        )
    }

    /// 内部流水线前置检查（校验归属 runtime、健康状态与协议空闲边界，供空 SQ 批驱动对称复核）。
    #[cfg(feature = "service")]
    #[inline]
    pub(crate) fn check_pipeline_ready(&self) -> Result<(), Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// 内部零 `RefCell` 访客流水线入口（供 `BatchRing::drive_streaming` 等内部驱动直接复用单一可变状态）。
    #[cfg(feature = "service")]
    #[inline]
    pub(crate) fn pipeline_window_visitor<V: PipelineVisitor>(
        &mut self,
        options: PipelineOptions,
        visitor: &mut V,
    ) -> impl Future<Output = Result<(), Error>> {
        pipeline::execute_pipeline_visitor::<false, _, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            options,
            visitor,
        )
    }

    /// 开启默认服务端属性的数据库事务。
    pub async fn begin(&mut self) -> Result<Transaction<'_, T>, Error> {
        Transaction::begin(self, TransactionOptions::default_server()).await
    }

    /// 按显式事务属性（隔离级别、读写性、延迟检查）开启事务。
    pub async fn begin_with(
        &mut self,
        options: TransactionOptions,
    ) -> Result<Transaction<'_, T>, Error> {
        Transaction::begin(self, options).await
    }

    /// 绑定命名游标 [`Portal`] 用于分批流式拉取（调度、错误处置与排空限额继承连接默认配置）。
    pub async fn bind_portal(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> Result<Portal<'_, T>, Error> {
        let options = self.default_query_options();
        self.bind_portal_with(stmt, params, options).await
    }

    /// 按显式 [`QueryOptions`]（调度、错误处置与完整限额，含列数与控制帧预算）绑定命名游标 [`Portal`]。
    pub async fn bind_portal_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> Result<Portal<'_, T>, Error> {
        Portal::bind(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            &mut self.cold.next_portal_id,
            stmt,
            params,
            options,
        )
        .await
    }

    /// 启动一条 `COPY ... FROM STDIN`，SQL 仅可包含该语句（调度策略继承连接默认配置）。
    /// 分片校验失败后可更正并重试，或显式调用 [`CopyIn::abort`] 中止本次 COPY。
    /// 丢弃尚未完结的句柄将使该连接不可复用。
    pub async fn copy_in(
        &mut self,
        sql: &str,
        limits: CopyInLimits,
    ) -> Result<CopyIn<'_, T>, Error> {
        self.copy_in_with(sql, limits, self.default_query.scheduling)
            .await
    }

    /// 为单次 `COPY ... FROM STDIN` 显式指定协作调度策略。
    pub async fn copy_in_with(
        &mut self,
        sql: &str,
        limits: CopyInLimits,
        scheduling: ExecutionScheduling,
    ) -> Result<CopyIn<'_, T>, Error> {
        CopyIn::start(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            sql,
            limits,
            scheduling,
        )
        .await
    }

    /// 启动一条 `COPY ... TO STDOUT`，SQL 仅可包含该语句。调度、错误处置与错误排空预算继承连接默认 [`QueryOptions`]；
    /// 丢弃尚未完结的句柄时，在 [`crate::OnError::Discard`] 下连接变为不可复用，
    /// 在 [`crate::OnError::DrainToReady`] 与 [`crate::OnError::RecoverExplicitly`] 下保留 [`ReuseState::Recoverable`] 供显式恢复。
    pub async fn copy_out(
        &mut self,
        sql: &str,
        limits: CopyOutLimits,
    ) -> Result<CopyOut<'_, T>, Error> {
        let options = self.default_query_options();
        self.copy_out_with(sql, limits, options).await
    }

    /// 为单次下载指定调度、错误处置和错误排空预算。活动 COPY 命令的控制帧仍计入连接管理命令限额。
    pub async fn copy_out_with(
        &mut self,
        sql: &str,
        limits: CopyOutLimits,
        options: QueryOptions,
    ) -> Result<CopyOut<'_, T>, Error> {
        CopyOut::start(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            sql,
            limits,
            options,
        )
        .await
    }

    /// 将空闲连接转换为异步通知 [`Listener`]；前置条件不满足时返回 `(Self, Error)` 以避免丢失原连接。
    #[expect(
        clippy::result_large_err,
        reason = "Ok 变体 Listener<T> 本身按值持有 Connection<T>，Err 直接归还原连接免除冷路径堆分配"
    )]
    pub fn into_listener(self) -> Result<Listener<T>, (Self, Error)> {
        Listener::from_connection(self)
    }

    /// 显式排空残留协议响应使连接回到 `ReadyForQuery` 边界（用于 [`crate::OnError::RecoverExplicitly`]）。
    pub async fn recover_to_ready(&mut self) -> Result<(), Error> {
        self.recover_to_ready_with(self.default_query.limits).await
    }

    /// 使用显式限额排空残留协议响应。
    pub async fn recover_to_ready_with(&mut self, limits: QueryLimits) -> Result<(), Error> {
        self.transport.as_transport().check_owner()?;
        limits.validate()?;
        if self.core.exclusive_exchange {
            return Err(Error::Broken);
        }
        let mut quantum = ExecutionQuantum::new(self.default_query.scheduling);
        drain_to_ready(&mut self.transport, &mut self.core, limits, &mut quantum).await
    }

    /// 在空闲边界裁剪超出初始配置的收发缓冲区及协议状态机复用缓存。
    pub fn trim_buffers(&mut self) -> Result<(), Error> {
        self.transport.as_transport().check_owner()?;
        match self.reuse_state() {
            ReuseState::ProtocolIdle => {
                self.transport.as_transport_mut().trim_buffers();
                self.core.trim_caches();
                self.registry.trim_caches();
                Ok(())
            }
            ReuseState::DiscardOnly => Err(Error::Broken),
            ReuseState::Recoverable => Err(Error::Busy),
        }
    }

    /// 优雅关闭连接：若连接健康且处于干净协议边界（含未提交事务块边界），先发送 `Terminate` 报文再关闭底层套接字。
    pub async fn close(mut self) -> Result<(), Error> {
        self.transport.as_transport().check_owner()?;
        let tr = self.transport.as_transport();
        let can_terminate = !self.core.broken
            && !self.core.discard_only
            && !tr.is_broken()
            && !self.core.has_pending_exchange()
            && !tr.has_tx_unsent();
        if !can_terminate {
            return self.close_local().await;
        }
        let tr = self.transport.as_transport_mut();
        let driver_flush = if tr.has_unsent() {
            tr.flush_sends_after_owner_check().await
        } else {
            Ok(())
        };
        let terminate = match driver_flush {
            Ok(()) => match tr.commit_terminate() {
                Ok(_) => tr.flush_sends_after_owner_check().await,
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        let tr = self.transport.into_transport();
        let close = if terminate.is_ok() {
            tr.close().await
        } else {
            tr.close_local().await
        };
        crate::transport::finish_close(terminate, close)
    }

    /// 不发送 `Terminate`，直接关闭本地套接字并回收在途驱动资源。
    pub async fn close_local(self) -> Result<(), Error> {
        self.transport.into_transport().close_local().await
    }
}

impl<T: WireTransport> Executor for Connection<T> {
    #[inline]
    fn default_query_options(&self) -> QueryOptions {
        self.default_query
    }

    #[inline]
    fn prepare(&mut self, sql: &str) -> impl Future<Output = Result<PreparedStatement, Error>> {
        statement::prepare_single(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            statement::PrepareRequest {
                sql,
                param_types: &[],
                storage: PreparedStatementStorage::Named,
                result_formats: ResultFormats::BINARY,
                query_limits: self.default_query.limits,
                scheduling: self.default_query.scheduling,
            },
        )
    }

    #[inline]
    fn prepare_with(
        &mut self,
        sql: &str,
        param_types: &[Oid],
        storage: PreparedStatementStorage,
        result_formats: ResultFormats,
    ) -> impl Future<Output = Result<PreparedStatement, Error>> {
        statement::prepare_single(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            statement::PrepareRequest {
                sql,
                param_types,
                storage,
                result_formats,
                query_limits: self.default_query.limits,
                scheduling: self.default_query.scheduling,
            },
        )
    }

    #[inline]
    fn prepare_batch(
        &mut self,
        specs: &[PrepareSpec<'_>],
    ) -> impl Future<Output = Result<Vec<PreparedStatement>, Error>> {
        statement::prepare_batch(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            specs,
            self.default_query.limits,
            self.default_query.scheduling,
        )
    }

    #[inline]
    fn close_statement(
        &mut self,
        stmt: &PreparedStatement,
    ) -> impl Future<Output = Result<(), Error>> {
        let scheduling = self.default_query.scheduling;
        async move {
            statement::close_statements(
                &mut self.transport,
                &mut self.core,
                &mut self.registry,
                &[stmt],
                scheduling,
            )
            .await
        }
    }

    #[inline]
    fn close_statements(
        &mut self,
        stmts: &[&PreparedStatement],
    ) -> impl Future<Output = Result<(), Error>> {
        statement::close_statements(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmts,
            self.default_query.scheduling,
        )
    }

    #[inline]
    fn execute(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        query::execute_prepared(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions {
                limits: &self.default_query.limits,
                scheduling: self.default_query.scheduling,
                on_error: self.default_query.on_error,
            },
        )
    }

    #[inline]
    fn execute_with(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        query::execute_prepared(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions::from(options),
        )
    }

    #[inline]
    fn query_one<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> impl Future<Output = Result<V, Error>> {
        query::query_scalar::<T, V, query::ScalarOne, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions {
                limits: &self.default_query.limits,
                scheduling: self.default_query.scheduling,
                on_error: self.default_query.on_error,
            },
        )
    }

    #[inline]
    fn query_one_with<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> impl Future<Output = Result<V, Error>> {
        query::query_scalar::<T, V, query::ScalarOne, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions::from(options),
        )
    }

    #[inline]
    fn query_opt<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
    ) -> impl Future<Output = Result<Option<V>, Error>> {
        query::query_scalar::<T, V, query::ScalarOpt, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions {
                limits: &self.default_query.limits,
                scheduling: self.default_query.scheduling,
                on_error: self.default_query.on_error,
            },
        )
    }

    #[inline]
    fn query_opt_with<V: for<'a> Decode<'a>>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
    ) -> impl Future<Output = Result<Option<V>, Error>> {
        query::query_scalar::<T, V, query::ScalarOpt, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions::from(options),
        )
    }

    #[inline]
    fn query_for_each<F>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        visitor: F,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>,
    {
        query::query_for_each_prepared(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions {
                limits: &self.default_query.limits,
                scheduling: self.default_query.scheduling,
                on_error: self.default_query.on_error,
            },
            visitor,
        )
    }

    #[inline]
    fn query_for_each_with<F>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
        visitor: F,
    ) -> impl Future<Output = Result<QueryCompletion, Error>>
    where
        F: FnMut(RowView<'_>) -> Result<(), Error>,
    {
        query::query_for_each_prepared(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions::from(options),
            visitor,
        )
    }

    #[inline]
    fn query_collect_into<A: Allocator>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        batch: &mut OwnedBatch<A>,
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        query::query_collect_into_prepared(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions {
                limits: &self.default_query.limits,
                scheduling: self.default_query.scheduling,
                on_error: self.default_query.on_error,
            },
            batch,
        )
    }

    #[inline]
    fn query_collect_into_with<A: Allocator>(
        &mut self,
        stmt: &PreparedStatement,
        params: &[Parameter<'_>],
        options: QueryOptions,
        batch: &mut OwnedBatch<A>,
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        query::query_collect_into_prepared(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            stmt,
            params,
            query::QueryExecOptions::from(options),
            batch,
        )
    }

    #[inline]
    fn simple_execute(
        &mut self,
        sql: &str,
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        query::simple_query_collect_into::<true, T, std::alloc::Global, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            sql,
            query::QueryExecOptions {
                limits: &self.default_query.limits,
                scheduling: self.default_query.scheduling,
                on_error: self.default_query.on_error,
            },
            None,
        )
    }

    #[inline]
    fn simple_execute_with(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        query::simple_query_collect_into::<true, T, std::alloc::Global, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            sql,
            query::QueryExecOptions::from(options),
            None,
        )
    }

    #[inline]
    fn simple_collect_into_with<A: Allocator>(
        &mut self,
        sql: &str,
        options: QueryOptions,
        batch: &mut OwnedBatch<A>,
    ) -> impl Future<Output = Result<QueryCompletion, Error>> {
        query::simple_query_collect_into::<true, _, _, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            sql,
            query::QueryExecOptions::from(options),
            Some(batch),
        )
    }

    #[inline]
    fn pipeline_collect(
        &mut self,
        requests: &[PipelineRequest<'_>],
        options: PipelineOptions,
        max_result_bytes_per_member: usize,
    ) -> impl Future<Output = Result<Vec<PipelineItemOutcome>, Error>> {
        pipeline::execute_pipeline_collect::<false, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            requests,
            options,
            max_result_bytes_per_member,
        )
    }

    #[inline]
    fn pipeline_window<S, R, C>(
        &mut self,
        options: PipelineOptions,
        source: S,
        on_row: R,
        on_member_done: C,
    ) -> impl Future<Output = Result<(), Error>>
    where
        S: FnMut(&mut PipelineStage<'_>) -> Result<PipelineSupply, Error>,
        R: FnMut(usize, RowView<'_>) -> Result<PipelineControl, Error>,
        C: FnMut(usize, PipelineMemberEvent) -> Result<PipelineControl, Error>,
    {
        pipeline::execute_pipeline_window::<false, _, _, _, _>(
            &mut self.transport,
            &mut self.core,
            &mut self.registry,
            options,
            source,
            on_row,
            on_member_done,
        )
    }

    #[inline]
    fn reuse_state(&self) -> ReuseState {
        self.core.reuse_state(&self.transport)
    }

    #[inline]
    fn transaction_status(&self) -> TransactionStatus {
        self.core.tx_status
    }

    #[inline]
    fn server_info(&self) -> &ServerInfo {
        self.core.server_info()
    }

    #[inline]
    fn parameter_status(&self, name: &str) -> Option<&str> {
        self.core.server_info().parameter(name)
    }

    #[inline]
    fn send_policy(&self) -> SendPolicy {
        self.transport.as_transport().send_policy()
    }

    fn set_send_policy(&mut self, policy: SendPolicy) -> Result<(), Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        self.transport.as_transport_mut().set_send_policy(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        WireLimits,
        transport::{ByteDriver, Transport, rx_buffer::RxBuffer, tx_ring::TxRing},
    };
    use std::{
        cell::Cell,
        rc::Rc,
        task::{Context, Poll},
    };

    #[derive(Debug)]
    struct CloseDriver {
        send_error: bool,
        close_error: bool,
        closed: Rc<Cell<bool>>,
        cancelled: Rc<Cell<bool>>,
        close_polls: Option<Rc<Cell<usize>>>,
    }

    impl ByteDriver for CloseDriver {
        fn poll_send_ring(
            &mut self,
            _: &mut Context<'_>,
            tx: &mut TxRing,
            promote: bool,
        ) -> Poll<Result<(), Error>> {
            if self.send_error {
                return Poll::Ready(Err(Error::Io(std::io::ErrorKind::BrokenPipe.into())));
            }
            if let Some((buffer, offset)) = tx.take_for_send(promote)? {
                assert_eq!(buffer.get(offset..), Some(b"X\0\0\0\x04".as_slice()));
                let end = buffer.len();
                tx.return_from_send(buffer, end);
            }
            Poll::Ready(Ok(()))
        }
        fn poll_recv_into(
            &mut self,
            _: &mut Context<'_>,
            _: &mut RxBuffer,
        ) -> Poll<Result<usize, Error>> {
            Poll::Ready(Ok(0))
        }
        fn cancel_in_flight(&mut self) {
            self.cancelled.set(true);
        }
        async fn close_driver(self) -> Result<(), Error> {
            if let Some(polls) = &self.close_polls {
                std::future::poll_fn(|_| {
                    let n = polls.get();
                    polls.set(n + 1);
                    if n == 0 {
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
            }
            self.closed.set(true);
            if self.close_error {
                return Err(Error::Io(std::io::ErrorKind::ConnectionReset.into()));
            }
            Ok(())
        }
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "初始化一对测试 runtime 并在挂起边界手动驱动"
    )]
    fn shutdown_resumes_only_on_its_runtime() {
        let owner = compio::runtime::Runtime::new().expect("建立归属 runtime");
        let other = compio::runtime::Runtime::new().expect("建立第二个 runtime");
        for local in [false, true] {
            let polls = Rc::new(Cell::new(0));
            let cancelled = Rc::new(Cell::new(false));
            let tr = owner
                .enter(|| {
                    Transport::new(
                        CloseDriver {
                            closed: Rc::default(),
                            cancelled: cancelled.clone(),
                            close_polls: Some(polls.clone()),
                            send_error: false,
                            close_error: false,
                        },
                        WireLimits::standard(),
                        SendPolicy::BeforeBufferedRead,
                        false,
                        None,
                    )
                })
                .expect("建立测试传输");
            let mut close = std::pin::pin!(async move {
                if local {
                    tr.close_local().await
                } else {
                    tr.close().await
                }
            });
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(owner.enter(|| close.as_mut().poll(&mut cx)).is_pending());
            assert_eq!(cancelled.get(), local);
            assert!(matches!(
                other.enter(|| close.as_mut().poll(&mut cx)),
                Poll::Ready(Err(Error::WrongRuntime))
            ));
            assert_eq!(polls.get(), 1);
        }
    }

    #[test]
    #[expect(clippy::expect_used, reason = "初始化本地 runtime 与传输测试夹具")]
    fn graceful_close_reports_write_and_close_failures() {
        let runtime = compio::runtime::Runtime::new().expect("建立测试 runtime");
        runtime.block_on(async {
            for (send_error, close_error) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let closed = Rc::new(Cell::new(false));
                let cancelled = Rc::new(Cell::new(false));
                let driver = CloseDriver {
                    send_error,
                    close_error,
                    closed: Rc::clone(&closed),
                    cancelled: cancelled.clone(),
                    close_polls: None,
                };
                let transport = Transport::new(
                    driver,
                    WireLimits::standard(),
                    SendPolicy::BeforeBufferedRead,
                    false,
                    None,
                )
                .expect("建立测试传输");
                let info = ServerInfo::for_test("19", 19, 1);
                let options = ConnectionOptions::internet_service();
                let default_query = QueryOptions::new(
                    options.query_limits,
                    options.scheduling,
                    options.default_on_error,
                );
                let conn = Connection {
                    transport,
                    core: ProtocolCore::new(
                        info,
                        TransactionStatus::Idle,
                        &options,
                        Default::default(),
                    ),
                    registry: StatementRegistry::new(1, options.statement_limits),
                    default_query,
                    cold: Box::new(ConnectionCold {
                        options,
                        cancel_handle: None,
                        next_portal_id: 1,
                    }),
                };
                let result = conn.close().await;
                assert!(closed.get());
                assert_eq!(cancelled.get(), send_error);
                let pipe = std::io::ErrorKind::BrokenPipe;
                let reset = std::io::ErrorKind::ConnectionReset;
                match (send_error, close_error) {
                    (false, false) => assert!(result.is_ok()),
                    (true, false) => {
                        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == pipe));
                    }
                    (false, true) => {
                        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == reset));
                    }
                    (true, true) => {
                        assert!(matches!(result, Err(Error::Cleanup { primary, cleanup })
                        if matches!(primary.as_ref(), Error::Io(e) if e.kind() == pipe)
                            && matches!(cleanup.as_ref(), Error::Io(e) if e.kind() == reset)));
                    }
                }
            }
        });
    }
}
