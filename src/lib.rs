//! 面向 Compio 单线程 worker 模型的 PostgreSQL 19 异步客户端（线协议 3.2）。
//!
//! 使用 [`Connection`] 建立连接，通过 [`Executor`] 在连接或事务上执行预备查询。
//! [`types`] 提供参数编码和结果解码，[`protocol`] 提供前后端报文的编码与解析。
#![cfg_attr(
    feature = "service",
    doc = "\n同一 worker 内可通过 [`service::LocalPool`] 租借热连接，通过 [`service::BatchDispatcher`] 或 [`service::BatchRing`] 批量提交请求。"
)]
#![cfg_attr(
    feature = "diagnostics",
    doc = "\n使用 [`diagnostics::snapshot`] 查看当前线程的诊断计数。"
)]
#![forbid(
    unsafe_code,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::dbg_macro,
    clippy::todo,
    clippy::unimplemented,
    clippy::mem_forget,
    clippy::empty_drop,
    clippy::exit
)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::panic_in_result_fn,
        clippy::indexing_slicing,
        clippy::missing_asserts_for_indexing,
        clippy::unreachable,
        clippy::unwrap_in_result,
        clippy::infinite_loop,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

mod client;
mod config;
#[cfg(feature = "diagnostics")]
pub mod diagnostics;
mod error;
pub mod protocol;
mod result;
mod scheduler;
#[cfg(feature = "service")]
pub mod service;
mod transport;
pub mod types;
mod wire;

#[cfg(feature = "tls-custom")]
pub use client::TlsConnection;
#[cfg(unix)]
pub use client::UnixConnection;
pub use client::{
    CancelHandle, CommandTagText, Connection, CopyColumnFormats, CopyCompletion, CopyDataBuffer,
    CopyIn, CopyInfo, CopyOut, Executor, Listener, Notification, PipelineControl,
    PipelineItemOutcome, PipelineMemberEvent, PipelineOptions, PipelineRequest, PipelineStage,
    PipelineSupply, Portal, PortalFetchCompletion, PrepareSpec, PreparedStatement,
    PreparedStatementStorage, PreparedTransaction, QueryCompletion, QueryOptions, ReuseState,
    RowStream, ServerInfo, SessionParameters, SessionParametersIter, SyncMode, TcpConnection,
    Transaction,
};
#[cfg(feature = "tls-custom")]
pub use config::TlsConnectConfig;
pub use config::{
    AuthenticationPolicy, ConnectionOptions, CopyInLimits, CopyOutLimits,
    DEFAULT_SCRAM_MAX_ITERATIONS, IsolationLevel, ListenerLimits, NotificationPolicy,
    PortalFetchLimits, QueryLimits, ReceiveMode, SendPolicy, SessionLimits, SocketBufferPolicy,
    SocketBufferSnapshot, StatementLimits, TcpConfig, TcpKeepalive, TcpNoDelay, TcpOptions,
    TransactionAccess, TransactionDeferrability, TransactionOptions, WireLimits,
};
#[cfg(unix)]
pub use config::{UnixConfig, UnixOptions};
pub use error::{DatabaseError, Error, OnError};
pub use result::{
    AllocationPolicy, Column, OwnedBatch, OwnedRows, ResultFormats, RowCursor, RowLayout,
    RowRawIter, RowView,
};
pub use scheduler::{BatchQuantum, ExecutionScheduling};
#[cfg(feature = "tls-custom")]
pub use transport::TlsTransport;
#[cfg(unix)]
pub use transport::UnixTransport;
#[cfg(feature = "tls")]
pub use transport::tls::TlsSecurityPolicy;
#[cfg(feature = "tls-custom")]
pub use transport::tls::{
    CipherSuite, CryptoProvider, MIN_TLS_SEND_BUFFER_LIMIT, NamedGroup, TlsConfig, TlsInfo,
    TlsNegotiation, TlsOptions,
};
pub use transport::{TcpTransport, Transport, WireTransport};
pub use wire::{ErrorResponse, ProtocolError, TransactionStatus};
pub use zeroize::Zeroizing;
