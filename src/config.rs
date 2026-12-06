//! 连接、套接字、认证、限额与事务的统一配置定义。
//!
//! 所有非显而易见的行为（明文或 TLS、认证方式、发送合并策略、资源限额与错误处置）均由
//! 调用方通过本模块类型显式表达，不隐藏隐式默认行为。

#[cfg(unix)]
use std::path::PathBuf;
use std::{
    fmt,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};

use zeroize::Zeroizing;

#[cfg(feature = "tls-custom")]
use crate::transport::tls::TlsConfig;
use crate::{Error, ExecutionScheduling, OnError, wire::CheckedStartup};

/// 协议帧收发与请求组装的硬资源限额。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WireLimits {
    /// 常驻接收缓冲区稳态容量上限（字节，须不小于 64；建连初窗按明文 8 KiB / TLS 4 KiB 起步并按需扩张至本上限，超长单帧在 `max_frame_len` 内按需临时扩容）。
    pub receive_capacity: usize,
    /// 允许解析的单条服务端帧最大字节数（含 5 字节帧头）。
    pub max_frame_len: usize,
    /// 每条服务端错误或通知诊断帧（`ErrorResponse`、`NoticeResponse`）的载荷字节上限。
    /// 超限后停止复用连接，返回长度、上限及服务端是否报告致命错误。
    pub max_diagnostic_bytes: usize,
    /// 允许编码的单次前端请求或单组流水线报文最大字节数（须不小于 37，以容纳最短合法启动报文）。
    pub max_request_len: usize,
}

impl WireLimits {
    /// 短查询预设：64 KiB 接收窗口，单帧最多 65,535 字节，单次请求最多 64 KiB。
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            receive_capacity: 64 * 1024,
            max_frame_len: 64 * 1024 - 1,
            max_diagnostic_bytes: 16 * 1024,
            max_request_len: 64 * 1024,
        }
    }

    /// 面向大结果集或批量导入的显式预设（1 MiB 接收窗口 / 16 MiB 单帧与请求）。
    #[must_use]
    pub const fn large() -> Self {
        Self {
            receive_capacity: 1024 * 1024,
            max_frame_len: 16 * 1024 * 1024,
            max_diagnostic_bytes: 64 * 1024,
            max_request_len: 16 * 1024 * 1024,
        }
    }

    /// 校验限额合法性，防止运行时出现零容量或无法容纳最小协议帧。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.receive_capacity < 64 {
            return Err(Error::InvalidInput(
                "receive_capacity must be at least 64 bytes",
            ));
        }
        if self.max_frame_len < 5 {
            return Err(Error::InvalidInput(
                "max_frame_len must be at least 5 bytes",
            ));
        }
        if self.max_diagnostic_bytes == 0 {
            return Err(Error::InvalidInput(
                "max_diagnostic_bytes must be at least 1 byte",
            ));
        }
        if self.max_request_len < 37 {
            return Err(Error::InvalidInput(
                "WireLimits::max_request_len must be at least 37 bytes",
            ));
        }
        Ok(())
    }
}

/// 预备语句注册表与元数据限额。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatementLimits {
    /// 单连接同时保留的最大命名预备语句数。
    pub max_statements: usize,
    /// 命名语句流水线额外布局提示的槽数上限，每槽 2 字节，按需分配；0 关闭该索引。
    pub max_layout_hint_slots: usize,
    /// 单连接上所有预备语句元数据的总字节预算。
    pub max_metadata_bytes: usize,
}

impl StatementLimits {
    /// 最多 256 条命名语句、256 KiB 元数据，关闭额外的流水线布局索引。
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_statements: 256,
            max_layout_hint_slots: 0,
            max_metadata_bytes: 256 * 1024,
        }
    }

    /// 校验语句限额。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.max_metadata_bytes == 0 && self.max_statements > 0 {
            return Err(Error::InvalidInput(
                "max_metadata_bytes must be non-zero when max_statements > 0",
            ));
        }
        Ok(())
    }
}

/// 单条查询执行与排空恢复的资源限额。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QueryLimits {
    /// 允许接收的最大数据行数。
    pub max_rows: usize,
    /// 允许接收的最大列数。
    pub max_columns: usize,
    /// 单次查询允许接收的数据行总字节数。
    pub max_row_bytes: usize,
    /// 每次查询、每个流水线成员或每项管理命令允许处理的控制帧数，包括握手应答、命令标签、行描述和异步通知。
    /// 批量预备与关闭按成员计，COPY 在整个命令期间累计。管理命令超限后连接须退役。
    /// 数据帧和结束边界 `ReadyForQuery` 不计入。
    pub max_control_messages: usize,
}

pub(crate) const CONTROL_LIMIT: &str = "query exceeded max_control_messages";

#[inline(always)]
pub(crate) fn charge_control(limit: usize, count: &mut usize) -> Option<Error> {
    if *count >= limit {
        return Some(Error::Limit(CONTROL_LIMIT));
    }
    *count += 1;
    None
}

#[inline]
pub(crate) fn count_control(limit: usize, count: &mut usize, tag: u8) -> Option<Error> {
    if matches!(tag, b'D' | b'd' | b'Z') {
        return None;
    }
    charge_control(limit, count)
}

impl QueryLimits {
    /// 校验单次查询或排空限额的合法性。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.max_control_messages == 0 {
            return Err(Error::InvalidInput(
                "query_limits.max_control_messages must be at least 1",
            ));
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn count_control(&self, count: &mut usize, tag: u8) -> Option<Error> {
        count_control(self.max_control_messages, count, tag)
    }

    /// 面向互联网短查询的显式预设（最多 4096 行 / 256 列 / 4 MiB 数据）。
    #[must_use]
    pub const fn short_queries() -> Self {
        Self {
            max_rows: 4096,
            max_columns: 256,
            max_row_bytes: 4 * 1024 * 1024,
            max_control_messages: 1024,
        }
    }

    /// 面向大批量结果流的显式预设（最多 100 万行 / 1024 列 / 256 MiB 数据）。
    #[must_use]
    pub const fn large_results() -> Self {
        Self {
            max_rows: 1_000_000,
            max_columns: 1024,
            max_row_bytes: 256 * 1024 * 1024,
            max_control_messages: 16_384,
        }
    }
}

/// 游标（Portal）单次拉取限额。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortalFetchLimits {
    /// 单次 `Execute` 请求服务端最多返回的行数（`0` 表示不设协议行数上限）。
    pub max_rows: u32,
    /// 本次拉取允许接收的总行字节数。
    pub max_row_bytes: usize,
}

impl PortalFetchLimits {
    /// 单次拉取使用给定行数上限，允许接收的行数据总量为 4 MiB。
    #[must_use]
    pub const fn batch(max_rows: u32) -> Self {
        Self {
            max_rows,
            max_row_bytes: 4 * 1024 * 1024,
        }
    }

    /// 校验单次游标拉取限额合法性：协议 `Execute` 行数上限须落入有符号 32 位非负范围。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.max_rows > i32::MAX.cast_unsigned() {
            return Err(Error::InvalidInput("portal max_rows exceeds i32::MAX"));
        }
        Ok(())
    }
}

/// `COPY FROM STDIN` 上传限额。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CopyInLimits {
    /// 单次批量提交允许的最大分片数。
    pub max_chunks: usize,
    /// 单次发送的数据包允许的最大线协议字节数，包含每条 `CopyData` 的 5 字节报文头。
    pub max_packet_bytes: usize,
}

impl CopyInLimits {
    /// 单批最多 1024 个分片，单包最多 256 KiB。
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_chunks: 1024,
            max_packet_bytes: 256 * 1024,
        }
    }

    /// 校验上传限额合法性：单批分片上限须大于 0，单包线协议上限至少容纳 5 字节 `CopyData` 帧头。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.max_chunks == 0 {
            return Err(Error::InvalidInput("copy_in max_chunks must be at least 1"));
        }
        if self.max_packet_bytes < 5 {
            return Err(Error::InvalidInput(
                "copy_in max_packet_bytes must be at least 5",
            ));
        }
        Ok(())
    }
}

/// `COPY TO STDOUT` 下载限额，适用于借用、回调、收集及提前结束读取。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CopyOutLimits {
    /// 单条 `CopyData` 允许的最大线协议字节数，包含 5 字节报文头。
    pub max_packet_bytes: usize,
    /// 本次下载的总载荷字节上限。
    pub max_total_bytes: usize,
}

impl CopyOutLimits {
    /// 单帧最多 256 KiB，总载荷最多 64 MiB。
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_packet_bytes: 256 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
        }
    }

    /// 校验下载限额合法性：单帧线协议上限至少容纳 5 字节 `CopyData` 帧头。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.max_packet_bytes < 5 {
            return Err(Error::InvalidInput(
                "copy_out max_packet_bytes must be at least 5",
            ));
        }
        Ok(())
    }
}

/// 已缓冲响应与待发队列的推进顺序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendPolicy {
    /// 即使接收缓冲已有完整帧也优先推进当前待发包，且在流水线即将阻塞等网前立即发布私有暂存请求，降低请求发送延迟并消除在途气泡。
    BeforeBufferedRead,
    /// 接收缓冲已有完整响应帧时先交付响应，并在流水线源持续可拉取且在途非空时保留未达合并水位的暂存请求，为后续请求创造更大批量合并机会。
    CoalesceBuffered,
}

/// `TCP_NODELAY` 开关策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpNoDelay {
    /// 保留操作系统默认设置。
    SystemManaged,
    /// 开启 `TCP_NODELAY`（关闭 Nagle 算法），降低小请求延迟。
    Enabled,
    /// 关闭 `TCP_NODELAY`（启用 Nagle 算法），由内核合并小包。
    Disabled,
}

/// 跨平台 TCP Keepalive 配置（经由 `socket2::TcpKeepalive` 生效）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpKeepalive {
    /// 空闲多久后开始发送探测包。
    pub idle: Duration,
    /// 探测包之间的重发间隔，具体精度由操作系统决定。显式设置时平台必须支持。
    pub interval: Option<Duration>,
    /// 连续多少次无响应后判定断链。显式设置时操作系统须支持 `TCP_KEEPCNT`。
    pub retries: Option<u32>,
}

impl TcpKeepalive {
    /// 以空闲时间构造 Keepalive 配置。
    #[must_use]
    pub const fn new(idle: Duration) -> Self {
        Self {
            idle,
            interval: None,
            retries: None,
        }
    }

    /// 设置探测重发间隔。
    #[must_use]
    pub const fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = Some(interval);
        self
    }

    /// 设置最大探测重试次数。
    #[must_use]
    pub const fn with_retries(mut self, retries: u32) -> Self {
        self.retries = Some(retries);
        self
    }

    #[inline]
    const fn invalid_reason(&self) -> Option<&'static str> {
        if self.idle.is_zero() || matches!(self.interval, Some(value) if value.is_zero()) {
            return Some("TCP keepalive durations must be positive");
        }
        if matches!(self.retries, Some(value) if value == 0 || value > i32::MAX.cast_unsigned()) {
            return Some("TCP keepalive retries must fit a positive i32");
        }
        None
    }

    /// 校验 Keepalive 参数均为正数且重试次数不超过 `i32::MAX`。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if let Some(msg) = self.invalid_reason() {
            return Err(Error::InvalidInput(msg));
        }
        Ok(())
    }
}

/// 跨平台套接字内核接收/发送缓冲区策略（在建连握手前设置）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketBufferPolicy {
    /// 沿用内核自动调优策略。
    SystemManaged,
    /// 在建连前显式请求指定字节数（范围 `1..=i32::MAX`）。
    RequestBytes(NonZeroU32),
}

impl SocketBufferPolicy {
    #[inline]
    const fn invalid_reason(&self) -> Option<&'static str> {
        if let Self::RequestBytes(bytes) = *self
            && bytes.get() > i32::MAX.cast_unsigned()
        {
            return Some("socket buffer size must be within 1..=i32::MAX bytes");
        }
        None
    }

    /// 校验缓冲字节数不超过 `i32::MAX`。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if let Some(msg) = self.invalid_reason() {
            return Err(Error::InvalidInput(msg));
        }
        Ok(())
    }
}

/// 建连后立即回读的套接字内核缓冲区快照（不含套接字所有权）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketBufferSnapshot {
    /// 显式请求的接收缓冲区字节数（若启用）。
    pub requested_recv_bytes: Option<usize>,
    /// 建连后内核实际报告的 `SO_RCVBUF` 字节数。
    pub actual_recv_bytes: usize,
    /// 显式请求的发送缓冲区字节数（若启用）。
    pub requested_send_bytes: Option<usize>,
    /// 建连后内核实际报告的 `SO_SNDBUF` 字节数。
    pub actual_send_bytes: usize,
}

/// 完成式连接的接收策略。
///
/// 跨平台统一暴露该类型；在支持 Linux `io_uring` 多发射的运行环境下按偏好启用，
/// 在其他平台或运行时不支持时自动回退为单次接收。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiveMode {
    /// 每次提交单个接收操作。
    SingleShot,
    /// 在 Linux `io_uring` 传输（明文 TCP、Unix 域套接字与无缓冲 TLS）上优先使用多发射接收。
    /// 缓冲池暂时耗尽时本次使用单次接收；非 Linux 平台、运行时/内核不支持或接收流反复提前结束时使用单次接收。
    PreferMultishot,
}

/// TCP 数据连接的套接字与发送调度选项。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpOptions {
    /// `TCP_NODELAY` 策略。
    pub no_delay: TcpNoDelay,
    /// 发送与已缓冲读取的推进顺序策略。
    pub send_policy: SendPolicy,
    /// 可选 TCP Keepalive 配置，用于 NAT/负载均衡后的长连接死链探测。
    pub keepalive: Option<TcpKeepalive>,
    /// 内核 `SO_RCVBUF` 策略。
    pub recv_buffer: SocketBufferPolicy,
    /// 内核 `SO_SNDBUF` 策略。
    pub send_buffer: SocketBufferPolicy,
    /// TCP / TLS 连接的接收策略。
    pub receive_mode: ReceiveMode,
}

impl TcpOptions {
    /// 显式指定 `TCP_NODELAY` 与发送推进策略构造 TCP 套接字选项。
    ///
    /// 其余可选项初始化为不启用 Keepalive、内核自动管理收发缓冲区（[`SocketBufferPolicy::SystemManaged`]）
    /// 与单次接收模式（[`ReceiveMode::SingleShot`]），可通过对应 `with_*` 方法覆盖。
    #[must_use]
    pub const fn new(no_delay: TcpNoDelay, send_policy: SendPolicy) -> Self {
        Self {
            no_delay,
            send_policy,
            keepalive: None,
            recv_buffer: SocketBufferPolicy::SystemManaged,
            send_buffer: SocketBufferPolicy::SystemManaged,
            receive_mode: ReceiveMode::SingleShot,
        }
    }

    /// 低延迟预设：开启 `TCP_NODELAY`，采用 [`SendPolicy::BeforeBufferedRead`] 优先推进待发请求，
    /// 适合单在途短查询、慢查询与跨可用区高 RTT 交互场景。
    #[must_use]
    pub const fn low_latency() -> Self {
        Self::new(TcpNoDelay::Enabled, SendPolicy::BeforeBufferedRead)
    }

    /// 高吞吐流水线预设：开启 `TCP_NODELAY`，采用 [`SendPolicy::CoalesceBuffered`] 允许跨帧与按合并水位批量发送，
    /// 适合高深度持续流水线（如 `max_inflight >= 8`）以摊薄发送系统调用与 TCP 小包开销。
    #[must_use]
    pub const fn high_throughput() -> Self {
        Self::new(TcpNoDelay::Enabled, SendPolicy::CoalesceBuffered)
    }

    /// 设置 TCP Keepalive。
    #[must_use]
    pub const fn with_keepalive(mut self, keepalive: TcpKeepalive) -> Self {
        self.keepalive = Some(keepalive);
        self
    }

    /// 设置内核 `SO_RCVBUF` 策略。
    #[must_use]
    pub const fn with_recv_buffer(mut self, policy: SocketBufferPolicy) -> Self {
        self.recv_buffer = policy;
        self
    }

    /// 设置内核 `SO_SNDBUF` 策略。
    #[must_use]
    pub const fn with_send_buffer(mut self, policy: SocketBufferPolicy) -> Self {
        self.send_buffer = policy;
        self
    }

    /// 覆盖 `TCP_NODELAY` 策略。
    #[must_use]
    pub const fn with_no_delay(mut self, no_delay: TcpNoDelay) -> Self {
        self.no_delay = no_delay;
        self
    }

    /// 覆盖发送推进策略。
    #[must_use]
    pub const fn with_send_policy(mut self, send_policy: SendPolicy) -> Self {
        self.send_policy = send_policy;
        self
    }

    /// 选择完成式 TCP / TLS 连接的接收策略。
    #[must_use]
    pub const fn with_receive_mode(mut self, mode: ReceiveMode) -> Self {
        self.receive_mode = mode;
        self
    }

    /// 校验全部套接字参数。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if let Some(msg) = self.recv_buffer.invalid_reason() {
            return Err(Error::InvalidInput(msg));
        }
        if let Some(msg) = self.send_buffer.invalid_reason() {
            return Err(Error::InvalidInput(msg));
        }
        if let Some(keepalive) = self.keepalive
            && let Some(msg) = keepalive.invalid_reason()
        {
            return Err(Error::InvalidInput(msg));
        }
        Ok(())
    }
}

/// Unix 域套接字数据连接的缓冲区与发送调度选项。
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnixOptions {
    /// 发送与已缓冲读取的推进顺序策略。
    pub send_policy: SendPolicy,
    /// 内核 `SO_RCVBUF` 策略。
    pub recv_buffer: SocketBufferPolicy,
    /// 内核 `SO_SNDBUF` 策略。
    pub send_buffer: SocketBufferPolicy,
    /// 明文完成式 Unix 域套接字接收策略（Linux 上支持 [`ReceiveMode::PreferMultishot`]，其他 Unix 平台自动回退为单次接收）。
    pub receive_mode: ReceiveMode,
}

#[cfg(unix)]
impl UnixOptions {
    /// 显式指定发送推进策略构造 Unix 域套接字选项。
    ///
    /// 内核收发缓冲区初始化为 [`SocketBufferPolicy::SystemManaged`]，接收模式初始化为
    /// [`ReceiveMode::SingleShot`]，可通过对应 `with_*` 方法覆盖。
    #[must_use]
    pub const fn new(send_policy: SendPolicy) -> Self {
        Self {
            send_policy,
            recv_buffer: SocketBufferPolicy::SystemManaged,
            send_buffer: SocketBufferPolicy::SystemManaged,
            receive_mode: ReceiveMode::SingleShot,
        }
    }

    /// 低延迟预设：采用 [`SendPolicy::BeforeBufferedRead`] 优先推进待发请求，
    /// 适合单在途短查询与交互式事务场景。
    #[must_use]
    pub const fn low_latency() -> Self {
        Self::new(SendPolicy::BeforeBufferedRead)
    }

    /// 高吞吐流水线预设：采用 [`SendPolicy::CoalesceBuffered`] 允许跨帧与按合并水位批量发送，
    /// 适合高深度持续流水线以摊薄发送系统调用开销。
    #[must_use]
    pub const fn high_throughput() -> Self {
        Self::new(SendPolicy::CoalesceBuffered)
    }

    /// 覆盖发送推进策略。
    #[must_use]
    pub const fn with_send_policy(mut self, send_policy: SendPolicy) -> Self {
        self.send_policy = send_policy;
        self
    }

    /// 设置内核 `SO_RCVBUF` 策略。
    #[must_use]
    pub const fn with_recv_buffer(mut self, policy: SocketBufferPolicy) -> Self {
        self.recv_buffer = policy;
        self
    }

    /// 设置内核 `SO_SNDBUF` 策略。
    #[must_use]
    pub const fn with_send_buffer(mut self, policy: SocketBufferPolicy) -> Self {
        self.send_buffer = policy;
        self
    }

    /// 选择明文完成式 Unix 连接的接收策略。
    #[must_use]
    pub const fn with_receive_mode(mut self, mode: ReceiveMode) -> Self {
        self.receive_mode = mode;
        self
    }

    /// 校验全部套接字参数。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if let Some(msg) = self.recv_buffer.invalid_reason() {
            return Err(Error::InvalidInput(msg));
        }
        if let Some(msg) = self.send_buffer.invalid_reason() {
            return Err(Error::InvalidInput(msg));
        }
        Ok(())
    }
}

/// PostgreSQL 19 认证策略。
///
/// 密码与 OAuth 令牌在内部使用 [`Zeroizing`] 持有，释放时自动执行抗优化内存清零。
#[derive(Clone, PartialEq, Eq)]
pub enum AuthenticationPolicy {
    /// 使用 `SCRAM-SHA-256` 认证，不要求通道绑定。
    ScramSha256 {
        /// 用户密码（经 RFC 4013 `SASLprep` 规范化后参与 PBKDF2）。
        password: Zeroizing<String>,
        /// 允许服务端要求的最大 PBKDF2 迭代次数（防止恶意服务端触发 CPU 拒绝服务）。
        max_iterations: u32,
    },
    /// 强制使用 `SCRAM-SHA-256-PLUS`（要求 TLS 通道绑定，拒绝降级）。
    ScramSha256Plus {
        /// 用户密码。
        password: Zeroizing<String>,
        /// 允许的最大 PBKDF2 迭代次数。
        max_iterations: u32,
    },
    /// 当 TLS 通道绑定可用且服务端通告 `-PLUS` 时优先 `SCRAM-SHA-256-PLUS`，否则使用 `SCRAM-SHA-256`。
    ScramSha256Auto {
        /// 用户密码。
        password: Zeroizing<String>,
        /// 允许的最大 PBKDF2 迭代次数。
        max_iterations: u32,
    },
    /// 通过 TLS 发送 OAuth 2.0 访问令牌，使用 RFC 7628 的 `OAUTHBEARER` 机制。
    OAuthBearer {
        /// 符合 RFC 6750 §2.1 的 Bearer 访问令牌。
        token: Zeroizing<String>,
        /// 可选 GS2/KV `host` 声明。
        host: Option<String>,
        /// 可选 GS2/KV `port` 声明（须为 `1..=65535`）。
        port: Option<u16>,
    },
    /// 仅允许服务端直接返回 `AuthenticationOk`（如信任认证、Unix peer 或 mTLS 证书认证）。
    AllowAuthenticationOk,
}

/// SCRAM 默认允许的最大 PBKDF2 迭代次数上限。
pub const DEFAULT_SCRAM_MAX_ITERATIONS: u32 = 100_000;

/// 无通道绑定 `SCRAM-SHA-256` 最小前端帧长（`SASLInitialResponse` 55 字节，终包 `SASLResponse` `c=biws,r=<25B>,p=<44B>` 含 5 字节帧头共 86 字节）。
const MIN_SCRAM_SHA256_FRAME_LEN: usize = 86;
/// 带 `tls-server-end-point` 通道绑定的 `SCRAM-SHA-256-PLUS` 最小前端帧长（`SASLInitialResponse` 81 字节，终包含最短 SHA-224 摘要 Base64 `72B` 共 154 字节）。
const MIN_SCRAM_SHA256_PLUS_FRAME_LEN: usize = 154;

pub(crate) fn oauth_payload_len(token: &str, host: Option<&str>, port: Option<u16>) -> usize {
    let host_bytes = host.map_or(0, |value| value.len().saturating_add(b"host=\x01".len()));
    let port_bytes = port.map_or(0, |value| {
        let digits = value.checked_ilog10().unwrap_or(0) + 1;
        b"port=\x01".len() + usize::try_from(digits).unwrap_or(5)
    });
    b"n,,\x01auth=Bearer \x01\x01"
        .len()
        .saturating_add(token.len())
        .saturating_add(host_bytes)
        .saturating_add(port_bytes)
}

impl AuthenticationPolicy {
    fn validate_credentials(&self, max_bytes: usize) -> Result<(), Error> {
        match self {
            Self::ScramSha256 {
                max_iterations: 0, ..
            }
            | Self::ScramSha256Plus {
                max_iterations: 0, ..
            }
            | Self::ScramSha256Auto {
                max_iterations: 0, ..
            } => Err(Error::InvalidInput("SCRAM max_iterations must be positive")),
            Self::ScramSha256 { .. } | Self::ScramSha256Auto { .. } => {
                if max_bytes < MIN_SCRAM_SHA256_FRAME_LEN {
                    return Err(Error::Limit("frontend request exceeds max_request_len"));
                }
                Ok(())
            }
            Self::ScramSha256Plus { .. } => {
                if max_bytes < MIN_SCRAM_SHA256_PLUS_FRAME_LEN {
                    return Err(Error::Limit("frontend request exceeds max_request_len"));
                }
                Ok(())
            }
            Self::OAuthBearer { token, host, port } => {
                let token_body = token.trim_end_matches('=');
                if token_body.is_empty()
                    || !token_body.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
                    })
                {
                    return Err(Error::InvalidInput("invalid OAUTHBEARER token bytes"));
                }
                if host
                    .as_ref()
                    .is_some_and(|h| h.is_empty() || !h.bytes().all(|b| b.is_ascii_graphic()))
                {
                    return Err(Error::InvalidInput("invalid OAUTHBEARER host"));
                }
                if matches!(port, Some(0)) {
                    return Err(Error::InvalidInput("invalid OAUTHBEARER port"));
                }
                let payload = oauth_payload_len(token, host.as_deref(), *port);
                let (_, bytes) = crate::wire::frontend::sasl_initial_size("OAUTHBEARER", payload)?;
                if bytes > max_bytes {
                    return Err(Error::Limit("OAUTHBEARER response exceeds max_request_len"));
                }
                Ok(())
            }
            Self::AllowAuthenticationOk => Ok(()),
        }
    }

    fn validate_plaintext(&self) -> Result<(), Error> {
        match self {
            Self::OAuthBearer { .. } => Err(Error::InvalidInput("OAUTHBEARER requires TLS")),
            Self::ScramSha256Plus { .. } => {
                Err(Error::InvalidInput("SCRAM-SHA-256-PLUS requires TLS"))
            }
            Self::ScramSha256 { .. }
            | Self::ScramSha256Auto { .. }
            | Self::AllowAuthenticationOk => Ok(()),
        }
    }

    /// 构造默认迭代上限（`100_000`）的 `SCRAM-SHA-256` 策略。
    #[must_use]
    pub fn scram_sha256(password: impl Into<String>) -> Self {
        Self::ScramSha256 {
            password: Zeroizing::new(password.into()),
            max_iterations: DEFAULT_SCRAM_MAX_ITERATIONS,
        }
    }

    /// 构造默认迭代上限（`100_000`）的 `SCRAM-SHA-256-PLUS` 策略。
    #[must_use]
    pub fn scram_sha256_plus(password: impl Into<String>) -> Self {
        Self::ScramSha256Plus {
            password: Zeroizing::new(password.into()),
            max_iterations: DEFAULT_SCRAM_MAX_ITERATIONS,
        }
    }

    /// 构造默认迭代上限（`100_000`）的自动协商 SCRAM 策略。
    #[must_use]
    pub fn scram_sha256_auto(password: impl Into<String>) -> Self {
        Self::ScramSha256Auto {
            password: Zeroizing::new(password.into()),
            max_iterations: DEFAULT_SCRAM_MAX_ITERATIONS,
        }
    }

    /// 构造 PostgreSQL 19 `OAUTHBEARER` 策略。
    #[must_use]
    pub fn oauth_bearer(token: impl Into<String>) -> Self {
        Self::OAuthBearer {
            token: Zeroizing::new(token.into()),
            host: None,
            port: None,
        }
    }

    /// 构造带 `host`/`port` 声明的 `OAUTHBEARER` 策略。
    #[must_use]
    pub fn oauth_bearer_with_endpoint(
        token: impl Into<String>,
        host: Option<String>,
        port: Option<u16>,
    ) -> Self {
        Self::OAuthBearer {
            token: Zeroizing::new(token.into()),
            host,
            port,
        }
    }

    /// 更新 SCRAM 认证策略允许的最大 PBKDF2 迭代次数；非 SCRAM 策略保持不变。
    #[must_use]
    pub fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        match &mut self {
            Self::ScramSha256 {
                max_iterations: current,
                ..
            }
            | Self::ScramSha256Plus {
                max_iterations: current,
                ..
            }
            | Self::ScramSha256Auto {
                max_iterations: current,
                ..
            } => *current = max_iterations,
            Self::OAuthBearer { .. } | Self::AllowAuthenticationOk => {}
        }
        self
    }
}

impl fmt::Debug for AuthenticationPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScramSha256 { max_iterations, .. } => f
                .debug_struct("ScramSha256")
                .field("password", &"<redacted>")
                .field("max_iterations", max_iterations)
                .finish(),
            Self::ScramSha256Plus { max_iterations, .. } => f
                .debug_struct("ScramSha256Plus")
                .field("password", &"<redacted>")
                .field("max_iterations", max_iterations)
                .finish(),
            Self::ScramSha256Auto { max_iterations, .. } => f
                .debug_struct("ScramSha256Auto")
                .field("password", &"<redacted>")
                .field("max_iterations", max_iterations)
                .finish(),
            Self::OAuthBearer { .. } => f
                .debug_struct("OAuthBearer")
                .field("token", &"<redacted>")
                .finish_non_exhaustive(),
            Self::AllowAuthenticationOk => f.write_str("AllowAuthenticationOk"),
        }
    }
}

/// 启动握手与会话参数缓存的独立限额，各项均包含边界值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionLimits {
    /// 启动期间允许处理的后端帧总数，包括认证与最终 `ReadyForQuery`。
    pub max_startup_messages: usize,
    /// 缓存的不同 `ParameterStatus` 名称数。
    pub max_parameters: usize,
    /// 全部缓存的参数名称与当前值的 UTF-8 字节数之和。
    pub max_parameter_bytes: usize,
}

impl SessionLimits {
    /// 启动期间最多 256 条消息，参数缓存最多保留 128 个键、64 KiB 名称和值。
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_startup_messages: 256,
            max_parameters: 128,
            max_parameter_bytes: 64 * 1024,
        }
    }

    /// 校验会话启动限额合法性：允许缓存参数条数大于 0 时，总字节上限亦须大于 0。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.max_startup_messages == 0 {
            return Err(Error::InvalidInput(
                "max_startup_messages must be at least 1",
            ));
        }
        if self.max_parameters > 0 && self.max_parameter_bytes == 0 {
            return Err(Error::InvalidInput(
                "session_limits.max_parameter_bytes must be non-zero when max_parameters > 0",
            ));
        }
        Ok(())
    }
}

/// 监听器尚未交付的通知预算，达到上限后仍可直接读取下一条通知。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ListenerLimits {
    /// LISTEN 或 UNLISTEN 命令等待确认时，最多缓冲的通知条数。
    pub max_notifications: usize,
    /// 已缓冲通知的通道名与载荷的 UTF-8 字节数之和。
    pub max_notification_bytes: usize,
}

impl ListenerLimits {
    /// 最多缓存 1024 条待交付通知，通道名和载荷合计最多 1 MiB。
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_notifications: 1024,
            max_notification_bytes: 1024 * 1024,
        }
    }

    /// 校验监听积压限额合法性：允许缓存通知条数大于 0 时，总字节上限亦须大于 0。
    #[inline]
    pub const fn validate(&self) -> Result<(), Error> {
        if self.max_notifications > 0 && self.max_notification_bytes == 0 {
            return Err(Error::InvalidInput(
                "listener_limits.max_notification_bytes must be non-zero when max_notifications > 0",
            ));
        }
        Ok(())
    }
}

/// 常规查询连接接收到异步通知时的处理方式。专用监听器使用 [`ListenerLimits`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationPolicy {
    /// 忽略新通知，不为其分配队列或复制载荷。
    Ignore,
    /// 保留最近收到的指定条数。满载后取代最旧的一条。
    KeepLatest(NonZeroUsize),
    /// 保留指定条数；下一条无法入队时返回限额错误并退役连接。已入队通知仍可取出。
    FailOnOverflow(NonZeroUsize),
}

/// 连接级通用执行与资源策略。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ConnectionOptions {
    /// 启动消息与整个会话期间的参数缓存预算。
    pub session_limits: SessionLimits,
    /// 监听模式下的通知积压上限。
    pub listener_limits: ListenerLimits,
    /// 协议帧收发与请求编码限额。
    pub wire_limits: WireLimits,
    /// 预备语句注册表限额。
    pub statement_limits: StatementLimits,
    /// 默认查询执行限额（可按单次查询覆盖）。
    pub query_limits: QueryLimits,
    /// 默认协作调度策略（可按单次查询或流水线覆盖）。
    pub scheduling: ExecutionScheduling,
    /// 默认本地错误处置策略（可按单次操作覆盖）。
    pub default_on_error: OnError,
    /// 常规查询期间收到通知时的保留与溢出策略。
    pub notification_policy: NotificationPolicy,
    /// 附加的 PostgreSQL 启动参数（例如 `application_name`、`options`、`_pq_.*`）。
    pub startup_parameters: Vec<(String, String)>,
}

impl fmt::Debug for ConnectionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionOptions")
            .field("session_limits", &self.session_limits)
            .field("listener_limits", &self.listener_limits)
            .field("wire_limits", &self.wire_limits)
            .field("statement_limits", &self.statement_limits)
            .field("query_limits", &self.query_limits)
            .field("scheduling", &self.scheduling)
            .field("default_on_error", &self.default_on_error)
            .field("notification_policy", &self.notification_policy)
            .field("startup_parameter_count", &self.startup_parameters.len())
            .finish_non_exhaustive()
    }
}

impl ConnectionOptions {
    /// 显式构造连接级配置。
    ///
    /// 会话限额默认采用 [`SessionLimits::standard`]，监听限额默认采用 [`ListenerLimits::standard`]，
    /// 常规查询连接默认采用 [`NotificationPolicy::Ignore`]（不保留带外 `NOTIFY`），均可通过对应 `with_*` 覆盖。
    #[must_use]
    pub const fn new(
        wire_limits: WireLimits,
        statement_limits: StatementLimits,
        query_limits: QueryLimits,
        scheduling: ExecutionScheduling,
        default_on_error: OnError,
    ) -> Self {
        Self {
            session_limits: SessionLimits::standard(),
            listener_limits: ListenerLimits::standard(),
            wire_limits,
            statement_limits,
            query_limits,
            scheduling,
            default_on_error,
            notification_policy: NotificationPolicy::Ignore,
            startup_parameters: Vec::new(),
        }
    }

    /// 面向典型互联网短查询服务的显式推荐起点：
    /// [`WireLimits::standard`]、[`StatementLimits::standard`]、[`QueryLimits::short_queries`]、
    /// `ExecutionScheduling::Cooperative { max_work_per_turn: 64 }`、[`OnError::DrainToReady`]
    /// 以及 [`NotificationPolicy::Ignore`]。
    #[must_use]
    pub const fn internet_service() -> Self {
        Self::new(
            WireLimits::standard(),
            StatementLimits::standard(),
            QueryLimits::short_queries(),
            ExecutionScheduling::Cooperative {
                max_work_per_turn: NonZeroUsize::MIN.saturating_add(63),
            },
            OnError::DrainToReady,
        )
    }

    /// 设置协议帧收发与请求编码限额。
    #[must_use]
    pub const fn with_wire_limits(mut self, limits: WireLimits) -> Self {
        self.wire_limits = limits;
        self
    }

    /// 设置预备语句注册表限额。
    #[must_use]
    pub const fn with_statement_limits(mut self, limits: StatementLimits) -> Self {
        self.statement_limits = limits;
        self
    }

    /// 设置默认查询执行限额。
    #[must_use]
    pub const fn with_query_limits(mut self, limits: QueryLimits) -> Self {
        self.query_limits = limits;
        self
    }

    /// 设置默认协作调度策略。
    #[must_use]
    pub const fn with_scheduling(mut self, scheduling: ExecutionScheduling) -> Self {
        self.scheduling = scheduling;
        self
    }

    /// 设置默认本地错误处置策略。
    #[must_use]
    pub const fn with_default_on_error(mut self, on_error: OnError) -> Self {
        self.default_on_error = on_error;
        self
    }

    /// 设置启动握手与会话参数缓存限额。
    #[must_use]
    pub const fn with_session_limits(mut self, limits: SessionLimits) -> Self {
        self.session_limits = limits;
        self
    }

    /// 设置监听模式下的通知积压上限。
    #[must_use]
    pub const fn with_listener_limits(mut self, limits: ListenerLimits) -> Self {
        self.listener_limits = limits;
        self
    }

    /// 附加一条启动参数（如 `application_name` 或 `options`）。
    #[must_use]
    pub fn with_startup_parameter(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.startup_parameters.push((name.into(), value.into()));
        self
    }

    /// 设置常规连接接收新通知时的保留策略。
    #[must_use]
    pub const fn with_notification_policy(mut self, policy: NotificationPolicy) -> Self {
        self.notification_policy = policy;
        self
    }

    fn validate_limits(&self) -> Result<(), Error> {
        self.session_limits.validate()?;
        self.listener_limits.validate()?;
        self.wire_limits.validate()?;
        self.statement_limits.validate()?;
        self.query_limits.validate()?;
        Ok(())
    }

    /// 校验各资源限额，并按最短合法 `user`/`database` 下界预检扩展启动参数的键名、嵌入式 NUL、重复键与包长约束；含实际 `user`/`database` 的完整启动包长度由连接配置 `validate` 或建连时复核。
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_limits()?;
        crate::wire::validate_startup_extra_parameters(
            &self.startup_parameters,
            self.wire_limits.max_request_len,
        )?;
        Ok(())
    }
}

/// 明文 TCP 连接配置。
#[derive(Clone, PartialEq, Eq)]
pub struct TcpConfig {
    /// 目标 PostgreSQL 地址。
    pub endpoint: SocketAddr,
    /// 数据库用户名（不可为空）。
    pub user: String,
    /// 目标数据库名。
    pub database: String,
    /// 认证策略。
    pub auth: AuthenticationPolicy,
    /// TCP 套接字与发送顺序策略。
    pub tcp: TcpOptions,
    /// 协议限额、调度与启动参数。
    pub options: ConnectionOptions,
}

impl fmt::Debug for TcpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpConfig")
            .field("auth", &self.auth)
            .field("tcp", &self.tcp)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl TcpConfig {
    /// 构造明文 TCP 连接配置。
    #[must_use]
    pub fn new(
        endpoint: SocketAddr,
        user: impl Into<String>,
        database: impl Into<String>,
        auth: AuthenticationPolicy,
        tcp: TcpOptions,
        options: ConnectionOptions,
    ) -> Self {
        Self {
            endpoint,
            user: user.into(),
            database: database.into(),
            auth,
            tcp,
            options,
        }
    }

    /// 覆盖认证策略。
    #[must_use]
    #[inline]
    pub fn with_auth(mut self, auth: AuthenticationPolicy) -> Self {
        self.auth = auth;
        self
    }

    /// 覆盖 TCP 套接字与发送顺序策略。
    #[must_use]
    #[inline]
    pub const fn with_tcp(mut self, tcp: TcpOptions) -> Self {
        self.tcp = tcp;
        self
    }

    /// 覆盖 `TCP_NODELAY` 策略。
    #[must_use]
    #[inline]
    pub const fn with_no_delay(mut self, no_delay: TcpNoDelay) -> Self {
        self.tcp.no_delay = no_delay;
        self
    }

    /// 设置 TCP Keepalive。
    #[must_use]
    #[inline]
    pub const fn with_keepalive(mut self, keepalive: TcpKeepalive) -> Self {
        self.tcp.keepalive = Some(keepalive);
        self
    }

    /// 选择 TCP 连接的发送顺序策略。
    #[must_use]
    #[inline]
    pub const fn with_send_policy(mut self, send_policy: SendPolicy) -> Self {
        self.tcp.send_policy = send_policy;
        self
    }

    /// 设置内核 `SO_RCVBUF` 策略。
    #[must_use]
    #[inline]
    pub const fn with_recv_buffer(mut self, recv_buffer: SocketBufferPolicy) -> Self {
        self.tcp.recv_buffer = recv_buffer;
        self
    }

    /// 设置内核 `SO_SNDBUF` 策略。
    #[must_use]
    #[inline]
    pub const fn with_send_buffer(mut self, send_buffer: SocketBufferPolicy) -> Self {
        self.tcp.send_buffer = send_buffer;
        self
    }

    /// 选择完成式 TCP 连接的接收策略。
    #[must_use]
    #[inline]
    pub const fn with_receive_mode(mut self, receive_mode: ReceiveMode) -> Self {
        self.tcp.receive_mode = receive_mode;
        self
    }

    /// 覆盖连接级限额、调度与启动参数配置。
    #[must_use]
    #[inline]
    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    /// 校验配置及完整启动参数，校验期间不打开套接字。
    #[inline]
    pub fn validate(&self) -> Result<(), Error> {
        self.checked_startup().map(|_| ())
    }

    pub(crate) fn checked_startup(&self) -> Result<CheckedStartup<'_>, Error> {
        self.tcp.validate()?;
        self.auth.validate_plaintext()?;
        self.options.validate_limits()?;
        self.auth
            .validate_credentials(self.options.wire_limits.max_request_len)?;
        CheckedStartup::new(
            &self.user,
            &self.database,
            &self.options.startup_parameters,
            self.options.wire_limits.max_request_len,
        )
    }
}

/// TLS over TCP 连接配置。
#[cfg(feature = "tls-custom")]
#[derive(Clone)]
pub struct TlsConnectConfig {
    /// 目标 PostgreSQL 地址。
    pub endpoint: SocketAddr,
    /// 数据库用户名（不可为空）。
    pub user: String,
    /// 目标数据库名。
    pub database: String,
    /// 认证策略。
    pub auth: AuthenticationPolicy,
    /// 已验证的 TLS 配置。
    pub tls: TlsConfig,
    /// TCP 套接字与发送顺序策略。
    pub tcp: TcpOptions,
    /// 协议限额、调度与启动参数。
    pub options: ConnectionOptions,
}

#[cfg(feature = "tls-custom")]
impl fmt::Debug for TlsConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnectConfig")
            .field("auth", &self.auth)
            .field("tls", &self.tls)
            .field("tcp", &self.tcp)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "tls-custom")]
impl TlsConnectConfig {
    /// 构造 TLS 连接配置。
    #[must_use]
    pub fn new(
        endpoint: SocketAddr,
        user: impl Into<String>,
        database: impl Into<String>,
        auth: AuthenticationPolicy,
        tls: TlsConfig,
        tcp: TcpOptions,
        options: ConnectionOptions,
    ) -> Self {
        Self {
            endpoint,
            user: user.into(),
            database: database.into(),
            auth,
            tls,
            tcp,
            options,
        }
    }

    /// 覆盖认证策略。
    #[must_use]
    #[inline]
    pub fn with_auth(mut self, auth: AuthenticationPolicy) -> Self {
        self.auth = auth;
        self
    }

    /// 覆盖 TLS 客户端配置。
    #[must_use]
    #[inline]
    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.tls = tls;
        self
    }

    /// 覆盖 TCP 套接字与发送顺序策略。
    #[must_use]
    #[inline]
    pub const fn with_tcp(mut self, tcp: TcpOptions) -> Self {
        self.tcp = tcp;
        self
    }

    /// 覆盖 `TCP_NODELAY` 策略。
    #[must_use]
    #[inline]
    pub const fn with_no_delay(mut self, no_delay: TcpNoDelay) -> Self {
        self.tcp.no_delay = no_delay;
        self
    }

    /// 设置 TCP Keepalive。
    #[must_use]
    #[inline]
    pub const fn with_keepalive(mut self, keepalive: TcpKeepalive) -> Self {
        self.tcp.keepalive = Some(keepalive);
        self
    }

    /// 选择 TLS 连接的发送顺序策略。
    #[must_use]
    #[inline]
    pub const fn with_send_policy(mut self, send_policy: SendPolicy) -> Self {
        self.tcp.send_policy = send_policy;
        self
    }

    /// 设置内核 `SO_RCVBUF` 策略。
    #[must_use]
    #[inline]
    pub const fn with_recv_buffer(mut self, recv_buffer: SocketBufferPolicy) -> Self {
        self.tcp.recv_buffer = recv_buffer;
        self
    }

    /// 设置内核 `SO_SNDBUF` 策略。
    #[must_use]
    #[inline]
    pub const fn with_send_buffer(mut self, send_buffer: SocketBufferPolicy) -> Self {
        self.tcp.send_buffer = send_buffer;
        self
    }

    /// 选择完成式 TLS 连接的接收策略。
    #[must_use]
    #[inline]
    pub const fn with_receive_mode(mut self, receive_mode: ReceiveMode) -> Self {
        self.tcp.receive_mode = receive_mode;
        self
    }

    /// 覆盖连接级限额、调度与启动参数配置。
    #[must_use]
    #[inline]
    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    /// 校验配置及完整启动参数，校验期间不打开套接字。
    #[inline]
    pub fn validate(&self) -> Result<(), Error> {
        self.checked_startup().map(|_| ())
    }

    pub(crate) fn checked_startup(&self) -> Result<CheckedStartup<'_>, Error> {
        self.tls.options().validate()?;
        self.tcp.validate()?;
        self.options.validate_limits()?;
        self.auth
            .validate_credentials(self.options.wire_limits.max_request_len)?;
        CheckedStartup::new(
            &self.user,
            &self.database,
            &self.options.startup_parameters,
            self.options.wire_limits.max_request_len,
        )
    }
}

/// Unix 域套接字连接配置。
#[cfg(unix)]
#[derive(Clone, PartialEq, Eq)]
pub struct UnixConfig {
    /// Unix 套接字文件路径。
    pub path: PathBuf,
    /// 数据库用户名（不可为空）。
    pub user: String,
    /// 目标数据库名。
    pub database: String,
    /// 认证策略。
    pub auth: AuthenticationPolicy,
    /// Unix 域套接字缓冲区与发送调度选项。
    pub unix: UnixOptions,
    /// 协议限额、调度与启动参数。
    pub options: ConnectionOptions,
}

#[cfg(unix)]
impl fmt::Debug for UnixConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixConfig")
            .field("auth", &self.auth)
            .field("unix", &self.unix)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
impl UnixConfig {
    /// 构造 Unix 域套接字连接配置。
    #[must_use]
    pub fn new(
        path: impl Into<PathBuf>,
        user: impl Into<String>,
        database: impl Into<String>,
        auth: AuthenticationPolicy,
        unix: UnixOptions,
        options: ConnectionOptions,
    ) -> Self {
        Self {
            path: path.into(),
            user: user.into(),
            database: database.into(),
            auth,
            unix,
            options,
        }
    }

    /// 覆盖认证策略。
    #[must_use]
    #[inline]
    pub fn with_auth(mut self, auth: AuthenticationPolicy) -> Self {
        self.auth = auth;
        self
    }

    /// 覆盖 Unix 域套接字缓冲区与发送调度选项。
    #[must_use]
    #[inline]
    pub const fn with_unix(mut self, unix: UnixOptions) -> Self {
        self.unix = unix;
        self
    }

    /// 选择 Unix 套接字连接的发送顺序策略。
    #[must_use]
    #[inline]
    pub const fn with_send_policy(mut self, send_policy: SendPolicy) -> Self {
        self.unix.send_policy = send_policy;
        self
    }

    /// 设置内核 `SO_RCVBUF` 策略。
    #[must_use]
    #[inline]
    pub const fn with_recv_buffer(mut self, recv_buffer: SocketBufferPolicy) -> Self {
        self.unix.recv_buffer = recv_buffer;
        self
    }

    /// 设置内核 `SO_SNDBUF` 策略。
    #[must_use]
    #[inline]
    pub const fn with_send_buffer(mut self, send_buffer: SocketBufferPolicy) -> Self {
        self.unix.send_buffer = send_buffer;
        self
    }

    /// 选择明文完成式 Unix 连接的接收策略。
    #[must_use]
    #[inline]
    pub const fn with_receive_mode(mut self, receive_mode: ReceiveMode) -> Self {
        self.unix.receive_mode = receive_mode;
        self
    }

    /// 覆盖连接级限额、调度与启动参数配置。
    #[must_use]
    #[inline]
    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    /// 校验配置及完整启动参数，校验期间不打开套接字。
    #[inline]
    pub fn validate(&self) -> Result<(), Error> {
        self.checked_startup().map(|_| ())
    }

    pub(crate) fn checked_startup(&self) -> Result<CheckedStartup<'_>, Error> {
        let _ = crate::transport::completion::resolve_unix_sockaddr(&self.path)?;
        self.unix.validate()?;
        self.auth.validate_plaintext()?;
        self.options.validate_limits()?;
        self.auth
            .validate_credentials(self.options.wire_limits.max_request_len)?;
        CheckedStartup::new(
            &self.user,
            &self.database,
            &self.options.startup_parameters,
            self.options.wire_limits.max_request_len,
        )
    }
}

/// 事务隔离级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsolationLevel {
    /// 读未提交隔离级别（`READ UNCOMMITTED`；PostgreSQL 实际按读已提交语义执行，不产生脏读）。
    ReadUncommitted,
    /// 读已提交隔离级别（`READ COMMITTED`；每条语句读取各自开始前已提交的数据快照）。
    ReadCommitted,
    /// 可重复读隔离级别（`REPEATABLE READ`；整个事务共享首条非事务控制语句建立的一致性快照）。
    RepeatableRead,
    /// 可序列化隔离级别（`SERIALIZABLE`；通过可序列化快照隔离检测读写依赖环并保证严格串行等价性）。
    Serializable,
}

/// 事务读写访问模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionAccess {
    /// 读写事务模式（`READ WRITE`；允许执行数据修改与对象定义命令）。
    ReadWrite,
    /// 只读事务模式（`READ ONLY`；禁止修改非临时表数据与数据库结构）。
    ReadOnly,
}

/// 事务的延迟检查模式。PostgreSQL 只在可序列化只读事务中使用可延迟快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionDeferrability {
    /// 可延迟快照模式（`DEFERRABLE`；可序列化只读事务在获取无冲突快照前可阻塞等待，一旦取得后续不再触发序列化失败）。
    Deferrable,
    /// 非延迟快照模式（`NOT DEFERRABLE`；立即获取事务快照，并发冲突时可能中止并要求重试）。
    NotDeferrable,
}

/// 事务启动属性（显式表达隔离级别、读写性与延迟检查）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransactionOptions {
    /// 隔离级别；`None` 表示沿用服务端默认设置。
    pub isolation: Option<IsolationLevel>,
    /// 读写访问模式；`None` 表示沿用服务端默认设置。
    pub access: Option<TransactionAccess>,
    /// 延迟检查模式；`None` 表示沿用服务端默认设置。
    pub deferrability: Option<TransactionDeferrability>,
}

impl TransactionOptions {
    /// 仅发送 `BEGIN`，沿用服务端默认事务属性。
    #[must_use]
    pub const fn default_server() -> Self {
        Self {
            isolation: None,
            access: None,
            deferrability: None,
        }
    }

    /// 只读事务预设。
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            isolation: None,
            access: Some(TransactionAccess::ReadOnly),
            deferrability: None,
        }
    }

    /// 可序列化隔离级别事务预设（读写模式沿用服务端默认，可按需链式调用 [`Self::with_access`]）。
    #[must_use]
    pub const fn serializable() -> Self {
        Self {
            isolation: Some(IsolationLevel::Serializable),
            access: None,
            deferrability: None,
        }
    }

    /// 设置隔离级别。
    #[must_use]
    pub const fn with_isolation(mut self, isolation: IsolationLevel) -> Self {
        self.isolation = Some(isolation);
        self
    }

    /// 设置读写模式。
    #[must_use]
    pub const fn with_access(mut self, access: TransactionAccess) -> Self {
        self.access = Some(access);
        self
    }

    /// 设置延迟检查模式。
    #[must_use]
    pub const fn with_deferrability(mut self, deferrability: TransactionDeferrability) -> Self {
        self.deferrability = Some(deferrability);
        self
    }

    /// 将事务属性映射为静态 PostgreSQL `BEGIN` SQL（零栈缓冲、零拷贝、零 UTF-8 校验）。
    #[inline]
    pub(crate) const fn format_begin_sql(self) -> &'static str {
        use IsolationLevel::{ReadCommitted, ReadUncommitted, RepeatableRead, Serializable};
        use TransactionAccess::{ReadOnly, ReadWrite};
        use TransactionDeferrability::{Deferrable, NotDeferrable};

        macro_rules! begin {
            ($base:literal, $separator:literal) => {
                match self.deferrability {
                    None => $base,
                    Some(Deferrable) => concat!($base, $separator, "DEFERRABLE"),
                    Some(NotDeferrable) => concat!($base, $separator, "NOT DEFERRABLE"),
                }
            };
        }

        match (self.isolation, self.access) {
            (None, None) => begin!("BEGIN", " "),
            (None, Some(ReadWrite)) => begin!("BEGIN READ WRITE", ", "),
            (None, Some(ReadOnly)) => begin!("BEGIN READ ONLY", ", "),
            (Some(ReadUncommitted), None) => begin!("BEGIN ISOLATION LEVEL READ UNCOMMITTED", ", "),
            (Some(ReadUncommitted), Some(ReadWrite)) => {
                begin!("BEGIN ISOLATION LEVEL READ UNCOMMITTED, READ WRITE", ", ")
            }
            (Some(ReadUncommitted), Some(ReadOnly)) => {
                begin!("BEGIN ISOLATION LEVEL READ UNCOMMITTED, READ ONLY", ", ")
            }
            (Some(ReadCommitted), None) => begin!("BEGIN ISOLATION LEVEL READ COMMITTED", ", "),
            (Some(ReadCommitted), Some(ReadWrite)) => {
                begin!("BEGIN ISOLATION LEVEL READ COMMITTED, READ WRITE", ", ")
            }
            (Some(ReadCommitted), Some(ReadOnly)) => {
                begin!("BEGIN ISOLATION LEVEL READ COMMITTED, READ ONLY", ", ")
            }
            (Some(RepeatableRead), None) => begin!("BEGIN ISOLATION LEVEL REPEATABLE READ", ", "),
            (Some(RepeatableRead), Some(ReadWrite)) => {
                begin!("BEGIN ISOLATION LEVEL REPEATABLE READ, READ WRITE", ", ")
            }
            (Some(RepeatableRead), Some(ReadOnly)) => {
                begin!("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY", ", ")
            }
            (Some(Serializable), None) => begin!("BEGIN ISOLATION LEVEL SERIALIZABLE", ", "),
            (Some(Serializable), Some(ReadWrite)) => {
                begin!("BEGIN ISOLATION LEVEL SERIALIZABLE, READ WRITE", ", ")
            }
            (Some(Serializable), Some(ReadOnly)) => {
                begin!("BEGIN ISOLATION LEVEL SERIALIZABLE, READ ONLY", ", ")
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;

    #[test]
    fn wire_limits_and_auth_builders_validate_minimum_bounds() {
        let mut limits = WireLimits::standard();
        limits.max_request_len = 36;
        assert!(matches!(
            limits.validate(),
            Err(Error::InvalidInput(
                "WireLimits::max_request_len must be at least 37 bytes"
            ))
        ));
        limits.max_request_len = 37;
        limits.validate().unwrap();

        let scram = AuthenticationPolicy::scram_sha256("secret").with_max_iterations(4096);
        assert!(matches!(
            scram,
            AuthenticationPolicy::ScramSha256 {
                max_iterations: 4096,
                ..
            }
        ));
        let zero_iter = scram.with_max_iterations(0);
        let addr: SocketAddr = "127.0.0.1:5432".parse().unwrap();
        let cfg = TcpConfig::new(
            addr,
            "u",
            "",
            zero_iter,
            TcpOptions::low_latency(),
            ConnectionOptions::internet_service(),
        );
        assert!(matches!(
            cfg.validate(),
            Err(Error::InvalidInput("SCRAM max_iterations must be positive"))
        ));

        for policy in [
            AuthenticationPolicy::scram_sha256("secret"),
            AuthenticationPolicy::scram_sha256_auto("secret"),
        ] {
            assert!(matches!(
                policy.validate_credentials(85),
                Err(Error::Limit("frontend request exceeds max_request_len"))
            ));
            policy.validate_credentials(86).unwrap();

            let mut small_limits = WireLimits::standard();
            small_limits.max_request_len = 85;
            let small_cfg = TcpConfig::new(
                addr,
                "u",
                "",
                policy.clone(),
                TcpOptions::low_latency(),
                ConnectionOptions::internet_service().with_wire_limits(small_limits),
            );
            assert!(matches!(
                small_cfg.validate(),
                Err(Error::Limit("frontend request exceeds max_request_len"))
            ));

            small_limits.max_request_len = 86;
            let ok_cfg = TcpConfig::new(
                addr,
                "u",
                "",
                policy,
                TcpOptions::low_latency(),
                ConnectionOptions::internet_service().with_wire_limits(small_limits),
            );
            ok_cfg.validate().unwrap();
        }

        let scram_plus = AuthenticationPolicy::scram_sha256_plus("secret");
        assert!(matches!(
            scram_plus.validate_credentials(153),
            Err(Error::Limit("frontend request exceeds max_request_len"))
        ));
        scram_plus.validate_credentials(154).unwrap();

        const { WireLimits::standard().validate() }.unwrap();
        const { StatementLimits::standard().validate() }.unwrap();
        const { QueryLimits::short_queries().validate() }.unwrap();
        const { PortalFetchLimits::batch(64).validate() }.unwrap();
        const { CopyInLimits::standard().validate() }.unwrap();
        const { CopyOutLimits::standard().validate() }.unwrap();
        const {
            TcpKeepalive::new(Duration::from_secs(30))
                .with_interval(Duration::from_secs(10))
                .with_retries(3)
                .validate()
        }
        .unwrap();
        const { SocketBufferPolicy::RequestBytes(NonZeroU32::MIN).validate() }.unwrap();
        const { TcpOptions::low_latency().validate() }.unwrap();
        #[cfg(unix)]
        const { UnixOptions::low_latency().validate() }.unwrap();
        const { SessionLimits::standard().validate() }.unwrap();
        const { ListenerLimits::standard().validate() }.unwrap();
        assert!(matches!(
            const { PortalFetchLimits::batch(u32::MAX).validate() },
            Err(Error::InvalidInput("portal max_rows exceeds i32::MAX"))
        ));
        assert!(matches!(
            const { SocketBufferPolicy::RequestBytes(NonZeroU32::MAX).validate() },
            Err(Error::InvalidInput(
                "socket buffer size must be within 1..=i32::MAX bytes"
            ))
        ));
        assert!(matches!(
            const {
                TcpOptions::low_latency()
                    .with_keepalive(TcpKeepalive::new(Duration::ZERO))
                    .validate()
            },
            Err(Error::InvalidInput(
                "TCP keepalive durations must be positive"
            ))
        ));
    }

    #[test]
    fn begin_includes_only_the_requested_transaction_modes() {
        let levels = [
            (None, None),
            (
                Some(IsolationLevel::ReadUncommitted),
                Some("ISOLATION LEVEL READ UNCOMMITTED"),
            ),
            (
                Some(IsolationLevel::ReadCommitted),
                Some("ISOLATION LEVEL READ COMMITTED"),
            ),
            (
                Some(IsolationLevel::RepeatableRead),
                Some("ISOLATION LEVEL REPEATABLE READ"),
            ),
            (
                Some(IsolationLevel::Serializable),
                Some("ISOLATION LEVEL SERIALIZABLE"),
            ),
        ];
        let accesses = [
            (None, None),
            (Some(TransactionAccess::ReadWrite), Some("READ WRITE")),
            (Some(TransactionAccess::ReadOnly), Some("READ ONLY")),
        ];
        let deferrabilities = [
            (None, None),
            (
                Some(TransactionDeferrability::Deferrable),
                Some("DEFERRABLE"),
            ),
            (
                Some(TransactionDeferrability::NotDeferrable),
                Some("NOT DEFERRABLE"),
            ),
        ];
        for (isolation, level) in levels {
            for (access, mode) in accesses {
                for (deferrability, defer) in deferrabilities {
                    let options = TransactionOptions {
                        isolation,
                        access,
                        deferrability,
                    };
                    let modes: Vec<_> = [level, mode, defer].into_iter().flatten().collect();
                    let expected = if modes.is_empty() {
                        "BEGIN".to_owned()
                    } else {
                        format!("BEGIN {}", modes.join(", "))
                    };
                    assert_eq!(options.format_begin_sql(), expected, "{options:?}");
                }
            }
        }
    }
}
