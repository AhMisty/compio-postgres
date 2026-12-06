//! 单个 Compio worker 内的连接池与请求派发组件（启用 `service` 特性时可用）。
//!
//! 本模块提供三套互补且均可独立替换的 worker 本地组件：
//! 1. [`LocalPool`]：索引槽指针级热连接池，提供零拷贝 `try_acquire`、原生异步 [`LocalPool::acquire`]
//!    与并发的 [`LocalPool::prewarm`]；通过 [`LocalPoolBackend`] 契约支持替换为自定义池实现。
//! 2. [`BatchDispatcher`]：将同 worker 上的高并发异步请求自动聚合并流水线化的批式派发器，
//!    使用侵入式 Slab FIFO，以 O(1) 完成入队、出队和排队项取消；已独立确认的结果可提前交付。
//! 3. [`BatchRing`]：通过有界提交环和完成环同步提交与收割，每个请求无需独立的 `Future` 或 `Waker`。

pub(crate) mod batch_dispatcher;
pub(crate) mod batch_ring;
pub(crate) mod pool;

use std::{fmt, num::NonZeroUsize};

pub use batch_dispatcher::{
    BatchDeliverer, BatchDispatcher, BatchOperation, DispatchError, DispatchLimits,
    DispatchOccupancy, ReplyFuture, SubmitError, SubmitFuture, SubmitResult,
};
pub use batch_ring::{
    BatchRing, BatchRingCompleter, BatchRingLimits, BatchRingOp, BatchRingSubmitter, CqDrain,
    CqEntry, SqBatch, SqBatchIter, SqBatchIterMut, SqEntry,
};
pub use pool::{
    AcquireFuture, InstallOutcome, Lease, LocalPool, LocalPoolBackend, MaintenanceId, Occupancy,
    PendingMaintenance, PoolEntry, PoolLease, PoolReuse, PrewarmError, PrewarmFailure,
    ReleaseOutcome, Replacement, SessionHygiene,
};

/// 有界队列或环的容量与字节预算限制。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QueueLimits {
    /// 最大排队条目数。
    pub max_items: usize,
    /// 允许保留在队列中的最大估算字节数。
    pub max_bytes: usize,
}

impl QueueLimits {
    /// 以非零条数上限与非零字节上限构造有界队列限额。
    #[must_use]
    #[inline]
    pub const fn new(max_items: NonZeroUsize, max_bytes: NonZeroUsize) -> Self {
        Self {
            max_items: max_items.get(),
            max_bytes: max_bytes.get(),
        }
    }

    /// 校验队列的条数上限与字节上限均为正数。
    pub const fn validate(&self) -> Result<(), crate::Error> {
        if self.max_items == 0 {
            return Err(crate::Error::InvalidInput(
                "queue max_items must be greater than zero",
            ));
        }
        if self.max_bytes == 0 {
            return Err(crate::Error::InvalidInput(
                "queue max_bytes must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// 有界队列或双环拒绝接纳新请求的具体原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectReason {
    /// 当前排队条目数已达上限。
    QueueFull,
    /// 当前排队字节数超过预算上限。
    BytesExceeded,
    /// 完成环或回复槽表已满（触发背压防止响应溢出）。
    CompletionBackpressure,
    /// 当前 runtime 与派发器的所有者不同。
    WrongRuntime,
    /// 派发器已关闭。
    Closed,
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull => f.write_str("queue is full"),
            Self::BytesExceeded => f.write_str("queue byte budget exceeded"),
            Self::CompletionBackpressure => f.write_str("completion slots are full"),
            Self::WrongRuntime => f.write_str("wrong Compio runtime"),
            Self::Closed => f.write_str("dispatcher is closed"),
        }
    }
}

/// 被有界队列或双环拒绝的原始请求载荷与拒绝原因（不丢弃调用方数据）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rejected<T> {
    /// 拒绝原因。
    pub reason: RejectReason,
    /// 退还给调用方的原始请求。
    pub item: T,
}

impl<T> fmt::Debug for Rejected<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rejected")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl<T> fmt::Display for Rejected<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "request rejected: {}", self.reason)
    }
}

impl<T> std::error::Error for Rejected<T> {}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "服务层内部白盒单测使用本地模拟对端断言协议状态"
)]
pub(super) mod test_peer {
    use std::{
        io::{self, Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };

    use crate::{
        AuthenticationPolicy, ConnectionOptions, ExecutionScheduling, OnError, QueryLimits,
        SendPolicy, StatementLimits, TcpConfig, TcpNoDelay, TcpOptions, WireLimits,
    };

    const LOCAL_DEADLINE: Duration = Duration::from_secs(10);
    const IO_DEADLINE: Duration = Duration::from_secs(5);

    pub(in crate::service) fn run_local<T>(future: impl Future<Output = T>) -> T {
        let runtime = compio::runtime::Runtime::new().expect("创建 Compio 测试 runtime 失败");
        runtime.block_on(async {
            compio::time::timeout(LOCAL_DEADLINE, future)
                .await
                .expect("服务层本地测试超时")
        })
    }

    pub(in crate::service) struct MockPeer {
        endpoint: SocketAddr,
        worker: Option<JoinHandle<io::Result<()>>>,
    }

    impl MockPeer {
        pub(in crate::service) fn start(
            script: impl FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("绑定本地监听端口失败");
            let endpoint = listener.local_addr().expect("读取监听地址失败");
            listener.set_nonblocking(true).expect("设置非阻塞失败");
            let worker = thread::spawn(move || {
                let deadline = Instant::now() + LOCAL_DEADLINE;
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(err)
                            if err.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(err) => return Err(err),
                    }
                };
                socket.set_nonblocking(false)?;
                socket.set_nodelay(true)?;
                socket.set_read_timeout(Some(IO_DEADLINE))?;
                socket.set_write_timeout(Some(IO_DEADLINE))?;
                script(&mut socket)
            });
            Self {
                endpoint,
                worker: Some(worker),
            }
        }

        pub(in crate::service) fn config(&self) -> TcpConfig {
            TcpConfig::new(
                self.endpoint,
                "test_user",
                "test_db",
                AuthenticationPolicy::AllowAuthenticationOk,
                TcpOptions::new(TcpNoDelay::Enabled, SendPolicy::BeforeBufferedRead),
                ConnectionOptions::new(
                    WireLimits::standard(),
                    StatementLimits::standard(),
                    QueryLimits::short_queries(),
                    ExecutionScheduling::Uninterrupted,
                    OnError::DrainToReady,
                ),
            )
        }

        pub(in crate::service) fn join(mut self) {
            if let Some(worker) = self.worker.take() {
                let res = worker.join().expect("模拟对端线程发生 panic");
                assert!(res.is_ok(), "模拟对端脚本执行失败：{res:?}");
            }
        }
    }

    impl Drop for MockPeer {
        fn drop(&mut self) {
            if let Some(worker) = self.worker.take() {
                drop(worker.join());
            }
        }
    }

    fn backend_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len() + 4).expect("模拟后端帧长度溢出");
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn msg_param_status(name: &str, value: &str) -> Vec<u8> {
        let mut p = Vec::with_capacity(name.len() + value.len() + 2);
        p.extend_from_slice(name.as_bytes());
        p.push(0);
        p.extend_from_slice(value.as_bytes());
        p.push(0);
        backend_frame(b'S', &p)
    }

    pub(in crate::service) fn msg_command_complete(tag: &str) -> Vec<u8> {
        let mut p = Vec::with_capacity(tag.len() + 1);
        p.extend_from_slice(tag.as_bytes());
        p.push(0);
        backend_frame(b'C', &p)
    }

    pub(in crate::service) fn msg_ready(status: u8) -> Vec<u8> {
        backend_frame(b'Z', &[status])
    }

    pub(in crate::service) fn read_frontend_msg(
        stream: &mut impl Read,
    ) -> io::Result<(u8, Vec<u8>)> {
        let mut header = [0_u8; 5];
        stream.read_exact(&mut header)?;
        let [tag, b1, b2, b3, b4] = header;
        let len = usize::try_from(u32::from_be_bytes([b1, b2, b3, b4]))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "非法前端帧长度"))?;
        if !(4..=WireLimits::large().max_request_len).contains(&len) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "非法前端帧长度"));
        }
        let mut payload = vec![0_u8; len - 4];
        stream.read_exact(&mut payload)?;
        Ok((tag, payload))
    }

    pub(in crate::service) fn complete_pg19_startup(
        stream: &mut (impl Read + Write),
    ) -> io::Result<()> {
        let mut len_buf = [0_u8; 4];
        stream.read_exact(&mut len_buf)?;
        let len = usize::try_from(u32::from_be_bytes(len_buf))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "非法启动包长度"))?;
        if !(4..=crate::protocol::MAX_STARTUP_PACKET_LEN).contains(&len) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "非法启动包长度"));
        }
        let mut body = vec![0_u8; len - 4];
        stream.read_exact(&mut body)?;
        let header = body
            .first_chunk::<4>()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "缺少版本字段"))?;
        let version = u32::from_be_bytes(*header);
        if version != 0x0003_0002 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "非预期协议版本"));
        }

        let mut reply = Vec::new();
        reply.extend_from_slice(&backend_frame(b'R', &0_u32.to_be_bytes()));
        reply.extend_from_slice(&msg_param_status("server_version", "19.0"));
        reply.extend_from_slice(&msg_param_status("server_encoding", "UTF8"));
        reply.extend_from_slice(&msg_param_status("client_encoding", "UTF8"));
        reply.extend_from_slice(&msg_param_status("integer_datetimes", "on"));
        reply.extend_from_slice(&msg_param_status("standard_conforming_strings", "on"));
        let mut key = Vec::with_capacity(12);
        key.extend_from_slice(&4242_i32.to_be_bytes());
        key.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        reply.extend_from_slice(&backend_frame(b'K', &key));
        reply.extend_from_slice(&msg_ready(b'I'));
        stream.write_all(&reply)?;
        stream.flush()
    }
}
