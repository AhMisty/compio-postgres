//! 跨平台 Compio 完成式套接字驱动（Linux `io_uring` / Windows IOCP / macOS polling）
//! 与跨平台 TCP / Unix 域套接字选项（`SO_RCVBUF`、`SO_SNDBUF`、Keepalive、`TCP_NODELAY`）。

#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(unix)]
use compio::buf::IoBufMut as _;
#[cfg(target_os = "linux")]
use compio::driver::{BufferRef, DriverType, Extra, PollFirst as _};
use compio::{
    BufResult,
    buf::{IntoInner, IoBuf, Slice},
    driver::{
        SharedFd, ToSharedFd,
        op::{Recv, RecvFlags, Send, SendFlags},
    },
    net::{TcpSocket, TcpStream},
    runtime::{Submit, submit},
};
#[cfg(target_os = "linux")]
use compio::{
    driver::op::RecvMulti,
    runtime::{Runtime, SubmitMultiManaged},
};
#[cfg(target_os = "linux")]
use futures_core::{Stream, stream::FusedStream};
use socket2::{Socket, TcpKeepalive as Socket2Keepalive};
#[cfg(target_os = "linux")]
use zeroize::Zeroize as _;
use zeroize::Zeroizing;

#[cfg(feature = "tls-custom")]
use crate::transport::RawStreamDriver;
#[cfg(any(target_os = "linux", feature = "tls-custom", test))]
use crate::transport::{DrainAction, oversized_diagnostic};
#[cfg(any(target_os = "linux", feature = "tls-custom", test))]
use crate::wire::{Frame, frame_header};
use crate::{
    Error,
    config::{SocketBufferPolicy, SocketBufferSnapshot, TcpNoDelay, TcpOptions},
    transport::{ByteDriver, rx_buffer::RxBuffer, tx_ring::TxRing},
};

/// 跨平台发送标志：在支持 `MSG_NOSIGNAL` 的系统上抑制对端关闭触发的 `SIGPIPE`。
#[inline]
pub(crate) const fn send_flags() -> SendFlags {
    cfg_select! {
        any(target_vendor = "apple", windows, target_os = "redox", target_os = "vita") => {
            SendFlags::empty()
        }
        _ => {
            SendFlags::NOSIGNAL
        }
    }
}

/// Unix 乐观非阻塞发送标志：合并 `MSG_DONTWAIT`（与平台 `MSG_NOSIGNAL`），
/// 在内核发送缓冲未满时同步完成写出，省去完成式 `Send` 堆分配、SQE/CQE 与中途事件循环唤醒。
#[cfg(unix)]
#[inline]
const fn optimistic_send_flags() -> std::ffi::c_int {
    send_flags().union(SendFlags::DONTWAIT).bits().cast_signed()
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for compio::net::TcpStream {}
    #[cfg(unix)]
    impl Sealed for compio::net::UnixStream {}
}

/// 跨平台完成式驱动共用的原生 Compio 套接字抽象。
#[doc(hidden)]
pub trait NativeStream: sealed::Sealed + ToSharedFd<Socket> + Unpin + 'static {
    /// 异步关闭原生套接字并等待内核释放描述符引用。
    fn close_native(self) -> impl Future<Output = io::Result<()>>;
}

impl NativeStream for TcpStream {
    fn close_native(self) -> impl Future<Output = io::Result<()>> {
        self.close()
    }
}

#[cfg(unix)]
impl NativeStream for compio::net::UnixStream {
    fn close_native(self) -> impl Future<Output = io::Result<()>> {
        self.close()
    }
}

/// 按 [`TcpOptions`] 建立 TCP 连接：握手前跨平台设置 `SO_RCVBUF`/`SO_SNDBUF`，握手后设置 `TCP_NODELAY` 与 Keepalive。
pub(crate) async fn connect_tcp_socket(
    endpoint: SocketAddr,
    options: &TcpOptions,
) -> Result<(TcpStream, Option<SocketBufferSnapshot>), Error> {
    options.validate()?;

    let explicit_buffers = matches!(options.recv_buffer, SocketBufferPolicy::RequestBytes(_))
        || matches!(options.send_buffer, SocketBufferPolicy::RequestBytes(_));

    let stream = if explicit_buffers {
        let socket = if endpoint.is_ipv4() {
            TcpSocket::new_v4().await?
        } else {
            TcpSocket::new_v6().await?
        };
        if let SocketBufferPolicy::RequestBytes(bytes) = options.recv_buffer {
            socket.set_recv_buffer_size(bytes.get())?;
        }
        if let SocketBufferPolicy::RequestBytes(bytes) = options.send_buffer {
            socket.set_send_buffer_size(bytes.get())?;
        }
        // Windows ConnectEx 要求连接前先绑定本地通配地址。
        #[cfg(windows)]
        {
            let bind_addr = if endpoint.is_ipv4() {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            };
            socket.bind(bind_addr).await?;
        }
        socket.connect(endpoint).await?
    } else {
        TcpStream::connect(endpoint).await?
    };

    match options.no_delay {
        TcpNoDelay::SystemManaged => {}
        TcpNoDelay::Enabled => stream.set_nodelay(true)?,
        TcpNoDelay::Disabled => stream.set_nodelay(false)?,
    }

    let snapshot = if options.keepalive.is_some() || explicit_buffers {
        let shared = stream.to_shared_fd();
        if let Some(ka) = options.keepalive {
            let s2_ka = Socket2Keepalive::new().with_time(ka.idle);
            let s2_ka = cfg_select! {
                any(
                    target_os = "android", target_os = "dragonfly", target_os = "emscripten",
                    target_os = "freebsd", target_os = "fuchsia", target_os = "illumos",
                    target_vendor = "apple", target_os = "linux", target_os = "netbsd",
                    windows, target_os = "cygwin", target_os = "nuttx",
                    all(target_os = "wasi", not(target_env = "p1")),
                ) => {{
                    let mut s2_ka = s2_ka;
                    if let Some(interval) = ka.interval {
                        s2_ka = s2_ka.with_interval(interval);
                    }
                    if let Some(retries) = ka.retries {
                        s2_ka = s2_ka.with_retries(retries);
                    }
                    s2_ka
                }}
                _ => {{
                    if ka.interval.is_some() || ka.retries.is_some() {
                        return Err(Error::Unsupported("TCP keepalive interval and retries are unavailable on this platform"));
                    }
                    s2_ka
                }}
            };
            shared.set_tcp_keepalive(&s2_ka)?;
        }

        if explicit_buffers {
            let actual_recv_bytes = shared.recv_buffer_size()?;
            let actual_send_bytes = shared.send_buffer_size()?;
            let requested_recv_bytes = match options.recv_buffer {
                SocketBufferPolicy::SystemManaged => None,
                SocketBufferPolicy::RequestBytes(n) => usize::try_from(n.get()).ok(),
            };
            let requested_send_bytes = match options.send_buffer {
                SocketBufferPolicy::SystemManaged => None,
                SocketBufferPolicy::RequestBytes(n) => usize::try_from(n.get()).ok(),
            };
            Some(SocketBufferSnapshot {
                requested_recv_bytes,
                actual_recv_bytes,
                requested_send_bytes,
                actual_send_bytes,
            })
        } else {
            None
        }
    } else {
        None
    };

    Ok((stream, snapshot))
}

/// 校验并解析 Unix 域套接字路径（非空、不含内部 NUL 字节且长度不超过平台 `sockaddr_un` 上限）。
#[cfg(unix)]
pub(crate) fn resolve_unix_sockaddr(path: &std::path::Path) -> Result<socket2::SockAddr, Error> {
    if path.as_os_str().is_empty() {
        return Err(Error::InvalidInput("unix socket path must not be empty"));
    }
    if std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).contains(&0) {
        return Err(Error::InvalidInput(
            "unix socket path must not contain NUL bytes",
        ));
    }
    socket2::SockAddr::unix(path)
        .map_err(|_| Error::InvalidInput("unix socket path exceeds maximum length"))
}

/// 按配置建立 Unix 域套接字连接：建连握手前按需设置 `SO_RCVBUF`/`SO_SNDBUF`，仅在显式请求缓冲区大小时回读实际内核缓冲区快照。
#[cfg(unix)]
pub(crate) async fn connect_unix_socket(
    path: &std::path::Path,
    recv_buffer: SocketBufferPolicy,
    send_buffer: SocketBufferPolicy,
) -> Result<(compio::net::UnixStream, Option<SocketBufferSnapshot>), Error> {
    let addr = resolve_unix_sockaddr(path)?;
    recv_buffer.validate()?;
    send_buffer.validate()?;

    let system_managed = matches!(recv_buffer, SocketBufferPolicy::SystemManaged)
        && matches!(send_buffer, SocketBufferPolicy::SystemManaged);
    let socket = compio::net::UnixSocket::new_stream().await?;
    let mut requested_recv_bytes = None;
    let mut requested_send_bytes = None;
    if !system_managed {
        let sock_fd = socket.to_shared_fd();
        if let SocketBufferPolicy::RequestBytes(bytes) = recv_buffer {
            let size = usize::try_from(bytes.get()).map_err(|_| {
                Error::InvalidInput("socket buffer size must be within 1..=i32::MAX bytes")
            })?;
            sock_fd.set_recv_buffer_size(size)?;
            requested_recv_bytes = Some(size);
        }
        if let SocketBufferPolicy::RequestBytes(bytes) = send_buffer {
            let size = usize::try_from(bytes.get()).map_err(|_| {
                Error::InvalidInput("socket buffer size must be within 1..=i32::MAX bytes")
            })?;
            sock_fd.set_send_buffer_size(size)?;
            requested_send_bytes = Some(size);
        }
    }
    let stream = socket.connect_addr(&addr).await?;
    if system_managed {
        return Ok((stream, None));
    }
    let shared = stream.to_shared_fd();
    let snapshot = SocketBufferSnapshot {
        requested_recv_bytes,
        actual_recv_bytes: shared.recv_buffer_size()?,
        requested_send_bytes,
        actual_send_bytes: shared.send_buffer_size()?,
    };
    Ok((stream, Some(snapshot)))
}

type PendingSend = Submit<Send<Slice<Vec<u8>>, SharedFd<Socket>>>;

/// 完成式写操作在取消后仍可由内核持有缓冲，清零守卫随操作一起移交。
struct SensitivePacket(Zeroizing<Vec<u8>>);

impl IoBuf for SensitivePacket {
    fn as_init(&self) -> &[u8] {
        &self.0
    }
}
#[cfg(target_os = "linux")]
type PendingRecv = Submit<Recv<Slice<Vec<u8>>, SharedFd<Socket>>, Extra>;
#[cfg(not(target_os = "linux"))]
type PendingRecv = Submit<Recv<Slice<Vec<u8>>, SharedFd<Socket>>>;
#[cfg(target_os = "linux")]
type MultiRecvStream = SubmitMultiManaged<RecvMulti<SharedFd<Socket>>>;

/// Linux `io_uring` `RecvMulti` 受管零拷贝接收切片：直接就地解析全部完整帧，零 `RxBuffer` 拷贝。
///
/// 不变量：只要 `CompletionDriver::direct_rx` 为 `Some`，该缓冲内必定已校验出至少一条完整协议帧；
/// 若 `RxBuffer` 含有刚拼合完成的单条跨包边界帧，`Transport` 优先消费该帧后再无缝切回本零拷贝视图；
/// 一旦消费完本块最后一条完整帧，剩余跨包半帧立刻溢出到 `RxBuffer` 并 `Drop` 本结构以归还内核 Provided Buffer Ring。
#[cfg(target_os = "linux")]
struct DirectMultiBuf {
    buf: BufferRef,
    pos: usize,
    frame_end: usize,
    frame_tag: u8,
    max_frame_len: usize,
}

/// 拆分 `RecvMulti` 到达的原始块：
/// - 若 `rx` 为空且块首已有至少一条完整帧，零拷贝留在内核缓冲中直接解析；
/// - 若 `rx` 含跨包残帧，仅拷贝补齐这一条残帧所需的精确尾字节进 `rx`，将块中剩余整帧继续保留于零拷贝内核缓冲，
///   避免持续流水线与 `COPY OUT` 在首次跨包半帧后后续每帧都需复制。
///
/// 返回 `Ok(Some((direct_pos, frame_tag, direct_frame_end)))` 表示可就地驻留零拷贝视图，
/// 返回 `Ok(None)` 表示已将必要字节追加进 `rx` 并可立即归还内核缓冲。
#[cfg(any(target_os = "linux", feature = "tls-custom", test))]
pub(super) fn partition_multi_chunk(
    rx: &mut RxBuffer,
    chunk: &[u8],
) -> Result<Option<(usize, u8, usize)>, Error> {
    let max_frame_len = rx.max_frame_len();
    if !rx.has_unread() {
        return match frame_header(chunk, max_frame_len) {
            Ok(Some((frame_tag, total))) if total <= chunk.len() => Ok(Some((0, frame_tag, total))),
            Err(err) => Err(Error::protocol(err)),
            Ok(_) => {
                rx.append_slice(chunk)?;
                Ok(None)
            }
        };
    }

    let mut consumed = 0_usize;
    if rx.unread_len() < 5 {
        let need_hdr = 5_usize.saturating_sub(rx.unread_len());
        if chunk.len() < need_hdr {
            rx.append_slice(chunk)?;
            return Ok(None);
        }
        if let Some(hdr_part) = chunk.get(..need_hdr) {
            rx.append_slice(hdr_part)?;
        }
        consumed = need_hdr;
    }

    let needed = rx.partial_frame_needed_bytes()?;
    let rest = chunk.get(consumed..).unwrap_or_default();
    if needed > rest.len() {
        rx.append_slice(rest)?;
        return Ok(None);
    }
    if needed > 0 {
        if let Some(frame_tail) = rest.get(..needed) {
            rx.append_slice(frame_tail)?;
        }
        consumed = consumed.saturating_add(needed);
    }

    // 此时 rx 恰好持有 1 条刚拼合完成的完整帧；检查 chunk 余部是否以完整帧起步以继续零拷贝驻留。
    let tail = chunk.get(consumed..).unwrap_or_default();
    if tail.is_empty() {
        return Ok(None);
    }
    match frame_header(tail, max_frame_len) {
        Ok(Some((frame_tag, total))) if total <= tail.len() => {
            if let Some(frame_end) = consumed.checked_add(total) {
                return Ok(Some((consumed, frame_tag, frame_end)));
            }
            rx.append_slice(tail)?;
            Ok(None)
        }
        Ok(_) => {
            rx.append_slice(tail)?;
            Ok(None)
        }
        Err(_) => {
            // 仅把损坏帧的 5 字节头压入 rx 尾随在合法帧之后，确保先正常交付前序合法帧再按序报错。
            let err_hdr = tail.get(..tail.len().min(5)).unwrap_or(tail);
            rx.append_slice(err_hdr)?;
            Ok(None)
        }
    }
}

/// Linux `io_uring` 多发射接收与零拷贝视图冷状态（未启用时完全省略堆分配，缩小每连接常驻体积）。
#[cfg(target_os = "linux")]
struct MultiRecvState {
    direct_rx: Option<DirectMultiBuf>,
    #[cfg(feature = "tls-custom")]
    raw_rx: Option<(BufferRef, usize)>,
    stream: Option<MultiRecvStream>,
    pool: Option<compio::runtime::BufferPool>,
    enabled: bool,
    startup_zeroize: bool,
    /// TLS 直接路径遇到 `-ENOBUFS` 或早退但多发射仍启用时，单次绕过 `poll_multi_read_raw_vec` 以落入乐观/单次接收。
    #[cfg(feature = "tls-custom")]
    bypass_multi_once: bool,
    terminated_streak: u32,
}

#[cfg(target_os = "linux")]
impl MultiRecvState {
    #[inline]
    const fn new() -> Self {
        Self {
            direct_rx: None,
            #[cfg(feature = "tls-custom")]
            raw_rx: None,
            stream: None,
            pool: None,
            enabled: true,
            startup_zeroize: true,
            #[cfg(feature = "tls-custom")]
            bypass_multi_once: false,
            terminated_streak: 0,
        }
    }

    #[inline]
    fn is_idle(&self) -> bool {
        #[cfg(feature = "tls-custom")]
        {
            self.direct_rx.is_none() && self.raw_rx.is_none()
        }
        #[cfg(not(feature = "tls-custom"))]
        {
            self.direct_rx.is_none()
        }
    }

    fn observe_termination(&mut self, terminated: bool) {
        if terminated {
            self.stream = None;
            self.terminated_streak = self.terminated_streak.saturating_add(1);
            if self.terminated_streak >= 3 {
                self.enabled = false;
            }
        } else {
            self.terminated_streak = 0;
        }
    }

    fn fallback_on_error(&mut self, kind: io::ErrorKind) -> bool {
        self.stream = None;
        match kind {
            // compio-driver 将 ENOBUFS 映射为 ResourceBusy；下一次读取仍可重新挂载多发射。
            io::ErrorKind::ResourceBusy => true,
            io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput => {
                self.enabled = false;
                true
            }
            _ => false,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for MultiRecvState {
    fn drop(&mut self) {
        if self.startup_zeroize {
            if let Some(d) = self.direct_rx.as_mut()
                && let Some(slice) = d.buf.get_mut(d.pos..)
            {
                slice.zeroize();
            }
            #[cfg(feature = "tls-custom")]
            if let Some((buf_ref, pos)) = self.raw_rx.as_mut()
                && let Some(slice) = buf_ref.get_mut(*pos..)
            {
                slice.zeroize();
            }
        }
    }
}

/// Compio 原生完成式字节驱动（支持 Linux `io_uring` `PollFirst` 与多发射缓冲池、Windows IOCP、macOS kqueue）。
///
/// 字段声明严格按“零拷贝受管缓冲、在途操作与共享描述符在前，底层套接字在后”排列，
/// 确保隐式 `Drop` 与显式关闭按安全顺序归还缓冲并释放全部 `SharedFd` 引用。
pub struct CompletionDriver<S: NativeStream = TcpStream> {
    #[cfg(target_os = "linux")]
    multi_rx: Option<Box<MultiRecvState>>,
    pending_rx: Option<PendingRecv>,
    pending_tx: Option<PendingSend>,
    #[cfg(target_os = "linux")]
    recv_sock_nonempty: Option<bool>,
    #[cfg(unix)]
    optimistic_rx: bool,
    #[cfg(unix)]
    shared_fd: Option<SharedFd<Socket>>,
    socket: S,
}

impl<S: NativeStream> fmt::Debug for CompletionDriver<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletionDriver")
            .field("has_pending_rx", &self.pending_rx.is_some())
            .field("has_pending_tx", &self.pending_tx.is_some())
            .finish_non_exhaustive()
    }
}

/// 根据本次流式读取字节数与目标窗口容量预测内核套接字接收队列是否仍有未读字节：
/// - 若驱动已由 Linux `io_uring` CQE 精确携带 `IORING_CQE_F_SOCK_NONEMPTY`，单次完成式接收不叠加乐观标记；
/// - 否则仅当本次读取填满整个目标窗口（`read > 0 && read >= window_len`）时才预测仍有可读字节，避免下轮必败 `-EAGAIN`。
#[cfg(any(unix, test))]
#[inline]
const fn should_predict_more_rx(
    read: usize,
    window_len: usize,
    has_cqe_sock_nonempty: bool,
) -> bool {
    if has_cqe_sock_nonempty {
        return false;
    }
    read > 0 && read >= window_len
}

impl<S: NativeStream> CompletionDriver<S> {
    /// 包装已建立的原生 Compio 套接字。
    pub(crate) fn new(socket: S) -> Self {
        #[cfg(unix)]
        let shared_fd = Some(socket.to_shared_fd());
        Self {
            #[cfg(target_os = "linux")]
            multi_rx: None,
            pending_rx: None,
            pending_tx: None,
            #[cfg(target_os = "linux")]
            recv_sock_nonempty: (Runtime::try_with_current(|rt| {
                rt.driver_type() == DriverType::IoUring
            })
            .unwrap_or(false)
                && Self::linux_kernel_version() >= (5, 19))
                .then_some(false),
            #[cfg(unix)]
            optimistic_rx: false,
            #[cfg(unix)]
            shared_fd,
            socket,
        }
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn set_optimistic_rx(&mut self, active: bool) {
        self.optimistic_rx = active;
    }

    #[cfg(unix)]
    #[inline]
    fn should_try_nonblocking_recv(&mut self) -> bool {
        let hot = std::mem::replace(&mut self.optimistic_rx, false);
        #[cfg(target_os = "linux")]
        {
            hot || self.recv_sock_nonempty == Some(true)
        }
        #[cfg(not(target_os = "linux"))]
        {
            hot
        }
    }

    #[cfg(unix)]
    #[inline]
    fn clear_sock_nonempty(&mut self) {
        self.optimistic_rx = false;
        #[cfg(target_os = "linux")]
        if self.recv_sock_nonempty.is_some() {
            self.recv_sock_nonempty = Some(false);
        }
    }

    #[cfg(unix)]
    #[inline]
    fn record_nonblocking_recv(&mut self, read: usize, buf_len: usize) {
        let full = should_predict_more_rx(read, buf_len, false);
        self.optimistic_rx = full;
        #[cfg(target_os = "linux")]
        if self.recv_sock_nonempty.is_some() {
            self.recv_sock_nonempty = Some(full);
        }
    }

    #[cfg(unix)]
    #[inline]
    fn record_completion_recv(&mut self, read: usize, requested_len: usize) {
        #[cfg(target_os = "linux")]
        let has_cqe = self.recv_sock_nonempty.is_some();
        #[cfg(not(target_os = "linux"))]
        let has_cqe = false;
        self.optimistic_rx = should_predict_more_rx(read, requested_len, has_cqe);
    }

    #[inline]
    fn shared_fd(&self) -> SharedFd<Socket> {
        #[cfg(unix)]
        if let Some(fd) = &self.shared_fd {
            return fd.clone();
        }
        self.socket.to_shared_fd()
    }

    /// 解析当前 Linux 内核 `(major, minor)` 版本号：
    /// - `>= (5, 19)`：内核为 `IORING_OP_RECV` 提供权威 `IORING_CQE_F_SOCK_NONEMPTY` 信号（`< 5.19` 回退满窗预测启发式）；
    /// - `>= (6, 0)`：支持 `IORING_OP_RECV | IORING_RECV_MULTISHOT`（`< 6.0` 下 `compio-driver` 会退化为 `sqe.len = 0` 单次 `Recv`）。
    #[cfg(target_os = "linux")]
    fn linux_kernel_version() -> (u32, u32) {
        static VERSION: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();
        *VERSION.get_or_init(|| {
            let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
                return (0, 0);
            };
            let mut parts = release.trim().split(|c: char| !c.is_ascii_digit());
            let major = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let minor = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            (major, minor)
        })
    }

    /// 在 Linux `io_uring` 上显式开启 Provided Buffer Ring 多发射接收（明文与完成式 TLS 共用）。
    #[cfg(target_os = "linux")]
    pub(crate) fn prefer_receive_multi(&mut self) -> bool {
        if self.recv_sock_nonempty.is_none() || Self::linux_kernel_version() < (6, 0) {
            return false;
        }
        self.multi_rx = Some(Box::new(MultiRecvState::new()));
        true
    }

    #[inline]
    fn submit_recv(&self, sliced: Slice<Vec<u8>>) -> PendingRecv {
        #[cfg(target_os = "linux")]
        {
            let mut op = Recv::new(self.shared_fd(), sliced, RecvFlags::empty());
            if self.recv_sock_nonempty == Some(false) {
                op.poll_first();
            }
            submit(op).with_extra()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let op = Recv::new(self.shared_fd(), sliced, RecvFlags::empty());
            submit(op)
        }
    }

    /// 供 TLS 驱动调用的原始字节写，按 `offset..end` 切片发送，不修改 `vec.len()`（自动重试 `EINTR`）。
    ///
    /// 在 Unix 上先经 `send_with_flags(..., MSG_DONTWAIT)` 乐观非阻塞写出以消除稳态 `Send` SQE 分配与中途唤醒，
    /// 遇 `WouldBlock` 时无缝回退至异步完成式 `Send`。
    #[cfg(feature = "tls-custom")]
    pub(crate) fn poll_write_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        offset: &mut usize,
        end: usize,
    ) -> Poll<Result<(), Error>> {
        #[cfg(unix)]
        if self.pending_tx.is_none()
            && let Some(fd) = self.shared_fd.as_ref()
        {
            let Some(vec) = buf.as_deref() else {
                return Poll::Ready(Err(Error::InvalidInput("missing write buffer")));
            };
            let clamped_end = end.min(vec.len());
            if *offset >= clamped_end {
                return Poll::Ready(Ok(()));
            }
            let Some(slice) = vec.get(*offset..clamped_end) else {
                return Poll::Ready(Err(Error::InvalidInput("invalid write slice bounds")));
            };
            let flags = optimistic_send_flags();
            loop {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_send_attempt();
                match fd.send_with_flags(slice, flags) {
                    Ok(0) => {
                        return Poll::Ready(Err(Error::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "socket closed during write",
                        ))));
                    }
                    Ok(n) => {
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::completion_sent(n);
                        *offset = offset.saturating_add(n);
                        if *offset >= clamped_end {
                            return Poll::Ready(Ok(()));
                        }
                        // 部分写出意味着内核发送缓冲已满，直接转入异步 Send 避免下轮必返 EAGAIN 的系统调用。
                        break;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => return Poll::Ready(Err(Error::Io(err))),
                }
            }
        }

        let mut cur_offset = *offset;
        let mut cur_end = end;
        loop {
            let BufResult(res, op) = if let Some(fut) = self.pending_tx.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(out) => {
                        self.pending_tx = None;
                        out
                    }
                }
            } else {
                let Some(vec) = buf.take() else {
                    return Poll::Ready(Err(Error::InvalidInput("missing write buffer")));
                };
                let clamped_end = cur_end.min(vec.len());
                if cur_offset >= clamped_end {
                    *buf = Some(vec);
                    return Poll::Ready(Ok(()));
                }
                let sliced = vec.slice(cur_offset..clamped_end);
                let op = Send::new(self.shared_fd(), sliced, send_flags());
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_send_attempt();
                let mut fut = submit(op);
                match Pin::new(&mut fut).poll(cx) {
                    Poll::Pending => {
                        self.pending_tx = Some(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready(out) => out,
                }
            };
            let slice = op.into_inner();
            cur_offset = slice.begin();
            let slice_end = slice.end();
            let vec = slice.into_inner();
            cur_end = slice_end.unwrap_or(vec.len());
            *buf = Some(vec);
            match res {
                Ok(0) => {
                    return Poll::Ready(Err(Error::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "socket closed during write",
                    ))));
                }
                Ok(n) => {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_sent(n);
                    *offset = cur_offset.saturating_add(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Poll::Ready(Err(Error::Io(err))),
            }
        }
    }

    /// 供 TLS 驱动查询是否存在在途接收操作。
    #[cfg(feature = "tls-custom")]
    #[inline]
    pub(crate) fn has_pending_rx(&self) -> bool {
        self.pending_rx.is_some()
    }

    /// 供 TLS 驱动使用的原始密文读（在 Linux 上同步利用多发射缓冲池、`PollFirst` 与 `IORING_CQE_F_SOCK_NONEMPTY`，自动重试 `EINTR`）。
    #[cfg(feature = "tls-custom")]
    pub(crate) fn poll_read_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        start: usize,
        end: usize,
    ) -> Poll<Result<usize, Error>> {
        #[cfg(target_os = "linux")]
        if self.pending_rx.is_none()
            && self.multi_rx.is_some()
            && let Some(outcome) = self.poll_multi_read_raw_vec(cx, buf, start, end)
        {
            return outcome;
        }

        // 内核明确标记套接字非空或当前协议交换仍处于连续收帧态时，先执行一次乐观非阻塞接收，
        // 省去全双工流水线与分片记录下的 `Recv` 堆分配、`io_uring_enter` 及中途唤醒。
        #[cfg(unix)]
        if self.pending_rx.is_none()
            && self.shared_fd.is_some()
            && self.should_try_nonblocking_recv()
        {
            let Some(vec) = buf.as_mut() else {
                return Poll::Ready(Err(Error::InvalidInput("missing read buffer")));
            };
            if start > vec.len() || start > end || end > vec.capacity() {
                return Poll::Ready(Err(Error::InvalidInput("invalid read slice bounds")));
            }
            if start == end {
                return Poll::Ready(Ok(0));
            }
            if vec.len() < end {
                vec.resize(end, 0);
            }
            let Some(dst) = vec.get_mut(start..end) else {
                return Poll::Ready(Err(Error::InvalidInput("invalid read slice bounds")));
            };
            let dst_len = dst.len();
            let flags = RecvFlags::DONTWAIT.bits().cast_signed();
            let outcome = if let Some(fd) = self.shared_fd.as_ref() {
                loop {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_receive_attempt();
                    match fd.recv_with_flags(dst.as_uninit(), flags) {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        other => break Some(other),
                    }
                }
            } else {
                None
            };
            match outcome {
                Some(Ok(0)) => {
                    self.clear_sock_nonempty();
                    return Poll::Ready(Ok(0));
                }
                Some(Ok(n)) => {
                    self.record_nonblocking_recv(n, dst_len);
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_received(n);
                    return Poll::Ready(Ok(n));
                }
                Some(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => {
                    self.clear_sock_nonempty();
                }
                Some(Err(err)) => {
                    self.clear_sock_nonempty();
                    return Poll::Ready(Err(Error::Io(err)));
                }
                None => {}
            }
        }

        let mut cur_start = start;
        let mut cur_end = end;
        loop {
            let BufResult(res, op) = if let Some(fut) = self.pending_rx.as_mut() {
                #[cfg(target_os = "linux")]
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((buf_res, extra)) => {
                        self.pending_rx = None;
                        if self.recv_sock_nonempty.is_some() {
                            self.recv_sock_nonempty = extra.sock_nonempty().ok();
                        }
                        buf_res
                    }
                }
                #[cfg(not(target_os = "linux"))]
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(buf_res) => {
                        self.pending_rx = None;
                        buf_res
                    }
                }
            } else {
                let Some(mut vec) = buf.take() else {
                    return Poll::Ready(Err(Error::InvalidInput("missing read buffer")));
                };
                if cur_start > vec.len() || cur_start > cur_end || cur_end > vec.capacity() {
                    *buf = Some(vec);
                    return Poll::Ready(Err(Error::InvalidInput("invalid read slice bounds")));
                }
                if cur_start == cur_end {
                    *buf = Some(vec);
                    return Poll::Ready(Ok(0));
                }
                if vec.len() < cur_end {
                    vec.resize(cur_end, 0);
                }
                let sliced = vec.slice(cur_start..cur_end);
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_receive_attempt();
                let mut fut = self.submit_recv(sliced);
                #[cfg(target_os = "linux")]
                match Pin::new(&mut fut).poll(cx) {
                    Poll::Pending => {
                        self.pending_rx = Some(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((buf_res, extra)) => {
                        if self.recv_sock_nonempty.is_some() {
                            self.recv_sock_nonempty = extra.sock_nonempty().ok();
                        }
                        buf_res
                    }
                }
                #[cfg(not(target_os = "linux"))]
                match Pin::new(&mut fut).poll(cx) {
                    Poll::Pending => {
                        self.pending_rx = Some(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready(buf_res) => buf_res,
                }
            };
            let slice = op.into_inner();
            cur_start = slice.begin();
            let slice_end = slice.end();
            let vec = slice.into_inner();
            cur_end = slice_end.unwrap_or_else(|| vec.capacity());
            #[cfg(unix)]
            let requested_len = cur_end.saturating_sub(cur_start);
            *buf = Some(vec);
            match res {
                Ok(n) => {
                    #[cfg(unix)]
                    self.record_completion_recv(n, requested_len);
                    #[cfg(feature = "diagnostics")]
                    if n > 0 {
                        crate::diagnostics::completion_received(n);
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Poll::Ready(Err(Error::Io(err))),
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn cleanup_multi_rx_if_disabled(&mut self) {
        if self
            .multi_rx
            .as_ref()
            .is_some_and(|state| !state.enabled && state.is_idle())
        {
            self.multi_rx = None;
        }
    }

    #[cfg(target_os = "linux")]
    fn arm_multi_recv(&mut self) -> bool {
        let need_arm = self.multi_rx.as_ref().is_some_and(|m| m.stream.is_none());
        if !need_arm {
            return true;
        }
        let cached_pool = self
            .multi_rx
            .as_ref()
            .and_then(|state| state.pool.as_ref().cloned());
        let pool = match cached_pool {
            Some(pool) => pool,
            None => {
                let Ok(Ok(pool)) = Runtime::try_with_current(Runtime::buffer_pool) else {
                    if let Some(state) = self.multi_rx.as_deref_mut() {
                        state.enabled = false;
                    }
                    self.cleanup_multi_rx_if_disabled();
                    return false;
                };
                if let Some(state) = self.multi_rx.as_deref_mut() {
                    state.pool = Some(pool.clone());
                }
                pool
            }
        };
        // Linux 6.0–6.9 内核对 IORING_OP_RECV | IORING_RECV_MULTISHOT 要求 sqe.len == 0（块长由 BufferPool 控制），
        // 传入非零长度会返回 -EINVAL 并触发永久退回单次接收。
        let Ok(op) = RecvMulti::new(self.shared_fd(), &pool, 0, RecvFlags::empty()) else {
            if let Some(state) = self.multi_rx.as_deref_mut() {
                state.enabled = false;
                state.pool = None;
            }
            self.cleanup_multi_rx_if_disabled();
            return false;
        };
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::completion_receive_attempt();
        if let Some(state) = self.multi_rx.as_deref_mut() {
            state.stream = Some(compio::runtime::submit_multi(op).into_managed(pool));
        }
        true
    }

    /// 统一推进 Linux `io_uring` `RecvMulti` 状态机，返回 `None` 表示多发射不可用或已回退单次接收，
    /// `Some(Poll::Ready(Ok(None)))` 表示对端 EOF，`Some(Poll::Ready(Ok(Some(buf_ref))))` 表示就绪非空内核块。
    #[cfg(target_os = "linux")]
    fn poll_multi_next_chunk(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Option<Poll<Result<Option<BufferRef>, Error>>> {
        if !self.multi_rx.as_ref().is_some_and(|m| m.enabled) {
            return None;
        }
        loop {
            if !self.arm_multi_recv() {
                return None;
            }
            let state = self.multi_rx.as_deref_mut()?;
            let stream = state.stream.as_mut()?;
            match Pin::new(stream).poll_next(cx) {
                Poll::Pending => return Some(Poll::Pending),
                Poll::Ready(None) => {
                    state.observe_termination(true);
                    self.cleanup_multi_rx_if_disabled();
                    return None;
                }
                Poll::Ready(Some(Ok(maybe_buf))) => {
                    let terminated = state
                        .stream
                        .as_ref()
                        .is_some_and(FusedStream::is_terminated);
                    state.observe_termination(terminated);
                    let Some(buf_ref) = maybe_buf else {
                        self.cleanup_multi_rx_if_disabled();
                        return Some(Poll::Ready(Ok(None)));
                    };
                    if buf_ref.is_empty() {
                        self.cleanup_multi_rx_if_disabled();
                        return Some(Poll::Ready(Ok(None)));
                    }
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_received(buf_ref.len());
                    return Some(Poll::Ready(Ok(Some(buf_ref))));
                }
                Poll::Ready(Some(Err(err))) => {
                    // 单次 EINTR 重试而不永久禁用多发射；若流已终止则当场清理并在循环内重新挂载。
                    if err.kind() == io::ErrorKind::Interrupted {
                        if state
                            .stream
                            .as_ref()
                            .is_some_and(FusedStream::is_terminated)
                        {
                            state.stream = None;
                        }
                        continue;
                    }
                    let kind = err.kind();
                    if state.fallback_on_error(kind) {
                        if kind == io::ErrorKind::ResourceBusy && self.recv_sock_nonempty.is_some()
                        {
                            self.recv_sock_nonempty = Some(true);
                        }
                        self.cleanup_multi_rx_if_disabled();
                        return None;
                    }
                    return Some(Poll::Ready(Err(Error::Io(err))));
                }
            }
        }
    }

    /// 供完成式无缓冲 TLS 在 Linux `io_uring` 上直接持有内核 `BufferRef` 就地解密，消除密文拷贝与大窗零填充。
    #[cfg(all(target_os = "linux", feature = "tls-custom"))]
    fn poll_multi_direct_raw_rx(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Option<Poll<Result<bool, Error>>> {
        if let Some(state) = self.multi_rx.as_deref_mut() {
            state.bypass_multi_once = false;
            if state.raw_rx.is_some() {
                return Some(Poll::Ready(Ok(true)));
            }
        }
        let Some(outcome) = self.poll_multi_next_chunk(cx) else {
            if let Some(state) = self.multi_rx.as_deref_mut()
                && state.enabled
            {
                state.bypass_multi_once = true;
            }
            return None;
        };
        match outcome {
            Poll::Pending => Some(Poll::Pending),
            Poll::Ready(Err(err)) => Some(Poll::Ready(Err(err))),
            Poll::Ready(Ok(None)) => Some(Poll::Ready(Ok(false))),
            Poll::Ready(Ok(Some(buf_ref))) => {
                if let Some(state) = self.multi_rx.as_deref_mut() {
                    state.raw_rx = Some((buf_ref, 0));
                }
                Some(Poll::Ready(Ok(true)))
            }
        }
    }

    /// 供完成式无缓冲 TLS 在 Linux `io_uring` 上使用 Provided Buffer Ring 多发射接收密文。
    #[cfg(all(target_os = "linux", feature = "tls-custom"))]
    fn poll_multi_read_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        start: usize,
        end: usize,
    ) -> Option<Poll<Result<usize, Error>>> {
        #[inline]
        fn copy_into_vec_spare(vec: &mut Vec<u8>, start: usize, src: &[u8]) {
            let end_pos = start.saturating_add(src.len());
            if end_pos <= vec.len() {
                if let Some(dst) = vec.get_mut(start..end_pos) {
                    dst.copy_from_slice(src);
                }
            } else {
                vec.truncate(start);
                vec.extend_from_slice(src);
            }
        }

        let Some(vec) = buf.as_mut() else {
            return Some(Poll::Ready(Err(Error::InvalidInput("missing read buffer"))));
        };
        if start > vec.len() || start > end || end > vec.capacity() {
            return Some(Poll::Ready(Err(Error::InvalidInput(
                "invalid read slice bounds",
            ))));
        }
        let max_take = end - start;
        if max_take == 0 {
            return Some(Poll::Ready(Ok(0)));
        }

        let mut cur_start = start;
        // 优先排空上一块内核受管缓冲未能一次性取完的剩余密文，并在仍未填满目标区间时继续合并已就绪 CQE。
        if let Some(state) = self.multi_rx.as_deref_mut()
            && let Some((mut buf_ref, pos)) = state.raw_rx.take()
        {
            let avail = buf_ref.get(pos..).unwrap_or_default();
            let n = avail.len().min(max_take);
            if let Some(src) = avail.get(..n) {
                copy_into_vec_spare(vec, cur_start, src);
                cur_start = cur_start.saturating_add(n);
            }
            let next_pos = pos.saturating_add(n);
            if state.startup_zeroize
                && let Some(consumed) = buf_ref.get_mut(pos..next_pos)
            {
                consumed.zeroize();
            }
            if next_pos < buf_ref.len() {
                state.raw_rx = Some((buf_ref, next_pos));
                return Some(Poll::Ready(Ok(cur_start - start)));
            }
            self.cleanup_multi_rx_if_disabled();
            if cur_start >= end {
                return Some(Poll::Ready(Ok(cur_start - start)));
            }
        }
        if let Some(state) = self.multi_rx.as_deref_mut()
            && state.bypass_multi_once
        {
            state.bypass_multi_once = false;
            return if cur_start > start {
                Some(Poll::Ready(Ok(cur_start - start)))
            } else {
                None
            };
        }

        while cur_start < end {
            let Some(next_chunk) = self.poll_multi_next_chunk(cx) else {
                return if cur_start > start {
                    Some(Poll::Ready(Ok(cur_start - start)))
                } else {
                    None
                };
            };
            match next_chunk {
                Poll::Pending => {
                    return if cur_start > start {
                        Some(Poll::Ready(Ok(cur_start - start)))
                    } else {
                        Some(Poll::Pending)
                    };
                }
                Poll::Ready(Err(err)) => {
                    return if cur_start > start {
                        Some(Poll::Ready(Ok(cur_start - start)))
                    } else {
                        Some(Poll::Ready(Err(err)))
                    };
                }
                Poll::Ready(Ok(None)) => return Some(Poll::Ready(Ok(cur_start - start))),
                Poll::Ready(Ok(Some(mut buf_ref))) => {
                    let rem_take = end - cur_start;
                    let n = buf_ref.len().min(rem_take);
                    if let (Some(vec), Some(src)) = (buf.as_mut(), buf_ref.get(..n)) {
                        copy_into_vec_spare(vec, cur_start, src);
                        cur_start = cur_start.saturating_add(n);
                    }
                    let startup_zeroize = self
                        .multi_rx
                        .as_ref()
                        .is_some_and(|state| state.startup_zeroize);
                    if startup_zeroize && let Some(consumed) = buf_ref.get_mut(..n) {
                        consumed.zeroize();
                    }
                    if n < buf_ref.len() {
                        if let Some(state) = self.multi_rx.as_deref_mut() {
                            state.raw_rx = Some((buf_ref, n));
                        }
                        break;
                    }
                    self.cleanup_multi_rx_if_disabled();
                }
            }
        }
        Some(Poll::Ready(Ok(cur_start - start)))
    }

    #[cfg(target_os = "linux")]
    fn poll_multi_recv_into(
        &mut self,
        cx: &mut Context<'_>,
        rx: &mut RxBuffer,
    ) -> Option<Poll<Result<usize, Error>>> {
        match self.poll_multi_next_chunk(cx)? {
            Poll::Pending => Some(Poll::Pending),
            Poll::Ready(Err(err)) => Some(Poll::Ready(Err(err))),
            Poll::Ready(Ok(None)) => Some(Poll::Ready(Ok(0))),
            Poll::Ready(Ok(Some(mut buf_ref))) => {
                let n = buf_ref.len();
                let startup_zeroize = self.multi_rx.as_ref().is_some_and(|m| m.startup_zeroize);
                // 仅拷贝跨包边界单帧尾字节，其余整帧驻留于内核 BufferRef 就地零拷贝解析。
                match partition_multi_chunk(rx, &buf_ref) {
                    Ok(Some((pos, frame_tag, frame_end))) => {
                        if startup_zeroize
                            && pos > 0
                            && let Some(copied_prefix) = buf_ref.get_mut(..pos)
                        {
                            copied_prefix.zeroize();
                        }
                        if let Some(state) = self.multi_rx.as_deref_mut() {
                            state.direct_rx = Some(DirectMultiBuf {
                                buf: buf_ref,
                                pos,
                                frame_end,
                                frame_tag,
                                max_frame_len: rx.max_frame_len(),
                            });
                        }
                        Some(Poll::Ready(Ok(n)))
                    }
                    Ok(None) => {
                        if startup_zeroize {
                            buf_ref.zeroize();
                        }
                        self.cleanup_multi_rx_if_disabled();
                        Some(Poll::Ready(Ok(n)))
                    }
                    Err(err) => {
                        if startup_zeroize {
                            buf_ref.zeroize();
                        }
                        self.cleanup_multi_rx_if_disabled();
                        Some(Poll::Ready(Err(err)))
                    }
                }
            }
        }
    }
}

#[cfg(feature = "tls-custom")]
impl<S: NativeStream> RawStreamDriver for CompletionDriver<S> {
    #[inline]
    fn poll_write_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        offset: &mut usize,
        end: usize,
    ) -> Poll<Result<(), Error>> {
        CompletionDriver::poll_write_raw_vec(self, cx, buf, offset, end)
    }

    #[inline]
    fn has_pending_rx(&self) -> bool {
        CompletionDriver::has_pending_rx(self)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn is_direct_raw_rx_active(&self) -> bool {
        self.multi_rx
            .as_ref()
            .is_some_and(|m| m.enabled && !m.bypass_multi_once)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn enable_multishot_if_requested(&mut self, requested: bool) {
        if requested {
            let _ = self.prefer_receive_multi();
        }
    }

    #[inline]
    fn poll_read_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        start: usize,
        end: usize,
    ) -> Poll<Result<usize, Error>> {
        CompletionDriver::poll_read_raw_vec(self, cx, buf, start, end)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn poll_direct_raw_rx(&mut self, cx: &mut Context<'_>) -> Option<Poll<Result<bool, Error>>> {
        self.poll_multi_direct_raw_rx(cx)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn direct_raw_rx(&self) -> &[u8] {
        self.multi_rx
            .as_deref()
            .and_then(|state| state.raw_rx.as_ref())
            .and_then(|(buf_ref, pos)| buf_ref.get(*pos..))
            .unwrap_or_default()
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn direct_raw_rx_mut(&mut self) -> Option<&mut [u8]> {
        self.multi_rx
            .as_deref_mut()
            .and_then(|state| state.raw_rx.as_mut())
            .and_then(|(buf_ref, pos)| buf_ref.get_mut(*pos..))
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn advance_direct_raw_rx(&mut self, consumed: usize) {
        if consumed == 0 {
            return;
        }
        let exhausted = if let Some(state) = self.multi_rx.as_deref_mut()
            && let Some((buf_ref, pos)) = state.raw_rx.as_mut()
        {
            *pos = pos.saturating_add(consumed);
            if *pos >= buf_ref.len() {
                state.raw_rx = None;
                true
            } else {
                false
            }
        } else {
            false
        };
        if exhausted {
            self.cleanup_multi_rx_if_disabled();
        }
    }

    #[inline]
    fn set_optimistic_raw_rx(&mut self, active: bool) {
        #[cfg(unix)]
        self.set_optimistic_rx(active);
        #[cfg(not(unix))]
        let _ = active;
    }

    #[inline]
    fn finish_startup(&mut self) {
        ByteDriver::finish_startup(self);
    }

    #[inline]
    fn cancel_raw(&mut self) {
        ByteDriver::cancel_in_flight(self);
    }

    fn close_raw(self) -> impl Future<Output = Result<(), Error>> {
        ByteDriver::close_driver(self)
    }
}

impl<S: NativeStream> ByteDriver for CompletionDriver<S> {
    async fn send_sensitive(&mut self, packet: Zeroizing<Vec<u8>>) -> Result<(), Error> {
        let mut packet = SensitivePacket(packet);
        let mut offset = 0;
        #[cfg(unix)]
        if let Some(fd) = self.shared_fd.as_ref() {
            let flags = optimistic_send_flags();
            while offset < packet.buf_len() {
                let Some(slice) = packet.0.get(offset..) else {
                    break;
                };
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_send_attempt();
                match fd.send_with_flags(slice, flags) {
                    Ok(0) => {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "socket closed while sending request",
                        )));
                    }
                    Ok(written) => {
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::completion_sent(written);
                        offset += written;
                        if written < slice.len() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(Error::Io(error)),
                }
            }
        }
        while offset < packet.buf_len() {
            let op = Send::new(self.shared_fd(), packet.slice(offset..), send_flags());
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::completion_send_attempt();
            let BufResult(result, op) = submit(op).await;
            packet = op.into_inner().into_inner();
            match result {
                Ok(0) => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "socket closed while sending request",
                    )));
                }
                Ok(written) => {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_sent(written);
                    offset += written;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Io(error)),
            }
        }
        Ok(())
    }

    #[inline]
    fn has_pending_tx(&self) -> bool {
        self.pending_tx.is_some()
    }

    #[inline]
    fn try_send_vectored_direct(
        &mut self,
        slices: &[io::IoSlice<'_>],
    ) -> Result<Option<usize>, Error> {
        #[cfg(unix)]
        {
            if self.pending_tx.is_some() {
                return Ok(None);
            }
            let Some(fd) = self.shared_fd.as_ref() else {
                return Ok(None);
            };
            let flags = optimistic_send_flags();
            loop {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_send_attempt();
                match fd.send_vectored_with_flags(slices, flags) {
                    Ok(0) => {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "socket closed while sending request",
                        )));
                    }
                    Ok(n) => {
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::completion_sent(n);
                        return Ok(Some(n));
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(Some(0)),
                    Err(err) => return Err(Error::Io(err)),
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = slices;
            Ok(None)
        }
    }

    fn poll_send_ring(
        &mut self,
        cx: &mut Context<'_>,
        tx: &mut TxRing,
        promote_ready: bool,
    ) -> Poll<Result<(), Error>> {
        loop {
            #[cfg(unix)]
            if self.pending_tx.is_none()
                && let Some(fd) = self.shared_fd.as_ref()
            {
                let flags = optimistic_send_flags();
                loop {
                    if tx.has_multiple_send_slices(promote_ready) {
                        let (iovs, count, total) = tx.peek_iovecs(promote_ready);
                        let slices = iovs.get(..count).unwrap_or_default();
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::completion_send_attempt();
                        match fd.send_vectored_with_flags(slices, flags) {
                            Ok(0) => {
                                return Poll::Ready(Err(Error::Io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "socket closed while sending request",
                                ))));
                            }
                            Ok(n) => {
                                #[cfg(feature = "diagnostics")]
                                crate::diagnostics::completion_sent(n);
                                tx.advance_vectored(n);
                                if n < total {
                                    break;
                                }
                                if !tx.has_sendable(promote_ready) {
                                    return Poll::Ready(Ok(()));
                                }
                                continue;
                            }
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                            Err(err) => return Poll::Ready(Err(Error::Io(err))),
                        }
                    }
                    let Some(slice) = tx.peek_for_send(promote_ready) else {
                        return Poll::Ready(Ok(()));
                    };
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_send_attempt();
                    match fd.send_with_flags(slice, flags) {
                        Ok(0) => {
                            return Poll::Ready(Err(Error::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "socket closed while sending request",
                            ))));
                        }
                        Ok(n) => {
                            #[cfg(feature = "diagnostics")]
                            crate::diagnostics::completion_sent(n);
                            let full = n == slice.len();
                            tx.advance_in_flight(n);
                            if !full {
                                break;
                            }
                            if !tx.has_sendable(promote_ready) {
                                return Poll::Ready(Ok(()));
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => return Poll::Ready(Err(Error::Io(err))),
                    }
                }
            }

            let BufResult(res, op) = if let Some(fut) = self.pending_tx.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(out) => {
                        self.pending_tx = None;
                        out
                    }
                }
            } else {
                let Some((vec, offset)) = tx.take_for_send(promote_ready)? else {
                    return Poll::Ready(Ok(()));
                };
                let len = vec.len();
                if offset >= len {
                    tx.return_from_send(vec, len);
                    continue;
                }
                let sliced = vec.slice(offset..len);
                let op = Send::new(self.shared_fd(), sliced, send_flags());
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_send_attempt();
                let mut fut = submit(op);
                match Pin::new(&mut fut).poll(cx) {
                    Poll::Pending => {
                        self.pending_tx = Some(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready(out) => out,
                }
            };
            let slice = op.into_inner();
            let offset = slice.begin();
            let vec = slice.into_inner();
            match res {
                Ok(0) => {
                    tx.return_from_send(vec, offset);
                    return Poll::Ready(Err(Error::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "socket closed while sending request",
                    ))));
                }
                Ok(n) => {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_sent(n);
                    tx.return_from_send(vec, offset.saturating_add(n));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    tx.return_from_send(vec, offset);
                }
                Err(err) => {
                    tx.return_from_send(vec, offset);
                    return Poll::Ready(Err(Error::Io(err)));
                }
            }
        }
    }

    fn poll_recv_into(
        &mut self,
        cx: &mut Context<'_>,
        rx: &mut RxBuffer,
    ) -> Poll<Result<usize, Error>> {
        #[cfg(target_os = "linux")]
        if self.pending_rx.is_none()
            && self.multi_rx.is_some()
            && let Some(outcome) = self.poll_multi_recv_into(cx, rx)
        {
            return outcome;
        }

        // 内核明确标记套接字非空或当前协议交换仍处于连续收帧态时，先执行一次乐观非阻塞排空，
        // 省去全双工流水线与分片大响应下的单次 Recv 堆分配、`io_uring_enter` 与协程切换。
        #[cfg(unix)]
        if self.pending_rx.is_none()
            && self.shared_fd.is_some()
            && self.should_try_nonblocking_recv()
        {
            let dst = rx.prepare_recv_slice_mut()?;
            let dst_len = dst.len();
            let flags = RecvFlags::DONTWAIT.bits().cast_signed();
            let outcome = if let Some(fd) = self.shared_fd.as_ref() {
                loop {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_receive_attempt();
                    match fd.recv_with_flags(dst.as_uninit(), flags) {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        other => break Some(other),
                    }
                }
            } else {
                None
            };
            match outcome {
                Some(Ok(0)) => {
                    self.clear_sock_nonempty();
                    return Poll::Ready(Ok(0));
                }
                Some(Ok(n)) => {
                    self.record_nonblocking_recv(n, dst_len);
                    rx.commit_recv_bytes(n);
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::completion_received(n);
                    return Poll::Ready(Ok(n));
                }
                Some(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => {
                    self.clear_sock_nonempty();
                }
                Some(Err(err)) => {
                    self.clear_sock_nonempty();
                    return Poll::Ready(Err(Error::Io(err)));
                }
                None => {}
            }
        }

        loop {
            let BufResult(res, op) = if let Some(fut) = self.pending_rx.as_mut() {
                #[cfg(target_os = "linux")]
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((buf_res, extra)) => {
                        self.pending_rx = None;
                        if self.recv_sock_nonempty.is_some() {
                            self.recv_sock_nonempty = extra.sock_nonempty().ok();
                        }
                        buf_res
                    }
                }
                #[cfg(not(target_os = "linux"))]
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(buf_res) => {
                        self.pending_rx = None;
                        buf_res
                    }
                }
            } else {
                let (buf, start, end) = rx.prepare_recv_buf()?;
                let sliced = buf.slice(start..end);
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_receive_attempt();
                let mut fut = self.submit_recv(sliced);
                #[cfg(target_os = "linux")]
                match Pin::new(&mut fut).poll(cx) {
                    Poll::Pending => {
                        self.pending_rx = Some(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((buf_res, extra)) => {
                        if self.recv_sock_nonempty.is_some() {
                            self.recv_sock_nonempty = extra.sock_nonempty().ok();
                        }
                        buf_res
                    }
                }
                #[cfg(not(target_os = "linux"))]
                match Pin::new(&mut fut).poll(cx) {
                    Poll::Pending => {
                        self.pending_rx = Some(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready(buf_res) => buf_res,
                }
            };
            let slice = op.into_inner();
            #[cfg(unix)]
            let slice_begin = slice.begin();
            #[cfg(unix)]
            let slice_end = slice.end();
            let vec = slice.into_inner();
            #[cfg(unix)]
            let requested_len = slice_end
                .unwrap_or_else(|| vec.capacity())
                .saturating_sub(slice_begin);
            match res {
                Ok(n) => {
                    #[cfg(unix)]
                    self.record_completion_recv(n, requested_len);
                    rx.return_recv_buf(vec, n);
                    #[cfg(feature = "diagnostics")]
                    if n > 0 {
                        crate::diagnostics::completion_received(n);
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    rx.return_recv_buf(vec, 0);
                    continue;
                }
                Err(err) => {
                    rx.return_recv_buf(vec, 0);
                    return Poll::Ready(Err(Error::Io(err)));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn has_direct_frame(&self) -> bool {
        self.multi_rx
            .as_ref()
            .is_some_and(|m| m.direct_rx.is_some())
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn prefers_drop_idle_rx(&self) -> bool {
        self.multi_rx.as_ref().is_some_and(|m| m.enabled)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn current_direct_frame(&self) -> Option<Frame<'_>> {
        let d = self.multi_rx.as_ref()?.direct_rx.as_ref()?;
        let payload_start = d.pos.checked_add(5)?;
        let payload = d.buf.get(payload_start..d.frame_end)?;
        Some(Frame {
            tag: d.frame_tag,
            payload,
        })
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn consume_direct_frame(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
        let Some(state) = self.multi_rx.as_deref_mut() else {
            return Ok(());
        };
        let Some(mut d) = state.direct_rx.take() else {
            return Ok(());
        };
        if state.startup_zeroize
            && let Some(slice) = d.buf.get_mut(d.pos..d.frame_end)
        {
            slice.zeroize();
        }
        d.pos = d.frame_end;
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::frame();
        let next = {
            let remaining = d.buf.get(d.pos..).unwrap_or_default();
            advance_direct_tail(rx, remaining, d.max_frame_len)
        };
        match next {
            Ok(Some((next_tag, next_total))) => {
                d.frame_tag = next_tag;
                d.frame_end = d.pos.saturating_add(next_total);
                state.direct_rx = Some(d);
                Ok(())
            }
            Ok(None) => {
                if state.startup_zeroize
                    && let Some(tail) = d.buf.get_mut(d.pos..)
                {
                    tail.zeroize();
                }
                drop(d);
                self.cleanup_multi_rx_if_disabled();
                Ok(())
            }
            Err(err) => {
                if state.startup_zeroize
                    && let Some(tail) = d.buf.get_mut(d.pos..)
                {
                    tail.zeroize();
                }
                drop(d);
                self.cleanup_multi_rx_if_disabled();
                Err(err)
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[cold]
    fn consume_sensitive_direct_frame(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
        if let Some(state) = self.multi_rx.as_deref_mut()
            && !state.startup_zeroize
            && let Some(d) = state.direct_rx.as_mut()
            && let Some(slice) = d.buf.get_mut(d.pos..d.frame_end)
        {
            slice.zeroize();
        }
        self.consume_direct_frame(rx)
    }

    #[inline]
    fn finish_startup(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(state) = self.multi_rx.as_deref_mut() {
            state.startup_zeroize = false;
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn drain_direct_frames<F>(
        &mut self,
        rx: &mut RxBuffer,
        max_diagnostic_bytes: usize,
        on_frame: F,
    ) -> Result<(), Error>
    where
        F: FnMut(Frame<'_>) -> DrainAction,
    {
        let Some(state) = self.multi_rx.as_deref_mut() else {
            return Ok(());
        };
        let Some(mut d) = state.direct_rx.take() else {
            return Ok(());
        };
        let startup_zeroize = state.startup_zeroize;
        let initial_pos = d.pos;
        let DirectDrainOutcome {
            pos,
            tag,
            frame_end,
            keep_direct,
            spill_needed,
            spill_malformed,
            err_out,
        } = drain_direct_slice(
            &d.buf,
            d.pos,
            d.frame_tag,
            d.frame_end,
            d.max_frame_len,
            max_diagnostic_bytes,
            on_frame,
        );
        if let Some(err) = err_out {
            if startup_zeroize && let Some(slice) = d.buf.get_mut(initial_pos..) {
                slice.zeroize();
            }
            drop(d);
            self.cleanup_multi_rx_if_disabled();
            return Err(err);
        }
        if spill_needed {
            let res = {
                let remaining = d.buf.get(pos..).unwrap_or_default();
                spill_direct_tail(rx, remaining, spill_malformed)
            };
            if startup_zeroize && let Some(slice) = d.buf.get_mut(initial_pos..) {
                slice.zeroize();
            }
            drop(d);
            self.cleanup_multi_rx_if_disabled();
            res?;
            return Ok(());
        }
        if startup_zeroize
            && pos > initial_pos
            && let Some(slice) = d.buf.get_mut(initial_pos..pos)
        {
            slice.zeroize();
        }
        if keep_direct {
            d.pos = pos;
            d.frame_tag = tag;
            d.frame_end = frame_end;
            state.direct_rx = Some(d);
        } else {
            drop(d);
            self.cleanup_multi_rx_if_disabled();
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn drain_direct_prefix<F>(
        &mut self,
        rx: &mut RxBuffer,
        mut consume_prefix: F,
    ) -> Result<bool, Error>
    where
        F: FnMut(&[u8], usize) -> (usize, bool),
    {
        let Some(state) = self.multi_rx.as_deref_mut() else {
            return Ok(false);
        };
        let Some(mut d) = state.direct_rx.take() else {
            return Ok(false);
        };
        let startup_zeroize = state.startup_zeroize;
        let initial_pos = d.pos;
        let (consumed, stopped) = {
            let unread = d.buf.get(initial_pos..).unwrap_or_default();
            consume_prefix(unread, d.max_frame_len)
        };
        if consumed == 0 {
            state.direct_rx = Some(d);
            return Ok(stopped);
        }
        let next_pos = initial_pos.saturating_add(consumed).min(d.buf.len());
        d.pos = next_pos;
        let next = {
            let remaining = d.buf.get(next_pos..).unwrap_or_default();
            advance_direct_tail(rx, remaining, d.max_frame_len)
        };
        match next {
            Ok(Some((next_tag, next_total))) => {
                if startup_zeroize && let Some(slice) = d.buf.get_mut(initial_pos..next_pos) {
                    slice.zeroize();
                }
                d.frame_tag = next_tag;
                d.frame_end = next_pos.saturating_add(next_total);
                state.direct_rx = Some(d);
                Ok(stopped)
            }
            Ok(None) => {
                if startup_zeroize && let Some(slice) = d.buf.get_mut(initial_pos..) {
                    slice.zeroize();
                }
                drop(d);
                self.cleanup_multi_rx_if_disabled();
                Ok(stopped)
            }
            Err(err) => {
                if startup_zeroize && let Some(slice) = d.buf.get_mut(initial_pos..) {
                    slice.zeroize();
                }
                drop(d);
                self.cleanup_multi_rx_if_disabled();
                Err(err)
            }
        }
    }

    #[inline]
    fn set_optimistic_recv(&mut self, active: bool) {
        #[cfg(unix)]
        self.set_optimistic_rx(active);
        #[cfg(not(unix))]
        let _ = active;
    }

    #[cold]
    fn cancel_in_flight(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.multi_rx = None;
            self.recv_sock_nonempty = None;
        }
        #[cfg(unix)]
        {
            self.optimistic_rx = false;
        }
        self.pending_rx = None;
        self.pending_tx = None;
    }

    async fn close_driver(mut self) -> Result<(), Error> {
        self.cancel_in_flight();
        #[cfg(unix)]
        {
            self.shared_fd = None;
        }
        self.socket.close_native().await?;
        Ok(())
    }
}

#[cfg(any(target_os = "linux", feature = "tls-custom", test))]
pub(super) struct DirectDrainOutcome {
    pub(super) pos: usize,
    pub(super) tag: u8,
    pub(super) frame_end: usize,
    pub(super) keep_direct: bool,
    pub(super) spill_needed: bool,
    pub(super) spill_malformed: bool,
    pub(super) err_out: Option<Error>,
}

#[cfg(any(target_os = "linux", feature = "tls-custom", test))]
#[inline]
pub(super) fn drain_direct_slice<F>(
    slice: &[u8],
    mut pos: usize,
    mut tag: u8,
    mut frame_end: usize,
    max_frame_len: usize,
    max_diagnostic_bytes: usize,
    mut on_frame: F,
) -> DirectDrainOutcome
where
    F: FnMut(Frame<'_>) -> DrainAction,
{
    let max_payload_u32 = max_frame_len
        .checked_sub(5)
        .map(|n| u32::try_from(n).unwrap_or(u32::MAX).min(0x7fff_fffb));
    let mut keep_direct = false;
    let mut err_out: Option<Error> = None;
    let mut spill_needed = false;
    let mut spill_malformed = false;
    #[cfg(feature = "diagnostics")]
    let mut drained_frames = 0_usize;
    while let Some(payload) = slice.get(pos.saturating_add(5)..frame_end) {
        if matches!(tag, b'E' | b'N') && payload.len() > max_diagnostic_bytes {
            err_out = Some(oversized_diagnostic(
                Frame { tag, payload },
                max_diagnostic_bytes,
            ));
            break;
        }
        let action = on_frame(Frame { tag, payload });
        match action {
            DrainAction::KeepAndStop => {
                keep_direct = true;
                break;
            }
            DrainAction::Continue | DrainAction::ConsumeAndStop => {
                pos = frame_end;
                #[cfg(feature = "diagnostics")]
                {
                    drained_frames = drained_frames.saturating_add(1);
                }
                let remaining = slice.get(pos..).unwrap_or_default();
                if let Some(max_p) = max_payload_u32
                    && let Some((&[next_tag, b0, b1, b2, b3], after_hdr)) =
                        remaining.split_first_chunk::<5>()
                {
                    let declared = u32::from_be_bytes([b0, b1, b2, b3]);
                    let payload_u32 = declared.wrapping_sub(4);
                    if payload_u32 <= max_p
                        && let Ok(payload_len) = usize::try_from(payload_u32)
                    {
                        if payload_len <= after_hdr.len() {
                            tag = next_tag;
                            frame_end = pos.saturating_add(5).saturating_add(payload_len);
                            if matches!(action, DrainAction::ConsumeAndStop) {
                                keep_direct = true;
                                break;
                            }
                            continue;
                        }
                        spill_needed = true;
                        break;
                    }
                }
                if !remaining.is_empty() {
                    match frame_header(remaining, max_frame_len) {
                        Err(err) => {
                            if matches!(action, DrainAction::Continue) {
                                err_out = Some(Error::protocol(err));
                            } else {
                                spill_needed = true;
                                spill_malformed = true;
                            }
                        }
                        Ok(_) => {
                            spill_needed = true;
                        }
                    }
                }
                break;
            }
        }
    }
    #[cfg(feature = "diagnostics")]
    if drained_frames > 0 {
        crate::diagnostics::frames(drained_frames);
    }
    DirectDrainOutcome {
        pos,
        tag,
        frame_end,
        keep_direct,
        spill_needed,
        spill_malformed,
        err_out,
    }
}

/// 将零拷贝块剩余的半帧或损坏帧头转入 `rx` 以便后续拼帧或按序报错（复用已完成的帧头判定，零重复解析）。
#[cfg(any(target_os = "linux", feature = "tls-custom", test))]
#[cold]
#[inline(never)]
pub(super) fn spill_direct_tail(
    rx: &mut RxBuffer,
    remaining: &[u8],
    malformed_header: bool,
) -> Result<(), Error> {
    if remaining.is_empty() {
        return Ok(());
    }
    if malformed_header {
        let head = remaining.get(..remaining.len().min(5)).unwrap_or_default();
        rx.append_slice(head)?;
    } else {
        rx.append_slice(remaining)?;
    }
    Ok(())
}

/// 推进零拷贝直接块尾切片：
/// - 存在完整下一帧时返回 `Ok(Some((tag, frame_len)))` 留在原缓冲就地消费；
/// - 存在半帧或不足帧头时将尾切片搬入 `rx` 以便后续拼帧；
/// - 尾帧头本身损坏时仅复制前 5 字节供下次协议校验返回 `Error::Protocol`，避免超长尾部先触发 `Error::Limit`。
#[cfg(any(target_os = "linux", feature = "tls-custom", test))]
#[inline]
pub(super) fn advance_direct_tail(
    rx: &mut RxBuffer,
    remaining: &[u8],
    max_frame_len: usize,
) -> Result<Option<(u8, usize)>, Error> {
    if remaining.is_empty() {
        return Ok(None);
    }
    match frame_header(remaining, max_frame_len) {
        Ok(Some((next_tag, next_total))) if next_total <= remaining.len() => {
            Ok(Some((next_tag, next_total)))
        }
        Ok(Some(_) | None) => {
            spill_direct_tail(rx, remaining, false)?;
            Ok(None)
        }
        Err(_) => {
            spill_direct_tail(rx, remaining, true)?;
            Ok(None)
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn multishot_fallback_distinguishes_pressure_capability_and_stream_failure() {
        let mut state = MultiRecvState::new();
        assert!(state.fallback_on_error(io::ErrorKind::ResourceBusy));
        assert!(state.enabled);
        assert!(!state.fallback_on_error(io::ErrorKind::ConnectionReset));
        state.observe_termination(true);
        state.observe_termination(false);
        state.observe_termination(true);
        state.observe_termination(true);
        assert!(state.enabled);
        state.observe_termination(true);
        assert!(!state.enabled);
        for unsupported in [io::ErrorKind::Unsupported, io::ErrorKind::InvalidInput] {
            state.enabled = true;
            assert!(state.fallback_on_error(unsupported));
            assert!(!state.enabled);
        }
    }

    #[test]
    fn partition_multi_chunk_preserves_zero_copy_after_split_frames() {
        let mut rx = RxBuffer::new(4096, 64 * 1024, true).unwrap();

        // 模拟帧 1（BindComplete: 5 字节）与帧 2（ReadyForQuery: 6 字节）跨越块边界拆分。
        let frame1 = [b'2', 0, 0, 0, 4];
        let frame2 = [b'Z', 0, 0, 0, 5, b'I'];
        let frame3 = [
            b'C', 0, 0, 0, 13, b'S', b'E', b'L', b'E', b'C', b'T', b' ', b'1', 0,
        ];

        // 1. 仅前 3 字节帧头落入 rx（跨包半帧头）。
        let (f1_head, f1_tail) = frame1.split_at(3);
        let res1 = partition_multi_chunk(&mut rx, f1_head).unwrap();
        assert_eq!(res1, None);
        assert_eq!(rx.unread_len(), 3);
        assert!(!rx.has_complete_frame().unwrap());

        // 2. 第二块包含帧 1 剩余 2 字节 + 完整帧 2 + 完整帧 3：
        //    rx 仅接收帧 1 剩余 2 字节，帧 2 与帧 3 留在零拷贝切片中直接解析。
        let mut chunk2 = Vec::new();
        chunk2.extend_from_slice(f1_tail);
        chunk2.extend_from_slice(&frame2);
        chunk2.extend_from_slice(&frame3);

        let res2 = partition_multi_chunk(&mut rx, &chunk2).unwrap();
        assert_eq!(res2, Some((2, b'Z', 8)));
        assert_eq!(rx.unread_len(), 5);
        assert!(rx.has_complete_frame().unwrap());
        let f1 = rx.current_frame().unwrap().unwrap();
        assert_eq!(f1.tag, b'2');
        assert!(f1.payload.is_empty());
        rx.consume_frame().unwrap();
        assert!(!rx.has_unread());

        // 3. 帧 3 的载荷跨界拆分，下一块携带剩余载荷与损坏尾帧头时，先合法交付帧 3 再报协议错误。
        let (f3_head, f3_tail) = frame3.split_at(8);
        let res3 = partition_multi_chunk(&mut rx, f3_head).unwrap();
        assert_eq!(res3, None);
        let mut chunk4 = Vec::new();
        chunk4.extend_from_slice(f3_tail);
        chunk4.extend_from_slice(&[b'Z', 0, 0, 0, 2]); // 非法帧长 < 4
        let res4 = partition_multi_chunk(&mut rx, &chunk4).unwrap();
        assert_eq!(res4, None);
        let f3 = rx.current_frame().unwrap().unwrap();
        assert_eq!(f3.tag, b'C');
        rx.consume_frame().unwrap();
        assert!(matches!(
            rx.has_complete_frame(),
            Err(Error::Protocol(err))
                if matches!(*err, crate::wire::ProtocolError::InvalidFrameLength(2))
        ));
    }

    #[test]
    fn advance_direct_tail_preserves_protocol_error_under_tight_limit() {
        let mut rx = RxBuffer::new(32, 16, true).unwrap();
        let mut corrupt_tail = vec![b'Z', 0, 0, 0, 2];
        corrupt_tail.resize(128, b'x');
        assert_eq!(
            advance_direct_tail(&mut rx, &corrupt_tail, 16).unwrap(),
            None
        );
        assert_eq!(rx.unread_len(), 5);
        assert!(matches!(
            rx.has_complete_frame(),
            Err(Error::Protocol(err))
                if matches!(*err, crate::wire::ProtocolError::InvalidFrameLength(2))
        ));
    }

    #[test]
    fn optimistic_rx_prediction_requires_full_window_and_defers_to_cqe_flag() {
        // 未填满接收窗口时不再盲目预测仍有可读数据，消除下一轮必败 -EAGAIN 系统调用。
        assert!(!should_predict_more_rx(0, 8192, false));
        assert!(!should_predict_more_rx(35, 8192, false));
        assert!(!should_predict_more_rx(8191, 8192, false));
        assert!(should_predict_more_rx(8192, 8192, false));

        // Linux io_uring CQE 已提供精确 SOCK_NONEMPTY 标记时不额外置位 optimistic_rx。
        assert!(!should_predict_more_rx(8192, 8192, true));
        assert!(!should_predict_more_rx(35, 8192, true));
    }

    #[test]
    fn drain_direct_slice_reports_corrupt_next_header_immediately_on_continue() {
        let mut buf = vec![b'2', 0, 0, 0, 4];
        // 紧邻一条长度非法（declared = 2 < 4）的损坏帧头。
        buf.extend_from_slice(&[b'Z', 0, 0, 0, 2, b'I']);

        // 1. Continue 路径遇到紧邻损坏帧头时当场返回协议错误，不触发 spill_direct_tail 分配。
        let mut seen = 0_usize;
        let cont = drain_direct_slice(&buf, 0, b'2', 5, 1024, 256, |frame| {
            assert_eq!(frame.tag, b'2');
            seen += 1;
            DrainAction::Continue
        });
        assert_eq!(seen, 1);
        assert_eq!((cont.pos, cont.tag, cont.frame_end), (5, b'2', 5));
        assert!(!cont.keep_direct);
        assert!(!cont.spill_needed);
        assert!(matches!(
            cont.err_out,
            Some(Error::Protocol(err))
                if matches!(*err, crate::wire::ProtocolError::InvalidFrameLength(2))
        ));

        // 2. ConsumeAndStop 路径在协议边界主动停止时正常完成当前步，仅将 5 字节损坏头延迟溢出至 RxBuffer。
        let stop = drain_direct_slice(&buf, 0, b'2', 5, 1024, 256, |_| DrainAction::ConsumeAndStop);
        assert!(stop.err_out.is_none());
        assert!(stop.spill_needed);
        assert!(stop.spill_malformed);
        let mut rx = RxBuffer::new(64, 1024, true).unwrap();
        spill_direct_tail(&mut rx, buf.get(stop.pos..).unwrap(), stop.spill_malformed).unwrap();
        assert_eq!(rx.unread_len(), 5);
        assert!(matches!(
            rx.has_complete_frame(),
            Err(Error::Protocol(err))
                if matches!(*err, crate::wire::ProtocolError::InvalidFrameLength(2))
        ));
    }
}
