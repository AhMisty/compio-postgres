//! 跨平台 Compio 完成式套接字驱动（Linux `io_uring` / Windows IOCP / macOS polling）
//! 与跨平台 TCP 套接字选项（`SO_RCVBUF`、`SO_SNDBUF`、Keepalive、`TCP_NODELAY`）。

#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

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
    buf::IoBufMut as _,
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
#[cfg(target_os = "linux")]
use crate::transport::{DrainAction, oversized_diagnostic};
#[cfg(target_os = "linux")]
use crate::wire::Frame;
#[cfg(any(target_os = "linux", test))]
use crate::wire::frame_header;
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

/// 完成式与就绪式驱动共用的原生 Compio 套接字抽象。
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
#[cfg(any(target_os = "linux", test))]
fn partition_multi_chunk(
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

impl<S: NativeStream> CompletionDriver<S> {
    /// 包装已建立的原生 Compio 套接字。
    pub(crate) fn new(socket: S) -> Self {
        #[cfg(unix)]
        let shared_fd = {
            let fd = socket.to_shared_fd();
            // Apple 平台缺少 MSG_NOSIGNAL，在套接字上启用 SO_NOSIGPIPE 以保持与 Linux/BSD 对称的 EPIPE 语义。
            #[cfg(target_vendor = "apple")]
            drop(fd.set_nosigpipe(true));
            Some(fd)
        };
        Self {
            #[cfg(target_os = "linux")]
            multi_rx: None,
            pending_rx: None,
            pending_tx: None,
            #[cfg(target_os = "linux")]
            recv_sock_nonempty: Runtime::try_with_current(|rt| {
                rt.driver_type() == DriverType::IoUring
            })
            .unwrap_or(false)
            .then_some(false),
            #[cfg(unix)]
            shared_fd,
            socket,
        }
    }

    #[inline]
    fn shared_fd(&self) -> SharedFd<Socket> {
        #[cfg(unix)]
        if let Some(fd) = &self.shared_fd {
            return fd.clone();
        }
        self.socket.to_shared_fd()
    }

    /// 检测当前 Linux 内核主版本是否达到 6.0+（`IORING_OP_RECV | IORING_RECV_MULTISHOT` 的最低内核要求）。
    ///
    /// Linux 5.19 虽支持 Provided Buffer Ring，但 `compio-driver` 的 `RecvMulti` 在 `< 6.0` 上会静默退化为
    /// `sqe.len = 0` 的单次 `IORING_OP_RECV`，立即以 `res = 0` 完成并被误判为对端 EOF；
    /// 因此低于 6.0 时固定回退单次 `Recv` + `poll_first()`。
    #[cfg(target_os = "linux")]
    fn linux_kernel_supports_recv_multi() -> bool {
        static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *SUPPORTED.get_or_init(|| {
            let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
                return false;
            };
            release
                .trim()
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|major| major >= 6)
        })
    }

    /// 在 Linux `io_uring` 上显式开启 Provided Buffer Ring 多发射接收（明文与完成式 TLS 共用）。
    #[cfg(target_os = "linux")]
    pub(crate) fn prefer_receive_multi(&mut self) -> bool {
        if self.recv_sock_nonempty.is_none() || !Self::linux_kernel_supports_recv_multi() {
            return false;
        }
        self.multi_rx = Some(Box::new(MultiRecvState {
            direct_rx: None,
            #[cfg(feature = "tls-custom")]
            raw_rx: None,
            stream: None,
            enabled: true,
            startup_zeroize: true,
            #[cfg(feature = "tls-custom")]
            bypass_multi_once: false,
            terminated_streak: 0,
        }));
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

        // 内核明确标记套接字仍有未读数据时先乐观非阻塞排空，省去单次 Recv 堆分配与 io_uring_enter。
        #[cfg(target_os = "linux")]
        if self.pending_rx.is_none()
            && self.recv_sock_nonempty == Some(true)
            && let Some(fd) = self.shared_fd.as_ref()
        {
            let Some(vec) = buf.as_deref_mut() else {
                return Poll::Ready(Err(Error::InvalidInput("missing read buffer")));
            };
            let Some(dst) = vec.get_mut(start..end) else {
                return Poll::Ready(Err(Error::InvalidInput("invalid read slice bounds")));
            };
            if <[u8]>::is_empty(dst) {
                return Poll::Ready(Ok(0));
            }
            let flags = RecvFlags::DONTWAIT.bits().cast_signed();
            loop {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_receive_attempt();
                match fd.recv_with_flags(dst.as_uninit(), flags) {
                    Ok(0) => {
                        self.recv_sock_nonempty = Some(false);
                        return Poll::Ready(Ok(0));
                    }
                    Ok(n) => {
                        if n < dst.len() {
                            self.recv_sock_nonempty = Some(false);
                        }
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::completion_received(n);
                        return Poll::Ready(Ok(n));
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        self.recv_sock_nonempty = Some(false);
                        break;
                    }
                    Err(err) => {
                        self.recv_sock_nonempty = Some(false);
                        return Poll::Ready(Err(Error::Io(err)));
                    }
                }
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
                let Some(vec) = buf.take() else {
                    return Poll::Ready(Err(Error::InvalidInput("missing read buffer")));
                };
                if cur_start > cur_end || cur_end > vec.len() {
                    *buf = Some(vec);
                    return Poll::Ready(Err(Error::InvalidInput("invalid read slice bounds")));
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
            cur_end = slice_end.unwrap_or(vec.len());
            *buf = Some(vec);
            match res {
                Ok(n) => {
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
    #[cold]
    #[inline(never)]
    fn finish_direct_chunk(
        &mut self,
        rx: &mut RxBuffer,
        malformed_header: bool,
    ) -> Result<(), Error> {
        if let Some(state) = self.multi_rx.as_deref_mut()
            && let Some(mut d) = state.direct_rx.take()
        {
            let startup_zeroize = state.startup_zeroize;
            let res = {
                let remaining = d.buf.get(d.pos..).unwrap_or_default();
                spill_direct_tail(rx, remaining, malformed_header)
            };
            if startup_zeroize && let Some(tail) = d.buf.get_mut(d.pos..) {
                tail.zeroize();
            }
            res?;
        }
        self.cleanup_multi_rx_if_disabled();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn arm_multi_recv(&mut self) -> bool {
        let need_arm = self.multi_rx.as_ref().is_some_and(|m| m.stream.is_none());
        if !need_arm {
            return true;
        }
        let Ok(Ok(pool)) = Runtime::try_with_current(Runtime::buffer_pool) else {
            if let Some(state) = self.multi_rx.as_deref_mut() {
                state.enabled = false;
            }
            self.cleanup_multi_rx_if_disabled();
            return false;
        };
        // Linux 6.0–6.9 内核对 IORING_OP_RECV | IORING_RECV_MULTISHOT 要求 sqe.len == 0（块长由 BufferPool 控制），
        // 传入非零长度会返回 -EINVAL 并触发永久退回单次接收。
        let Ok(op) = RecvMulti::new(self.shared_fd(), &pool, 0, RecvFlags::empty()) else {
            if let Some(state) = self.multi_rx.as_deref_mut() {
                state.enabled = false;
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
        let Some(vec) = buf.as_deref_mut() else {
            return Some(Poll::Ready(Err(Error::InvalidInput("missing read buffer"))));
        };
        let Some(dst) = vec.get_mut(start..end) else {
            return Some(Poll::Ready(Err(Error::InvalidInput(
                "invalid read slice bounds",
            ))));
        };
        if <[u8]>::is_empty(dst) {
            return Some(Poll::Ready(Ok(0)));
        }

        // 优先排空上一块内核受管缓冲未能一次性放入 dst 的剩余密文。
        let drained = RawStreamDriver::take_direct_raw_rx_into(self, dst);
        if drained > 0 {
            return Some(Poll::Ready(Ok(drained)));
        }
        if let Some(state) = self.multi_rx.as_deref_mut()
            && state.bypass_multi_once
        {
            state.bypass_multi_once = false;
            return None;
        }

        match self.poll_multi_next_chunk(cx)? {
            Poll::Pending => Some(Poll::Pending),
            Poll::Ready(Err(err)) => Some(Poll::Ready(Err(err))),
            Poll::Ready(Ok(None)) => Some(Poll::Ready(Ok(0))),
            Poll::Ready(Ok(Some(buf_ref))) => {
                let n = buf_ref.len().min(dst.len());
                if let (Some(src), Some(out)) = (buf_ref.get(..n), dst.get_mut(..n)) {
                    out.copy_from_slice(src);
                }
                if n < buf_ref.len() {
                    if let Some(state) = self.multi_rx.as_deref_mut() {
                        state.raw_rx = Some((buf_ref, n));
                    }
                } else {
                    self.cleanup_multi_rx_if_disabled();
                }
                Some(Poll::Ready(Ok(n)))
            }
        }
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

    #[cfg(target_os = "linux")]
    #[inline]
    fn take_direct_raw_rx_into(&mut self, dst: &mut [u8]) -> usize {
        let Some(state) = self.multi_rx.as_deref_mut() else {
            return 0;
        };
        let Some((buf_ref, pos)) = state.raw_rx.take() else {
            return 0;
        };
        let avail = buf_ref.get(pos..).unwrap_or_default();
        let n = avail.len().min(dst.len());
        if let (Some(src), Some(out)) = (avail.get(..n), dst.get_mut(..n)) {
            out.copy_from_slice(src);
        }
        let next_pos = pos.saturating_add(n);
        if next_pos < buf_ref.len() {
            state.raw_rx = Some((buf_ref, next_pos));
        } else {
            self.cleanup_multi_rx_if_disabled();
        }
        n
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

        // 内核明确标记套接字仍有未读数据时先乐观非阻塞排空，省去单次 Recv 堆分配与 io_uring_enter。
        #[cfg(target_os = "linux")]
        if self.pending_rx.is_none()
            && self.recv_sock_nonempty == Some(true)
            && let Some(fd) = self.shared_fd.as_ref()
        {
            let dst = rx.prepare_recv_slice_mut()?;
            let dst_len = dst.len();
            let flags = RecvFlags::DONTWAIT.bits().cast_signed();
            loop {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::completion_receive_attempt();
                match fd.recv_with_flags(dst.as_uninit(), flags) {
                    Ok(0) => {
                        self.recv_sock_nonempty = Some(false);
                        return Poll::Ready(Ok(0));
                    }
                    Ok(n) => {
                        if n < dst_len {
                            self.recv_sock_nonempty = Some(false);
                        }
                        rx.commit_recv_bytes(n);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::completion_received(n);
                        return Poll::Ready(Ok(n));
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        self.recv_sock_nonempty = Some(false);
                        break;
                    }
                    Err(err) => {
                        self.recv_sock_nonempty = Some(false);
                        return Poll::Ready(Err(Error::Io(err)));
                    }
                }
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
            let vec = op.into_inner().into_inner();
            match res {
                Ok(n) => {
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
        let Some(d) = state.direct_rx.as_mut() else {
            return Ok(());
        };
        d.pos = d.frame_end;
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::frame();
        let remaining = d.buf.get(d.pos..).unwrap_or_default();
        match frame_header(remaining, d.max_frame_len) {
            Ok(Some((next_tag, next_total))) if next_total <= remaining.len() => {
                d.frame_tag = next_tag;
                d.frame_end = d.pos.saturating_add(next_total);
                Ok(())
            }
            Ok(_) => self.finish_direct_chunk(rx, false),
            Err(_) => self.finish_direct_chunk(rx, true),
        }
    }

    #[cfg(target_os = "linux")]
    #[cold]
    fn consume_sensitive_direct_frame(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
        if let Some(state) = self.multi_rx.as_deref_mut()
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
        mut on_frame: F,
    ) -> Result<bool, Error>
    where
        F: FnMut(Frame<'_>) -> DrainAction,
    {
        let Some(state) = self.multi_rx.as_deref_mut() else {
            return Ok(false);
        };
        let Some(mut d) = state.direct_rx.take() else {
            return Ok(false);
        };
        let max_frame_len = d.max_frame_len;
        let max_payload_u32 = max_frame_len
            .checked_sub(5)
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX).min(0x7fff_fffb));
        let mut pos = d.pos;
        let mut tag = d.frame_tag;
        let mut frame_end = d.frame_end;
        let mut keep_direct = false;
        let mut err_out: Option<Error> = None;
        let mut spill_needed = false;
        let mut spill_malformed = false;
        {
            let slice: &[u8] = &d.buf;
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
                        crate::diagnostics::frame();
                        let remaining = slice.get(pos..).unwrap_or_default();
                        if let Some(max_p) = max_payload_u32
                            && let Some((&[next_tag, b0, b1, b2, b3], after_hdr)) =
                                remaining.split_first_chunk::<5>()
                        {
                            let declared = u32::from_be_bytes([b0, b1, b2, b3]);
                            let payload_u32 = declared.wrapping_sub(4);
                            if payload_u32 > max_p {
                                spill_needed = true;
                                spill_malformed = true;
                                break;
                            }
                            if let Ok(payload_len) = usize::try_from(payload_u32)
                                && payload_len <= after_hdr.len()
                            {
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
                        if !remaining.is_empty() {
                            spill_needed = true;
                            spill_malformed = max_payload_u32.is_none() && remaining.len() >= 5;
                        }
                        break;
                    }
                }
            }
        }
        if let Some(err) = err_out {
            drop(d);
            self.cleanup_multi_rx_if_disabled();
            return Err(err);
        }
        if spill_needed {
            let remaining = d.buf.get(pos..).unwrap_or_default();
            let res = spill_direct_tail(rx, remaining, spill_malformed);
            drop(d);
            self.cleanup_multi_rx_if_disabled();
            res?;
            return Ok(true);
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
        Ok(true)
    }

    #[cold]
    fn cancel_in_flight(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.multi_rx = None;
            self.recv_sock_nonempty = None;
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

/// 将零拷贝多发射块剩余的半帧或损坏帧头转入 `rx` 以便后续拼帧或按序报错（复用已完成的帧头判定，零重复解析）。
#[cfg(any(target_os = "linux", test))]
#[cold]
#[inline(never)]
fn spill_direct_tail(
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

/// 推进零拷贝多发射尾切片：
/// - 存在完整下一帧时返回 `Ok(Some((tag, frame_len)))` 留在内核缓冲就地消费；
/// - 存在半帧或不足帧头时将尾切片搬入 `rx` 以便后续拼帧；
/// - 尾帧头本身损坏时仅复制前 5 字节供下次协议校验返回 `Error::Protocol`，避免超长尾部先触发 `Error::Limit`。
#[cfg(test)]
#[inline]
fn advance_direct_tail(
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
        let mut state = MultiRecvState {
            direct_rx: None,
            #[cfg(feature = "tls-custom")]
            raw_rx: None,
            stream: None,
            enabled: true,
            startup_zeroize: true,
            #[cfg(feature = "tls-custom")]
            bypass_multi_once: false,
            terminated_streak: 0,
        };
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
}
