//! 统一传输层：跨平台完成式字节流与无缓冲 TLS 共享同一帧与发送环状态机。

pub(crate) mod completion;
pub(crate) mod owner;
pub(crate) mod rx_buffer;
#[cfg(feature = "tls-custom")]
pub(crate) mod tls;
pub(crate) mod tx_ring;

use std::{
    fmt,
    future::poll_fn,
    io,
    mem::DropGuard,
    task::{Context, Poll, ready},
};

use compio::net::TcpStream;
use zeroize::Zeroizing;

use crate::{
    Error,
    config::{SendPolicy, SocketBufferSnapshot, WireLimits},
    transport::{completion::CompletionDriver, rx_buffer::RxBuffer, tx_ring::TxRing},
    wire::Frame,
};

pub(crate) use owner::IoOwner;

/// 明文 TCP 传输别名（Linux `io_uring` / Windows IOCP / macOS polling）。
pub type TcpTransport = Transport<CompletionDriver<TcpStream>>;
/// TLS over TCP 无缓冲传输别名。
#[cfg(feature = "tls-custom")]
pub type TlsTransport = Transport<tls::UnbufferedTlsDriver<CompletionDriver<TcpStream>>>;
/// Unix 域套接字传输别名。
#[cfg(unix)]
pub type UnixTransport = Transport<CompletionDriver<compio::net::UnixStream>>;

/// 供无缓冲 TLS 复用的底层原始字节流驱动契约。
#[cfg(feature = "tls-custom")]
#[doc(hidden)]
pub trait RawStreamDriver: fmt::Debug + Unpin + 'static {
    /// 按 `*offset..end` 切片发送原始密文字节，推进 `*offset` 且不修改 `vec.len()`。
    fn poll_write_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        offset: &mut usize,
        end: usize,
    ) -> Poll<Result<(), Error>>;

    /// 是否已持有尚未完成的在途原始读操作。
    fn has_pending_rx(&self) -> bool;

    /// 底层流是否正处于多发射直解活跃模式（Linux `io_uring` `PreferMultishot` 未回退）。
    #[inline]
    fn is_direct_raw_rx_active(&self) -> bool {
        false
    }

    /// 按配置在底层原始流上启用多发射接收（例如 `SSLRequest` 单字节协商完成后再开启 `RecvMulti`）。
    #[inline]
    fn enable_multishot_if_requested(&mut self, _requested: bool) {}

    /// 从底层流读取原始字节写入 `vec` 的 `start..end` 容量区间（`start <= vec.len() && start <= end && end <= vec.capacity()`）；
    /// 返回实际读取字节数 `n` 并保证 `vec.len() >= start + n`。
    fn poll_read_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        start: usize,
        end: usize,
    ) -> Poll<Result<usize, Error>>;

    /// 推进多发射受管原始密文接收（Linux `io_uring` `PreferMultishot`）；不支持或回退单次接收时返回 `None`。
    /// `Poll::Ready(Ok(true))` 表示已持有非空受管密文，`Poll::Ready(Ok(false))` 表示对端 EOF。
    #[inline]
    fn poll_direct_raw_rx(&mut self, _cx: &mut Context<'_>) -> Option<Poll<Result<bool, Error>>> {
        None
    }

    /// 借出当前持有的多发射受管密文只读切片（未持有时返回空切片）。
    #[inline]
    fn direct_raw_rx(&self) -> &[u8] {
        &[]
    }

    /// 借出当前持有的多发射受管密文可变切片供 `rustls` 原地解密。
    #[inline]
    fn direct_raw_rx_mut(&mut self) -> Option<&mut [u8]> {
        None
    }

    /// 消费已处理的受管密文字节；全部消费完毕时立即归还 `BufferRef` 至内核缓冲池。
    #[inline]
    fn advance_direct_raw_rx(&mut self, _consumed: usize) {}

    /// 设置原始流下一次接收是否允许乐观非阻塞探测（在新往返起始点复位以避免空窗 `EAGAIN`）。
    #[inline]
    fn set_optimistic_raw_rx(&mut self, _active: bool) {}

    /// 标记连接启动与认证阶段结束，使底层原始流驱动进入稳态收发。
    #[inline]
    fn finish_startup(&mut self) {}

    /// 取消全部在途原始流 I/O。
    fn cancel_raw(&mut self);

    /// 异步关闭底层原始流。
    fn close_raw(self) -> impl Future<Output = Result<(), Error>>;
}

/// 底层字节流驱动内部契约：由完成式与无缓冲 TLS 驱动共同实现。
#[doc(hidden)]
pub trait ByteDriver: fmt::Debug + Unpin + 'static {
    /// 发送独立的认证或取消包。借用写驱动只暂存明文，取得写缓冲所有权的驱动须随 I/O 保留清零守卫。
    fn send_sensitive(
        &mut self,
        _packet: Zeroizing<Vec<u8>>,
    ) -> impl Future<Output = Result<(), Error>> {
        std::future::ready(Err(Error::Unsupported(
            "driver cannot send sensitive packets",
        )))
    }

    /// 推进 [`TxRing`] 中的待发送数据。
    fn poll_send_ring(
        &mut self,
        cx: &mut Context<'_>,
        tx: &mut TxRing,
        promote_ready: bool,
    ) -> Poll<Result<(), Error>>;

    /// 从底层套接字或 TLS 读取更多明文字节写入 [`RxBuffer`]；返回 `0` 表示对端 EOF。
    fn poll_recv_into(
        &mut self,
        cx: &mut Context<'_>,
        rx: &mut RxBuffer,
    ) -> Poll<Result<usize, Error>>;

    /// 设置底层驱动下一次接收是否启用乐观非阻塞探测（由协议层在新空闲往返起始点清零）。
    #[inline]
    fn set_optimistic_recv(&mut self, _active: bool) {}

    /// 断连毒化时立即取消在途 I/O。
    fn cancel_in_flight(&mut self);

    /// 返回 TLS 握手信息（明文驱动返回 `None`）。
    #[cfg(feature = "tls-custom")]
    fn tls_info(&self) -> Option<&tls::TlsInfo> {
        None
    }

    /// 延迟计算 RFC 5929 通道绑定摘要（明文驱动返回 `None`，零堆分配）。
    #[cfg(feature = "tls-custom")]
    fn tls_channel_binding(&self) -> Option<tls::ChannelBindingDigest> {
        None
    }

    /// 底层驱动内部是否仍持有尚未完结或尚未收割的在途发送操作（如完成式 `pending_tx` 或 TLS `tx_cipher`）。
    #[inline]
    fn has_pending_tx(&self) -> bool {
        false
    }

    /// 底层协议是否按加密记录分帧（如 TLS），因而流水线在途高满载期间更适合合并成批发布以摊薄单记录头与 AEAD 开销。
    #[inline]
    fn prefers_record_coalescing(&self) -> bool {
        false
    }

    /// 驱动是否已在内核受管零拷贝接收缓冲中直接持有完整协议帧（Linux `RecvMulti` 零拷贝路径）。
    #[inline]
    fn has_direct_frame(&self) -> bool {
        false
    }

    /// 借用驱动零拷贝接收缓冲中当前就绪的完整帧。
    #[inline]
    fn current_direct_frame(&self) -> Option<Frame<'_>> {
        None
    }

    /// 消费驱动零拷贝接收缓冲中的当前帧，若仅余跨包半帧则溢出到 [`RxBuffer`] 并立刻归还内核缓冲。
    #[inline]
    fn consume_direct_frame(&mut self, _rx: &mut RxBuffer) -> Result<(), Error> {
        Ok(())
    }

    /// 消费驱动零拷贝接收缓冲中的敏感帧（如 `BackendKeyData`），原地清零帧字节后再推进或归还缓冲。
    #[cold]
    fn consume_sensitive_direct_frame(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
        self.consume_direct_frame(rx)
    }

    /// 标记连接启动与认证阶段结束，使驱动进入零额外清零的稳态业务收发。
    #[inline]
    fn finish_startup(&mut self) {}

    /// 若驱动持有零拷贝直接接收切片（如 Linux `RecvMulti` 或无缓冲 TLS 就地明文），在单次紧致循环内就地连续排空其中完整帧。
    #[inline]
    fn drain_direct_frames<F>(
        &mut self,
        _rx: &mut RxBuffer,
        _max_diagnostic_bytes: usize,
        _on_frame: F,
    ) -> Result<(), Error>
    where
        Self: Sized,
        F: FnMut(Frame<'_>) -> DrainAction,
    {
        Ok(())
    }

    /// 在单次原地借用中对驱动零拷贝接收切片执行多帧融合前缀消费，返回是否由调用方主动停止。
    #[inline]
    fn drain_direct_prefix<F>(
        &mut self,
        _rx: &mut RxBuffer,
        _consume_prefix: F,
    ) -> Result<bool, Error>
    where
        Self: Sized,
        F: FnMut(&[u8], usize) -> (usize, bool),
    {
        Ok(false)
    }

    /// 在无在途发送时尝试对只读切片组执行单次非阻塞聚集直写（零用户态拷贝），不支持时返回 `Ok(None)`。
    #[inline]
    fn try_send_vectored_direct(
        &mut self,
        _slices: &[io::IoSlice<'_>],
    ) -> Result<Option<usize>, Error> {
        Ok(None)
    }

    /// 协议空闲边界时是否应完全释放线性接收缓冲的临时容量（例如 Linux 多发射零拷贝直收模式）。
    #[inline]
    fn prefers_drop_idle_rx(&self) -> bool {
        false
    }

    /// 协议空闲边界时裁剪驱动内部冗余缓冲容量（如 TLS 密文缓冲）。
    #[inline]
    fn trim_driver(&mut self) {}

    /// 异步关闭底层驱动并等待资源回收。
    fn close_driver(self) -> impl Future<Output = Result<(), Error>>;

    /// 发送已提交至 `tx` 的收尾报文（如 PostgreSQL `Terminate`）并优雅关闭底层驱动。
    fn terminate_and_close_driver(
        mut self,
        mut tx: TxRing,
    ) -> impl Future<Output = Result<(), Error>>
    where
        Self: Sized,
    {
        async move {
            let terminate = poll_fn(|cx| self.poll_send_ring(cx, &mut tx, true)).await;
            if terminate.is_err() {
                self.cancel_in_flight();
            }
            let close = self.close_driver().await;
            finish_close(terminate, close)
        }
    }
}

/// 无缓冲 TLS 驱动仅借用应用层明文，在等待密文发送时由独立的环持有清零守卫。
#[cfg(feature = "tls-custom")]
async fn send_borrowed_sensitive<D: ByteDriver>(
    driver: &mut D,
    packet: Zeroizing<Vec<u8>>,
) -> Result<(), Error> {
    let mut ring = DropGuard::new(TxRing::from_sensitive(packet), |mut ring| {
        ring.zeroize_all();
    });
    poll_fn(|cx| driver.poll_send_ring(cx, &mut ring, true)).await
}

/// 紧凑内联套接字缓冲区快照，消除自定义缓冲区连接上的堆分配。
#[derive(Clone, Copy)]
struct CompactBufferSnapshot {
    /// `0` 表示未显式请求（`SystemManaged`），非零值表示请求的接收缓冲字节数。
    requested_recv: u32,
    /// `0` 表示未显式请求（`SystemManaged`），非零值表示请求的发送缓冲字节数。
    requested_send: u32,
    actual_recv: u32,
    actual_send: u32,
}

impl CompactBufferSnapshot {
    #[inline]
    fn from_snapshot(snapshot: SocketBufferSnapshot) -> Self {
        Self {
            requested_recv: snapshot
                .requested_recv_bytes
                .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX)),
            requested_send: snapshot
                .requested_send_bytes
                .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX)),
            actual_recv: u32::try_from(snapshot.actual_recv_bytes).unwrap_or(u32::MAX),
            actual_send: u32::try_from(snapshot.actual_send_bytes).unwrap_or(u32::MAX),
        }
    }

    #[inline]
    fn into_snapshot(self) -> SocketBufferSnapshot {
        SocketBufferSnapshot {
            requested_recv_bytes: (self.requested_recv != 0)
                .then(|| usize::try_from(self.requested_recv).unwrap_or(usize::MAX)),
            actual_recv_bytes: usize::try_from(self.actual_recv).unwrap_or(usize::MAX),
            requested_send_bytes: (self.requested_send != 0)
                .then(|| usize::try_from(self.requested_send).unwrap_or(usize::MAX)),
            actual_send_bytes: usize::try_from(self.actual_send).unwrap_or(usize::MAX),
        }
    }
}

/// 统一 PostgreSQL 协议帧传输对象。
///
/// 聚合底层字节驱动、线性接收缓冲、有界发送环与 runtime 归属校验，供 [`crate::Connection`] 使用。
pub struct Transport<D: ByteDriver> {
    driver: D,
    owner: IoOwner,
    rx: RxBuffer,
    tx: TxRing,
    send_policy: SendPolicy,
    poisoned: bool,
    max_diagnostic_bytes: usize,
    buffer_snapshot: Option<CompactBufferSnapshot>,
}

/// 连续切片排空单帧后的控制指令（仅内部驱动契约使用）。
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DrainAction {
    /// 消费当前帧并继续紧致排空循环。
    Continue,
    /// 消费当前帧并立即退出本轮排空循环。
    ConsumeAndStop,
    /// 保留当前帧未消费并立即退出本轮排空循环。
    KeepAndStop,
}

/// COPY 写侧已刷出，或有可供 COPY 状态机消费的完整后端帧。
pub(crate) enum CopyFlush {
    Sent,
    Frame,
}

impl<D: ByteDriver> fmt::Debug for Transport<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transport")
            .field("send_policy", &self.send_policy)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

#[cold]
pub(crate) fn oversized_diagnostic(frame: Frame<'_>, limit: usize) -> Error {
    // 先验证诊断结构并保留致命性，再报告限额；整条诊断都只借用接收缓冲。
    match crate::wire::parse_backend(frame) {
        Ok(message) => Error::DiagnosticLimit {
            bytes: u32::try_from(frame.payload.len()).unwrap_or(u32::MAX),
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            fatal: matches!(message, crate::wire::BackendMessage::ErrorResponse(error) if error.is_fatal()),
        },
        Err(error) => Error::protocol(error),
    }
}

/// 保留协议收尾与释放底层资源各自的错误。
pub(crate) fn finish_close(
    primary: Result<(), Error>,
    cleanup: Result<(), Error>,
) -> Result<(), Error> {
    match (primary, cleanup) {
        (Err(primary), Err(cleanup)) => Err(Error::Cleanup {
            primary: Box::new(primary),
            cleanup: Box::new(cleanup),
        }),
        (primary, cleanup) => primary.and(cleanup),
    }
}

/// 对端已经处理完终止或取消请求时，可能先一步关闭套接字。
pub(crate) fn peer_disconnected(error: &Error) -> bool {
    matches!(error, Error::Io(err) if matches!(err.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected))
}

impl<D: ByteDriver> Transport<D> {
    pub(crate) fn new(
        driver: D,
        limits: WireLimits,
        send_policy: SendPolicy,
        lazy_rx: bool,
        buffer_snapshot: Option<SocketBufferSnapshot>,
    ) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            driver,
            owner: IoOwner::current(),
            rx: RxBuffer::new(limits.receive_capacity, limits.max_frame_len, lazy_rx)?,
            tx: TxRing::new(limits.max_request_len),
            send_policy,
            poisoned: false,
            max_diagnostic_bytes: limits.max_diagnostic_bytes,
            buffer_snapshot: buffer_snapshot.map(CompactBufferSnapshot::from_snapshot),
        })
    }

    #[inline]
    pub(crate) fn owner(&self) -> &IoOwner {
        &self.owner
    }

    #[inline]
    pub(crate) fn check_owner(&self) -> Result<(), Error> {
        self.owner.check()
    }

    #[inline]
    pub(crate) fn is_broken(&self) -> bool {
        self.poisoned
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn break_connection(&mut self) {
        self.poisoned = true;
        self.rx.clear_on_break();
        self.tx.clear_all();
        self.driver.cancel_in_flight();
    }

    /// 认证和取消凭证具有独立所有权，不进入业务请求使用的缓冲池。
    pub(crate) async fn send_sensitive(&mut self, packet: Zeroizing<Vec<u8>>) -> Result<(), Error> {
        self.owner.check()?;
        if self.poisoned {
            return Err(Error::Broken);
        }
        self.flush_sends_after_owner_check().await?;
        self.driver.set_optimistic_recv(false);
        let mut guard = DropGuard::new(self, Self::break_connection);
        let res = {
            let tr = &mut **guard;
            tr.owner.guard_io(tr.driver.send_sensitive(packet)).await
        };
        res?;
        let _ = DropGuard::dismiss(guard);
        Ok(())
    }

    #[inline]
    pub(crate) fn max_request_len(&self) -> usize {
        self.tx.max_request_len()
    }

    #[inline]
    pub(crate) fn buffer_snapshot(&self) -> Option<SocketBufferSnapshot> {
        self.buffer_snapshot
            .map(CompactBufferSnapshot::into_snapshot)
    }

    #[cfg(feature = "tls-custom")]
    #[inline]
    pub(crate) fn tls_info(&self) -> Option<&tls::TlsInfo> {
        self.driver.tls_info()
    }

    #[cfg(feature = "tls-custom")]
    #[inline]
    pub(crate) fn tls_channel_binding(&self) -> Option<tls::ChannelBindingDigest> {
        self.driver.tls_channel_binding()
    }

    #[inline]
    pub(crate) fn send_policy(&self) -> SendPolicy {
        self.send_policy
    }

    pub(crate) fn set_send_policy(&mut self, policy: SendPolicy) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Broken);
        }
        if self.has_unsent() {
            return Err(Error::Busy);
        }
        self.send_policy = policy;
        Ok(())
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn stage_mut(&mut self) -> &mut Vec<u8> {
        self.tx.stage_mut()
    }

    #[inline]
    pub(crate) fn stage_with_read_offset(&mut self) -> (&mut Vec<u8>, usize) {
        self.tx.stage_with_read_offset()
    }

    #[inline]
    pub(crate) fn tx_mut(&mut self) -> &mut TxRing {
        &mut self.tx
    }

    #[inline]
    pub(crate) fn discard_staged(&mut self) {
        self.tx.discard_staged();
    }

    #[inline]
    pub(crate) fn tx_staged_bytes(&self) -> usize {
        self.tx.staged_len()
    }

    #[inline]
    pub(crate) fn has_ready_slot(&self) -> bool {
        self.tx.has_ready_slot()
    }

    #[inline]
    pub(crate) fn has_committed_tail(&self) -> bool {
        self.tx.has_committed_tail()
    }

    #[inline]
    pub(crate) fn has_tx_unsent(&self) -> bool {
        self.tx.has_unsent()
    }

    #[inline]
    pub(crate) fn has_unsent(&self) -> bool {
        self.tx.has_unsent() || self.driver.has_pending_tx()
    }

    /// 是否应在继续消费接收缓冲中已就绪帧前优先回退到外层推进待发请求。
    #[inline]
    pub(crate) fn should_flush_before_buffered_read(&self) -> bool {
        self.send_policy == SendPolicy::BeforeBufferedRead && self.has_unsent()
    }

    #[inline]
    pub(crate) fn prefers_record_coalescing(&self) -> bool {
        self.driver.prefers_record_coalescing()
    }

    /// 接收缓冲中是否已经存在至少一条完整后端帧（零异步、零系统调用）。
    ///
    /// 若线性缓冲 `rx` 非空（例如刚拼合完成的跨包边界帧），严格优先按流序检查 `rx`，再检查零拷贝驱动视图；
    /// 遇帧头协议错误时立刻毒化传输连接，防止上层误判为可恢复边界。
    #[inline]
    pub(crate) fn has_complete_frame_buffered(&mut self) -> Result<bool, Error> {
        if self.poisoned {
            return Err(Error::Broken);
        }
        if self.rx.has_unread() {
            return match self.rx.has_complete_frame() {
                Ok(v) => Ok(v),
                Err(err) => {
                    self.break_connection();
                    Err(err)
                }
            };
        }
        Ok(self.driver.has_direct_frame())
    }

    /// 原子提交私有 `staging` 中已编码的请求字节进入发送环。
    #[inline]
    pub(crate) fn commit_staged(&mut self) -> Result<usize, Error> {
        if self.poisoned {
            return Err(Error::Broken);
        }
        self.tx.commit_staged()
    }

    /// 提交调用方拥有的独立请求缓冲（用于 `COPY IN` 零拷贝提交）。
    pub(crate) fn commit_owned(&mut self, bytes: Vec<u8>) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Broken);
        }
        self.tx.commit_owned(bytes)
    }

    /// 在发送环完全空闲时尝试对只读切片组执行单次非阻塞聚集直写（零用户态拷贝）。
    ///
    /// 返回 `Ok(None)` 表示当前传输层不支持直写或已有待发字节，`Ok(Some(0))` 表示套接字 `WouldBlock`。
    #[inline]
    pub(crate) fn try_send_vectored_direct(
        &mut self,
        slices: &[io::IoSlice<'_>],
    ) -> Result<Option<usize>, Error> {
        if self.poisoned {
            return Err(Error::Broken);
        }
        if self.has_unsent() {
            return Ok(None);
        }
        self.driver.try_send_vectored_direct(slices)
    }

    /// 仅在接收缓冲已有完整帧时零异步返回（不触碰 I/O 驱动、不调用 `IoOwner::check`）；
    /// 若帧头损坏则立刻毒化连接。
    #[inline]
    pub(crate) fn try_current_frame(&mut self) -> Result<Option<Frame<'_>>, Error> {
        if self.poisoned {
            return Err(Error::Broken);
        }
        if self.rx.has_unread() {
            let ext = match self.rx.peek_complete_frame_extent() {
                Ok(Some(ext)) => ext,
                Ok(None) => return Ok(None),
                Err(err) => {
                    self.break_connection();
                    return Err(err);
                }
            };
            if let Err(err) = self.rx.check_extent(ext) {
                self.break_connection();
                return Err(err);
            }
            if matches!(ext.tag(), b'E' | b'N')
                && ext.payload_len(self.rx.start()) > self.max_diagnostic_bytes
            {
                let error = self
                    .rx
                    .slice_frame(ext)
                    .map(|frame| oversized_diagnostic(frame, self.max_diagnostic_bytes))
                    .unwrap_or_else(|err| err);
                self.break_connection();
                return Err(error);
            }
            return self.rx.slice_frame(ext).map(Some);
        }
        if let Some(error) = self.driver.current_direct_frame().and_then(|frame| {
            (matches!(frame.tag, b'E' | b'N') && frame.payload.len() > self.max_diagnostic_bytes)
                .then(|| oversized_diagnostic(frame, self.max_diagnostic_bytes))
        }) {
            self.break_connection();
            return Err(error);
        }
        Ok(self.driver.current_direct_frame())
    }

    /// 基于已验证的当前帧缓存零复检借出帧载荷后缀切片（跳过 `skip` 字节，供借用释放后直接重借）。
    #[inline]
    pub(crate) fn current_frame_payload_cached(&self, skip: usize) -> Option<&[u8]> {
        if self.poisoned {
            return None;
        }
        if self.rx.has_unread() {
            return self.rx.current_frame_payload_cached(skip);
        }
        self.driver
            .current_direct_frame()
            .and_then(|f| f.payload.get(skip..))
    }

    #[inline]
    pub(crate) fn consume_frame(&mut self) -> Result<(), Error> {
        let res = if self.rx.has_unread() {
            self.rx.consume_frame()
        } else {
            self.driver.consume_direct_frame(&mut self.rx)
        };
        if res.is_err() {
            self.break_connection();
        }
        res
    }

    /// 消费敏感响应帧（如 `BackendKeyData`），在线性缓冲或受管零拷贝缓冲中原地清零后再推进读游标。
    #[cold]
    pub(crate) fn consume_sensitive_frame(&mut self) -> Result<(), Error> {
        let res = if self.rx.has_unread() {
            self.rx.consume_sensitive_frame()
        } else {
            self.driver.consume_sensitive_direct_frame(&mut self.rx)
        };
        if res.is_err() {
            self.break_connection();
        }
        res
    }

    /// 通知底层驱动连接启动阶段已完成。
    #[inline]
    pub(crate) fn finish_startup(&mut self) {
        self.rx.finish_startup();
        self.driver.finish_startup();
        self.driver.set_optimistic_recv(false);
    }

    /// 在从空闲协议边界发起新一轮请求前清除连续接收乐观探测标记，避免在刚写出首包后立即执行必返 `EAGAIN` 的读调用。
    #[inline]
    pub(crate) fn clear_optimistic_recv(&mut self) {
        if !self.has_buffered_rx() {
            self.driver.set_optimistic_recv(false);
        }
    }

    /// 为高深度批量流水线或流式导出提前开放完整 `receive_capacity` 接收窗口。
    #[inline]
    pub(crate) fn promote_rx_window(&mut self) {
        self.rx.promote_to_full_window();
    }

    /// 在单次借用与 `DropGuard` 展开保护下对连续未读切片执行多帧融合前缀扫描，
    /// 返回 `Ok(true)` 表示已满足停止条件（如单语句完成、预算耗尽或达到合并门限）。
    #[inline]
    pub(crate) fn drain_unread_prefix<F>(&mut self, mut consume_prefix: F) -> Result<bool, Error>
    where
        F: FnMut(&[u8], usize) -> (usize, bool),
    {
        if self.poisoned {
            return Err(Error::Broken);
        }
        let mut unwind_guard = DropGuard::new(self, |tr| tr.break_connection());
        let mut stopped = false;

        if unwind_guard.rx.has_unread() {
            stopped = unwind_guard.rx.drain_unread_prefix(&mut consume_prefix);
        }

        if !stopped && !unwind_guard.rx.has_unread() {
            let tr = &mut **unwind_guard;
            stopped = tr.driver.drain_direct_prefix(&mut tr.rx, consume_prefix)?;
        }

        let _ = DropGuard::dismiss(unwind_guard);
        Ok(stopped)
    }

    /// 在单次借用与 `DropGuard` 展开保护下连续排空当前接收缓冲（含 Linux 零拷贝内核块）中的全部就绪帧，
    /// 将逐帧 `poisoned`/`has_unread`/`FrameCache`/`Box<MultiRecvState>` 校验收敛为每包一次。
    #[inline]
    pub(crate) fn drain_buffered_frames<F>(&mut self, mut on_frame: F) -> Result<(), Error>
    where
        F: FnMut(Frame<'_>) -> DrainAction,
    {
        if self.poisoned {
            return Err(Error::Broken);
        }
        let mut unwind_guard = DropGuard::new(self, |tr| tr.break_connection());
        let mut stopped = false;

        if unwind_guard.rx.has_unread() {
            let max_diag = unwind_guard.max_diagnostic_bytes;
            stopped = unwind_guard.rx.drain_frames(max_diag, &mut on_frame)?;
        }

        if !stopped && !unwind_guard.rx.has_unread() {
            let max_diag = unwind_guard.max_diagnostic_bytes;
            let tr = &mut **unwind_guard;
            tr.driver
                .drain_direct_frames(&mut tr.rx, max_diag, on_frame)?;
        }

        let _ = DropGuard::dismiss(unwind_guard);
        Ok(())
    }

    /// 仅刷新全部待发数据，不提前发起阻塞读取（入口和挂起后均检查当前 runtime）。
    #[cfg(test)]
    #[inline]
    pub(crate) fn flush_sends(&mut self) -> impl Future<Output = Result<(), Error>> + '_ {
        self.flush_sends_with_owner_mode(true)
    }

    /// 在调用方刚于操作入口校验过 runtime 归属后仅刷新待发数据，挂起恢复后仍严格复核。
    #[inline]
    pub(crate) fn flush_sends_after_owner_check(
        &mut self,
    ) -> impl Future<Output = Result<(), Error>> + '_ {
        self.flush_sends_with_owner_mode(false)
    }

    #[inline]
    fn flush_sends_with_owner_mode(
        &mut self,
        check_entry: bool,
    ) -> impl Future<Output = Result<(), Error>> + '_ {
        let mut checked = !check_entry;
        let mut suspended = false;
        poll_fn(move |cx| {
            if self.poisoned {
                return Poll::Ready(Err(Error::Broken));
            }
            if !checked {
                if let Err(err) = self.owner.check() {
                    if suspended {
                        self.break_connection();
                    }
                    return Poll::Ready(Err(err));
                }
                checked = true;
            }
            if !self.has_unsent() {
                return Poll::Ready(Ok(()));
            }
            match self.poll_flush_sends_checked(cx) {
                Poll::Pending => {
                    checked = false;
                    suspended = true;
                    Poll::Pending
                }
                Poll::Ready(res) => Poll::Ready(res),
            }
        })
    }

    /// 当前接收线性缓冲或零拷贝多发射缓冲中是否仍有未消费字节/帧。
    #[inline]
    pub(crate) fn has_buffered_rx(&self) -> bool {
        self.rx.has_unread() || self.driver.has_direct_frame()
    }

    /// 在调用方已完成归属校验的全双工自定义轮询循环中推进待发数据。
    #[inline]
    pub(crate) fn poll_drive_sends(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if !self.has_unsent() {
            return Poll::Ready(Ok(()));
        }
        self.poll_flush_sends_checked(cx)
    }

    /// 非阻塞推进一轮已封存的待发批次（乐观写出或提交异步发送操作后立即返回，不挂起等待写完成）。
    #[inline]
    pub(crate) fn drive_sends_once(&mut self) -> impl Future<Output = Result<(), Error>> + '_ {
        let mut polled = false;
        poll_fn(move |cx| {
            if polled {
                return Poll::Ready(Ok(()));
            }
            polled = true;
            match self.poll_drive_sends(cx) {
                Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            }
        })
    }

    /// COPY 输入正常写入时只提交发送。写阻塞时推进接收，解除后端通知与前端数据互等。
    /// 调用方校验当前 worker，并在 COPY 期间保留挂起读标志。消费完整帧后可继续刷新原有发送队列。
    pub(crate) fn poll_copy_in_flush(
        &mut self,
        cx: &mut Context<'_>,
        read_pending: &mut bool,
    ) -> Poll<Result<CopyFlush, Error>> {
        if self.has_complete_frame_buffered()? {
            return Poll::Ready(Ok(CopyFlush::Frame));
        }
        let sent = self.poll_drive_sends(cx)?.is_ready();
        if sent && !*read_pending {
            return Poll::Ready(Ok(CopyFlush::Sent));
        }
        loop {
            *read_pending = self.poll_receive_more(cx)?.is_pending();
            if *read_pending {
                return if sent {
                    Poll::Ready(Ok(CopyFlush::Sent))
                } else {
                    Poll::Pending
                };
            }
            if self.has_complete_frame_buffered()? {
                return Poll::Ready(Ok(CopyFlush::Frame));
            }
        }
    }

    fn poll_flush_sends_checked(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if self.poisoned {
            return Poll::Ready(Err(Error::Broken));
        }
        match self.driver.poll_send_ring(cx, &mut self.tx, true) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => {
                self.break_connection();
                Poll::Ready(Err(err))
            }
        }
    }

    /// 推进发送并等待至少一条完整后端帧到达（在入口校验一次归属，热路径跳过多余校验）。
    ///
    /// 返回 `Ok(true)` 表示本次等待实际挂起并让出了事件循环，调用方可据此补满协作调度额度。
    #[cfg(test)]
    #[inline]
    pub(crate) fn next_frame(&mut self) -> impl Future<Output = Result<bool, Error>> + '_ {
        self.next_frame_with_owner_mode(true)
    }

    /// 在调用方刚于操作入口校验过 runtime 归属后推进一帧（首次 poll 省略重复原子读取，挂起恢复后仍严格复核）。
    ///
    /// 返回 `Ok(true)` 表示本次等待实际挂起并让出了事件循环。
    #[inline]
    pub(crate) fn next_frame_after_owner_check(
        &mut self,
    ) -> impl Future<Output = Result<bool, Error>> + '_ {
        self.next_frame_with_owner_mode(false)
    }

    #[inline]
    fn next_frame_with_owner_mode(
        &mut self,
        check_entry: bool,
    ) -> impl Future<Output = Result<bool, Error>> + '_ {
        let mut checked = !check_entry;
        let mut suspended = false;
        #[cfg(feature = "diagnostics")]
        let mut counted = false;
        poll_fn(move |cx| {
            #[cfg(feature = "diagnostics")]
            if !counted {
                crate::diagnostics::frame_poll();
                counted = true;
            }
            if self.poisoned {
                return Poll::Ready(Err(Error::Broken));
            }
            if !checked {
                if let Err(err) = self.owner.check() {
                    if suspended {
                        self.break_connection();
                    }
                    return Poll::Ready(Err(err));
                }
                checked = true;
            }
            // 热路径：无需优先刷发时若接收缓冲中已有完整帧，直接零异步零原子返回；
            // 未命中时把已判定的 has_frame=false 传入内层循环，避免首轮重复解析帧头。
            let mut prechecked_has_frame: Option<bool> = None;
            if !suspended {
                let must_send_before_read = match self.send_policy {
                    SendPolicy::BeforeBufferedRead => self.has_unsent(),
                    SendPolicy::CoalesceBuffered => {
                        self.driver.has_pending_tx() || self.tx.has_in_flight()
                    }
                };
                if !must_send_before_read {
                    let has_ready = if self.rx.has_unread() {
                        match self.rx.has_complete_frame() {
                            Ok(v) => v,
                            Err(err) => {
                                self.break_connection();
                                return Poll::Ready(Err(err));
                            }
                        }
                    } else {
                        self.driver.has_direct_frame()
                    };
                    if has_ready {
                        return Poll::Ready(Ok(false));
                    }
                    prechecked_has_frame = Some(false);
                }
            }
            match self.poll_next_frame_inner_unchecked(cx, prechecked_has_frame) {
                Poll::Pending => {
                    checked = false;
                    suspended = true;
                    Poll::Pending
                }
                Poll::Ready(Ok(())) => Poll::Ready(Ok(suspended)),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            }
        })
    }

    /// 调用方已在当前轮询校验 runtime 归属，等待一条完整帧并同时推进已提交的发送。
    #[inline]
    pub(crate) fn poll_next_frame_inner(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        if self.poisoned {
            return Poll::Ready(Err(Error::Broken));
        }
        self.poll_next_frame_inner_unchecked(cx, None)
    }

    fn poll_next_frame_inner_unchecked(
        &mut self,
        cx: &mut Context<'_>,
        mut prechecked_has_frame: Option<bool>,
    ) -> Poll<Result<(), Error>> {
        let mut tx_settled = false;
        loop {
            let has_frame = if let Some(cached) = prechecked_has_frame.take() {
                cached
            } else if self.rx.has_unread() {
                match self.rx.has_complete_frame() {
                    Ok(v) => v,
                    Err(err) => {
                        self.break_connection();
                        return Poll::Ready(Err(err));
                    }
                }
            } else {
                self.driver.has_direct_frame()
            };

            if has_frame && tx_settled {
                return Poll::Ready(Ok(()));
            }

            if !tx_settled {
                let promote_ready =
                    !has_frame || self.send_policy == SendPolicy::BeforeBufferedRead;
                let need_send = if promote_ready {
                    self.has_unsent()
                } else {
                    self.driver.has_pending_tx() || self.tx.has_in_flight()
                };
                if need_send {
                    match self.driver.poll_send_ring(cx, &mut self.tx, promote_ready) {
                        Poll::Ready(Ok(())) => {
                            if promote_ready {
                                tx_settled = true;
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            self.break_connection();
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => {
                            tx_settled = true;
                            // 已有完整响应帧时，发送挂起也不阻塞响应交付。
                            if has_frame {
                                return Poll::Ready(Ok(()));
                            }
                            // 发送挂起且尚无完整响应帧，继续向下发起并发接收推进。
                        }
                    }
                } else if promote_ready {
                    tx_settled = true;
                }
            }

            if has_frame {
                return Poll::Ready(Ok(()));
            }

            ready!(self.poll_receive_more(cx))?;
        }
    }

    #[inline]
    fn poll_receive_more(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let result = ready!(self.driver.poll_recv_into(cx, &mut self.rx));
        let error = match result {
            Ok(0) => Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "PostgreSQL server closed the connection unexpectedly",
            )),
            Ok(_) => return Poll::Ready(Ok(())),
            Err(err) => err,
        };
        self.break_connection();
        Poll::Ready(Err(error))
    }

    /// 协议空闲边界时裁剪接收、发送与驱动内部冗余容量。
    pub(crate) fn trim_buffers(&mut self) {
        self.rx.trim_with_mode(self.driver.prefers_drop_idle_rx());
        self.tx.trim();
        self.driver.trim_driver();
    }

    /// 在当前连接上提交 5 字节 `Terminate` 报文（未发过业务查询时免除 4 KiB 尾缓冲分配）。
    pub(crate) fn commit_terminate(&mut self) -> Result<usize, Error> {
        if self.poisoned {
            return Err(Error::Broken);
        }
        self.tx.commit_terminate()
    }

    /// PostgreSQL 处理取消请求后关闭独立通道。等到对端关闭才能让原连接继续派发下一条命令。
    pub(crate) async fn wait_cancel_eof(&mut self) -> Result<(), Error> {
        self.owner.check()?;
        if self.poisoned {
            return Err(Error::Broken);
        }
        let mut checked = true;
        let mut suspended = false;
        let res = poll_fn(|cx| {
            if self.poisoned {
                return Poll::Ready(Err(Error::Broken));
            }
            if !checked {
                if let Err(err) = self.owner.check() {
                    if suspended {
                        self.break_connection();
                    }
                    return Poll::Ready(Err(err));
                }
                checked = true;
            }
            match self.driver.poll_recv_into(cx, &mut self.rx) {
                Poll::Pending => {
                    checked = false;
                    suspended = true;
                    Poll::Pending
                }
                Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
                Poll::Ready(Ok(_)) => Poll::Ready(Err(Error::protocol(
                    crate::wire::ProtocolError::InvalidField(
                        "unexpected response on cancellation connection",
                    ),
                ))),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            }
        })
        .await;
        if let Err(err) = res {
            self.break_connection();
            return Err(err);
        }
        Ok(())
    }

    /// 关闭传输连接（先校验归属 runtime 并释放收发缓冲，再关闭底层驱动）。
    pub(crate) async fn close(self) -> Result<(), Error> {
        self.owner.check()?;
        let Self {
            driver,
            owner,
            rx,
            tx,
            ..
        } = self;
        drop(rx);
        drop(tx);
        owner.guard_io(driver.close_driver()).await
    }

    /// 提交 `Terminate` 报文并与底层优雅关闭合并执行（TLS 下单次底层写合并发送 `Terminate` 与 `close_notify`）。
    pub(crate) async fn terminate_and_close(mut self) -> Result<(), Error> {
        self.owner.check()?;
        if self.poisoned {
            return self.close_local_after_owner_check().await;
        }
        if self.has_unsent()
            && let Err(err) = self.flush_sends_after_owner_check().await
        {
            if matches!(err, Error::WrongRuntime) {
                return Err(err);
            }
            let close = self.close_local_after_owner_check().await;
            return finish_close(Err(err), close);
        }
        if let Err(err) = self.commit_terminate() {
            let close = self.close_local_after_owner_check().await;
            return finish_close(Err(err), close);
        }
        let Self {
            driver,
            owner,
            rx,
            tx,
            ..
        } = self;
        drop(rx);
        owner.guard_io(driver.terminate_and_close_driver(tx)).await
    }

    /// 放弃未完成的协议交换，立即撤销读写操作并释放底层资源。
    pub(crate) async fn close_local(self) -> Result<(), Error> {
        self.owner.check()?;
        self.close_local_after_owner_check().await
    }

    async fn close_local_after_owner_check(self) -> Result<(), Error> {
        let Self {
            mut driver,
            owner,
            rx,
            tx,
            ..
        } = self;
        drop(rx);
        drop(tx);
        driver.cancel_in_flight();
        owner.guard_io(driver.close_driver()).await
    }
}

/// 供泛型连接、连接池与执行器约束的公开传输标记 trait。
pub trait WireTransport: fmt::Debug + Unpin + 'static {
    /// 当前传输底层驱动类型。
    #[doc(hidden)]
    type Driver: ByteDriver;

    /// 访问内部 [`Transport`] 不可变引用。
    #[doc(hidden)]
    fn as_transport(&self) -> &Transport<Self::Driver>;

    /// 访问内部 [`Transport`] 可变引用。
    #[doc(hidden)]
    fn as_transport_mut(&mut self) -> &mut Transport<Self::Driver>;

    /// 解包内部 [`Transport`]。
    #[doc(hidden)]
    fn into_transport(self) -> Transport<Self::Driver>;
}

impl<D: ByteDriver> WireTransport for Transport<D> {
    type Driver = D;

    #[inline]
    fn as_transport(&self) -> &Transport<D> {
        self
    }

    #[inline]
    fn as_transport_mut(&mut self) -> &mut Transport<D> {
        self
    }

    #[inline]
    fn into_transport(self) -> Transport<D> {
        self
    }
}

/// 连接完成式明文 TCP 传输的辅助构造。
pub(crate) async fn connect_tcp_transport(
    endpoint: std::net::SocketAddr,
    tcp: &crate::config::TcpOptions,
    limits: WireLimits,
) -> Result<TcpTransport, Error> {
    let (stream, snapshot) = completion::connect_tcp_socket(endpoint, tcp).await?;
    #[cfg(target_os = "linux")]
    let mut driver = CompletionDriver::new(stream);
    #[cfg(not(target_os = "linux"))]
    let driver = CompletionDriver::new(stream);
    #[cfg(target_os = "linux")]
    let lazy_rx =
        tcp.receive_mode == crate::ReceiveMode::PreferMultishot && driver.prefer_receive_multi();
    #[cfg(not(target_os = "linux"))]
    let lazy_rx = false;
    Transport::new(driver, limits, tcp.send_policy, lazy_rx, snapshot)
}

/// 连接跨平台完成式无缓冲 TLS 传输的辅助构造，并在可能时随 `ClientFinished` 同包发出首帧 `StartupMessage`。
#[cfg(feature = "tls-custom")]
pub(crate) async fn connect_tls_transport(
    endpoint: std::net::SocketAddr,
    tcp: &crate::config::TcpOptions,
    tls_config: &tls::TlsConfig,
    limits: WireLimits,
    initial_plain: Option<&[u8]>,
) -> Result<(TlsTransport, bool), Error> {
    let (stream, snapshot) = completion::connect_tcp_socket(endpoint, tcp).await?;
    let raw = CompletionDriver::new(stream);
    let prefer_multishot = matches!(tcp.receive_mode, crate::ReceiveMode::PreferMultishot);
    let (tls_driver, initial_sent) = tls::UnbufferedTlsDriver::connect_with_initial_mode(
        raw,
        tls_config,
        limits.receive_capacity,
        initial_plain,
        prefer_multishot,
    )
    .await?;
    // 无缓冲 TLS 仅通过 `RxBuffer::append_slice` 写入已解密明文，按需增长免除建连期 8 KiB 预分配。
    let transport = Transport::new(tls_driver, limits, tcp.send_policy, true, snapshot)?;
    Ok((transport, initial_sent))
}

/// 连接 Unix 域套接字完成式传输，并按配置应用内核套接字缓冲区策略。
#[cfg(unix)]
pub(crate) async fn connect_unix_transport(
    path: &std::path::Path,
    unix: &crate::config::UnixOptions,
    limits: WireLimits,
) -> Result<UnixTransport, Error> {
    let (stream, snapshot) =
        completion::connect_unix_socket(path, unix.recv_buffer, unix.send_buffer).await?;
    #[cfg(target_os = "linux")]
    let mut driver = CompletionDriver::new(stream);
    #[cfg(not(target_os = "linux"))]
    let driver = CompletionDriver::new(stream);
    #[cfg(target_os = "linux")]
    let lazy_rx =
        unix.receive_mode == crate::ReceiveMode::PreferMultishot && driver.prefer_receive_multi();
    #[cfg(not(target_os = "linux"))]
    let lazy_rx = false;
    Transport::new(driver, limits, unix.send_policy, lazy_rx, snapshot)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;

    /// 模拟完成式驱动将缓冲移出 `TxRing` 后发生短写与异步挂起的场景。
    #[derive(Debug)]
    struct MockPartialCompletionDriver {
        pending_tx: Option<(Vec<u8>, usize)>,
        direct_diagnostic: Option<Frame<'static>>,
        sent: Vec<u8>,
        responses: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
        max_chunk: usize,
        recv_polls_without_send: usize,
    }

    impl ByteDriver for MockPartialCompletionDriver {
        fn has_pending_tx(&self) -> bool {
            self.pending_tx.is_some()
        }

        fn poll_send_ring(
            &mut self,
            cx: &mut Context<'_>,
            tx: &mut TxRing,
            promote_ready: bool,
        ) -> Poll<Result<(), Error>> {
            if let Some((vec, offset)) = self.pending_tx.take() {
                let remaining = vec.len().saturating_sub(offset);
                let step = remaining.min(self.max_chunk);
                let end = offset.saturating_add(step);
                if let Some(chunk) = vec.get(offset..end) {
                    self.sent.extend_from_slice(chunk);
                }
                tx.return_from_send(vec, end);
            }
            if let Some((vec, offset)) = tx.take_for_send(promote_ready)? {
                self.pending_tx = Some((vec, offset));
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_recv_into(
            &mut self,
            cx: &mut Context<'_>,
            rx: &mut RxBuffer,
        ) -> Poll<Result<usize, Error>> {
            if self.responses.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if self
                .responses
                .front()
                .is_some_and(|(expected, _)| expected == &self.sent)
                && let Some((_, frame)) = self.responses.pop_front()
            {
                let len = frame.len();
                rx.append_slice(&frame)?;
                return Poll::Ready(Ok(len));
            }
            self.recv_polls_without_send = self.recv_polls_without_send.saturating_add(1);
            if self.recv_polls_without_send > 16 {
                return Poll::Ready(Err(Error::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "partial write stalled without resuming poll_send_ring",
                ))));
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        }

        fn current_direct_frame(&self) -> Option<Frame<'_>> {
            self.direct_diagnostic
        }

        fn cancel_in_flight(&mut self) {
            self.pending_tx = None;
            self.direct_diagnostic = None;
        }

        async fn close_driver(self) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn oversized_diagnostics_cancel_pending_io_before_quarantine() {
        let payload = b"SFATAL\0C22000\0Mdetail\0\0";
        for direct in [false, true] {
            for tag in *b"EN" {
                let driver = MockPartialCompletionDriver {
                    pending_tx: Some((vec![1], 0)),
                    direct_diagnostic: direct.then_some(Frame { tag, payload }),
                    sent: Vec::new(),
                    responses: Default::default(),
                    max_chunk: 1,
                    recv_polls_without_send: 0,
                };
                let limits = WireLimits {
                    max_diagnostic_bytes: 8,
                    ..WireLimits::standard()
                };
                let mut tr =
                    Transport::new(driver, limits, SendPolicy::BeforeBufferedRead, false, None)
                        .unwrap();
                if !direct {
                    let mut bytes = vec![tag];
                    bytes.extend_from_slice(
                        &u32::try_from(payload.len() + 4).unwrap().to_be_bytes(),
                    );
                    bytes.extend_from_slice(payload);
                    tr.rx.append_slice(&bytes).unwrap();
                }
                assert!(
                    matches!(tr.try_current_frame(), Err(Error::DiagnosticLimit { fatal, .. }) if fatal == (tag == b'E'))
                );
                assert!(tr.is_broken());
                assert!(tr.driver.pending_tx.is_none());
                assert!(tr.driver.direct_diagnostic.is_none());
            }
        }
    }

    #[test]
    fn copy_flush_reads_during_backpressure_and_harvests_an_armed_receive() {
        for immediately_readable in [true, false] {
            let expected_sent = if immediately_readable {
                Vec::new()
            } else {
                vec![1]
            };
            let driver = MockPartialCompletionDriver {
                pending_tx: None,
                direct_diagnostic: None,
                sent: Vec::new(),
                responses: [(expected_sent, b"N\0\0\0\x05\0".to_vec())].into(),
                max_chunk: 1,
                recv_polls_without_send: 0,
            };
            let mut tr = Transport::new(
                driver,
                WireLimits::standard(),
                SendPolicy::CoalesceBuffered,
                false,
                None,
            )
            .unwrap();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut read_pending = false;
            assert!(matches!(
                tr.poll_copy_in_flush(&mut cx, &mut read_pending),
                Poll::Ready(Ok(CopyFlush::Sent))
            ));
            tr.stage_mut().push(1);
            tr.commit_staged().unwrap();
            if !immediately_readable {
                assert!(
                    tr.poll_copy_in_flush(&mut cx, &mut read_pending)
                        .is_pending()
                );
                assert!(read_pending);
            }
            assert!(matches!(
                tr.poll_copy_in_flush(&mut cx, &mut read_pending),
                Poll::Ready(Ok(CopyFlush::Frame))
            ));
            assert_eq!(tr.driver.pending_tx.is_some(), immediately_readable);
            assert!(!read_pending);
            assert_eq!(tr.try_current_frame().unwrap().unwrap().tag, b'N');
            tr.consume_frame().unwrap();
            assert!(matches!(
                tr.poll_copy_in_flush(&mut cx, &mut read_pending),
                Poll::Ready(Ok(CopyFlush::Sent))
            ));
            assert_eq!(tr.driver.sent, [1]);
        }
    }

    #[test]
    fn cancelled_copy_flush_accounts_for_each_published_frame() {
        use crate::{
            CopyDataBuffer, CopyInLimits, ExecutionScheduling, ServerInfo, StatementLimits,
            TransactionStatus,
            client::{boundary::ProtocolCore, copy::CopyIn, statement::StatementRegistry},
        };

        async fn cancel_on_pending<F: Future>(future: F) {
            let mut future = std::pin::pin!(future);
            poll_fn(|cx| {
                assert!(future.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        let runtime = compio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            for mode in 0..3 {
                let sql = "COPY t FROM STDIN";
                let mut query = Vec::new();
                crate::wire::encode_simple_query(&mut query, sql, 1024).unwrap();
                let mut complete = query.clone();
                complete.extend_from_slice(b"d\0\0\0\x07123c\0\0\0\x04");
                let driver = MockPartialCompletionDriver {
                    pending_tx: None,
                    direct_diagnostic: None,
                    sent: Vec::new(),
                    responses: [
                        (query, b"G\0\0\0\x07\0\0\0".to_vec()),
                        (
                            complete.clone(),
                            b"C\0\0\0\x0bCOPY 1\0Z\0\0\0\x05I".to_vec(),
                        ),
                    ]
                    .into(),
                    max_chunk: usize::MAX,
                    recv_polls_without_send: 0,
                };
                let mut transport = Transport::new(
                    driver,
                    WireLimits::standard(),
                    SendPolicy::BeforeBufferedRead,
                    false,
                    None,
                )
                .unwrap();
                let info = ServerInfo::for_test("19", 19, 1);
                let mut core = ProtocolCore::new(
                    info,
                    TransactionStatus::Idle,
                    &crate::ConnectionOptions::internet_service(),
                    crate::client::auth::ParameterBudget::new(crate::SessionLimits::standard()),
                );
                let mut registry = StatementRegistry::new(1, StatementLimits::standard());
                let mut copy = CopyIn::start::<true>(
                    &mut transport,
                    &mut core,
                    &mut registry,
                    sql,
                    CopyInLimits::standard(),
                    crate::QueryOptions::new(
                        crate::QueryLimits::short_queries(),
                        ExecutionScheduling::Uninterrupted,
                        crate::OnError::DrainToReady,
                    ),
                )
                .await
                .unwrap();
                match mode {
                    0 => cancel_on_pending(copy.send(b"123")).await,
                    1 => cancel_on_pending(copy.send_batch(&[b"123"])).await,
                    _ => {
                        let mut buffer = CopyDataBuffer::new(3).unwrap();
                        buffer.extend_from_slice(b"123").unwrap();
                        cancel_on_pending(copy.send_owned(buffer)).await;
                    }
                }
                let done = copy.finish().await.unwrap();
                assert_eq!((done.bytes, done.rows), (3, 1));
                assert_eq!(transport.driver.sent, complete);
            }
        });
    }

    #[test]
    fn transport_resumes_driver_pending_tx_on_partial_write_and_flush() {
        let rt = compio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let expected = b"1234567890ab".to_vec();
            let driver = MockPartialCompletionDriver {
                pending_tx: None,
                direct_diagnostic: None,
                sent: Vec::new(),
                responses: [(expected.clone(), vec![b'Z', 0, 0, 0, 5, b'I'])].into(),
                max_chunk: 3,
                recv_polls_without_send: 0,
            };
            let mut tr = Transport::new(
                driver,
                WireLimits::standard(),
                SendPolicy::BeforeBufferedRead,
                false,
                None,
            )
            .unwrap();

            // 1. next_frame 必须在 TxRing 已被 take_for_send 清空、仅驱动持有 pending_tx 时继续收割并完成短写。
            tr.stage_mut().extend_from_slice(&expected);
            let _ = tr.commit_staged().unwrap();
            let suspended = tr.next_frame().await.unwrap();
            assert!(suspended);
            assert_eq!(tr.driver.sent, expected);
            assert!(!tr.has_unsent());
            let frame = tr.try_current_frame().unwrap().unwrap();
            assert_eq!(frame.tag, b'Z');
            tr.consume_frame().unwrap();

            // 2. 驱动仅持有 pending_tx 时，has_unsent / set_send_policy / flush_sends 均必须识别在途发送。
            tr.driver.sent.clear();
            tr.driver.pending_tx = Some((b"abcdef".to_vec(), 0));
            assert!(!tr.tx.has_unsent());
            assert!(tr.has_unsent());
            assert!(matches!(
                tr.set_send_policy(SendPolicy::CoalesceBuffered),
                Err(Error::Busy)
            ));
            tr.flush_sends().await.unwrap();
            assert_eq!(tr.driver.sent, b"abcdef");
            assert!(!tr.has_unsent());
            tr.set_send_policy(SendPolicy::CoalesceBuffered).unwrap();
        });
    }

    /// 模拟发送侧持续 Pending（如内核发送缓冲满）而接收侧已缓存完整后端帧的场景，
    /// 验证 `SendPolicy::BeforeBufferedRead` 下内层排空循环与 `drain_to_ready` 均不会发生无进展活锁。
    #[derive(Debug)]
    struct StalledTxBufferedRxDriver {
        send_polls: usize,
        complete_tx_after: Option<usize>,
    }

    impl ByteDriver for StalledTxBufferedRxDriver {
        fn has_pending_tx(&self) -> bool {
            false
        }

        fn poll_send_ring(
            &mut self,
            _cx: &mut Context<'_>,
            tx: &mut TxRing,
            promote_ready: bool,
        ) -> Poll<Result<(), Error>> {
            self.send_polls = self.send_polls.saturating_add(1);
            if self
                .complete_tx_after
                .is_some_and(|threshold| self.send_polls >= threshold)
            {
                while let Some((vec, _offset)) = tx.take_for_send(promote_ready)? {
                    let len = vec.len();
                    tx.return_from_send(vec, len);
                }
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }

        fn poll_recv_into(
            &mut self,
            _cx: &mut Context<'_>,
            _rx: &mut RxBuffer,
        ) -> Poll<Result<usize, Error>> {
            Poll::Pending
        }

        fn cancel_in_flight(&mut self) {}

        async fn close_driver(self) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn before_buffered_read_with_stalled_tx_drains_buffered_frames_without_livelock() {
        use crate::{
            client::{
                auth::ServerInfo,
                boundary::{ProtocolCore, drain_to_ready},
                query::execute_prepared,
                statement::{PreparedStatement, PreparedStatementStorage, StatementRegistry},
            },
            config::{QueryLimits, StatementLimits},
            error::OnError,
            result::{ResultFormats, RowLayout},
            scheduler::{ExecutionQuantum, ExecutionScheduling},
            wire::{StatementName, TransactionStatus},
        };

        let rt = compio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // 1. 首轮发送 Pending 时先排空全部缓冲帧（不活锁），并在边界归零后通过尾部刷空完成发送回到 ProtocolIdle。
            let mut tr = Transport::new(
                StalledTxBufferedRxDriver {
                    send_polls: 0,
                    complete_tx_after: Some(2),
                },
                WireLimits::standard(),
                SendPolicy::BeforeBufferedRead,
                false,
                None,
            )
            .unwrap();

            let mut resp = Vec::new();
            resp.extend_from_slice(&[b'2', 0, 0, 0, 4]);
            let tag = b"SELECT 1\0";
            resp.push(b'C');
            resp.extend_from_slice(&u32::try_from(tag.len() + 4).unwrap().to_be_bytes());
            resp.extend_from_slice(tag);
            resp.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
            tr.rx.append_slice(&resp).unwrap();

            let server_info = ServerInfo::for_test("19.0", 19, 1);
            let mut core = ProtocolCore::new(
                server_info.clone(),
                TransactionStatus::Idle,
                &crate::ConnectionOptions::internet_service().with_notification_policy(
                    crate::NotificationPolicy::KeepLatest(
                        std::num::NonZeroUsize::new(1024).unwrap(),
                    ),
                ),
                crate::client::auth::ParameterBudget::new(crate::SessionLimits::standard()),
            );
            let mut registry = StatementRegistry::new(1, StatementLimits::standard());
            let stmt_id = registry.allocate_id().unwrap();
            let slot_idx = registry.register(stmt_id, 32).unwrap();
            let stmt = PreparedStatement::build(crate::client::statement::PreparedStatementParts {
                conn_id: 1,
                id: stmt_id,
                slot_idx,
                name: StatementName::numbered(stmt_id),
                storage: PreparedStatementStorage::Named,
                param_oids: crate::client::statement::ParamOids::EMPTY,
                layout: RowLayout::empty(),
                has_rows: false,
                result_formats: ResultFormats::BINARY,
                metadata_bytes: 32,
            })
            .unwrap();
            let limits = QueryLimits::short_queries();
            let comp = execute_prepared(
                &mut tr,
                &mut core,
                &mut registry,
                &stmt,
                &[],
                crate::client::query::QueryExecOptions::checked(
                    &limits,
                    ExecutionScheduling::Uninterrupted,
                    OnError::DrainToReady,
                ),
            )
            .await
            .unwrap();
            assert_eq!(comp.tag.as_deref(), Some("SELECT 1"));
            assert_eq!(core.remaining_boundaries, 0);
            assert_eq!(tr.driver.send_polls, 2);
            assert_eq!(
                core.reuse_state(&tr),
                crate::client::boundary::ReuseState::ProtocolIdle
            );

            // 1b. 即使发送侧永远 Pending，单次 next_frame_after_owner_check 遇到已缓冲完整帧也立刻交付，绝不活锁。
            let mut tr_stalled = Transport::new(
                StalledTxBufferedRxDriver {
                    send_polls: 0,
                    complete_tx_after: None,
                },
                WireLimits::standard(),
                SendPolicy::BeforeBufferedRead,
                false,
                None,
            )
            .unwrap();
            tr_stalled.stage_mut().extend_from_slice(b"S\0\0\0\x04");
            let _ = tr_stalled.commit_staged().unwrap();
            tr_stalled.rx.append_slice(&resp).unwrap();
            assert!(!tr_stalled.next_frame_after_owner_check().await.unwrap());
            assert_eq!(tr_stalled.try_current_frame().unwrap().unwrap().tag, b'2');
            assert_eq!(tr_stalled.driver.send_polls, 1);

            // 2. drain_to_ready 在首轮发送 Pending 时先排空全部缓冲帧，再于边界归零后的收尾 flush_sends 完成发送。
            let mut tr2 = Transport::new(
                StalledTxBufferedRxDriver {
                    send_polls: 0,
                    complete_tx_after: Some(2),
                },
                WireLimits::standard(),
                SendPolicy::BeforeBufferedRead,
                false,
                None,
            )
            .unwrap();
            tr2.stage_mut().extend_from_slice(b"S\0\0\0\x04");
            let _ = tr2.commit_staged().unwrap();
            tr2.rx.append_slice(&resp).unwrap();
            let mut core2 = ProtocolCore::new(
                server_info,
                TransactionStatus::Idle,
                &crate::ConnectionOptions::internet_service().with_notification_policy(
                    crate::NotificationPolicy::KeepLatest(
                        std::num::NonZeroUsize::new(1024).unwrap(),
                    ),
                ),
                crate::client::auth::ParameterBudget::new(crate::SessionLimits::standard()),
            );
            core2.remaining_boundaries = 1;
            let mut quantum = ExecutionQuantum::new(ExecutionScheduling::Uninterrupted);
            drain_to_ready(
                &mut tr2,
                &mut core2,
                QueryLimits::short_queries(),
                &mut quantum,
            )
            .await
            .unwrap();
            assert_eq!(core2.remaining_boundaries, 0);
            assert_eq!(tr2.driver.send_polls, 2);
            assert!(!tr2.has_unsent());
        });
    }

    #[test]
    fn consume_sensitive_frame_zeroizes_direct_buffer_before_advancing() {
        use zeroize::Zeroize as _;

        #[derive(Debug)]
        struct MockDirectDriver {
            buf: Vec<u8>,
            pos: usize,
            frame_end: usize,
            startup_done: bool,
        }

        impl ByteDriver for MockDirectDriver {
            fn poll_send_ring(
                &mut self,
                _: &mut Context<'_>,
                _: &mut TxRing,
                _: bool,
            ) -> Poll<Result<(), Error>> {
                Poll::Ready(Ok(()))
            }

            fn poll_recv_into(
                &mut self,
                _: &mut Context<'_>,
                _: &mut RxBuffer,
            ) -> Poll<Result<usize, Error>> {
                Poll::Ready(Ok(0))
            }

            fn cancel_in_flight(&mut self) {}

            fn has_direct_frame(&self) -> bool {
                self.pos < self.frame_end
            }

            fn current_direct_frame(&self) -> Option<Frame<'_>> {
                (self.pos < self.frame_end).then(|| Frame {
                    tag: self.buf.get(self.pos).copied().unwrap_or_default(),
                    payload: self
                        .buf
                        .get(self.pos + 5..self.frame_end)
                        .unwrap_or_default(),
                })
            }

            fn consume_direct_frame(&mut self, _: &mut RxBuffer) -> Result<(), Error> {
                self.pos = self.frame_end;
                Ok(())
            }

            fn consume_sensitive_direct_frame(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
                if let Some(slice) = self.buf.get_mut(self.pos..self.frame_end) {
                    slice.zeroize();
                }
                self.consume_direct_frame(rx)
            }

            fn finish_startup(&mut self) {
                self.startup_done = true;
            }

            async fn close_driver(self) -> Result<(), Error> {
                Ok(())
            }
        }

        let mut raw = vec![b'K', 0, 0, 0, 12, 0, 0, 1, 2, 0xAA, 0xBB, 0xCC, 0xDD];
        raw.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
        let driver = MockDirectDriver {
            buf: raw,
            pos: 0,
            frame_end: 13,
            startup_done: false,
        };
        let mut tr = Transport::new(
            driver,
            WireLimits::standard(),
            SendPolicy::BeforeBufferedRead,
            true,
            None,
        )
        .unwrap();
        let frame = tr.try_current_frame().unwrap().unwrap();
        assert_eq!(frame.tag, b'K');
        assert_eq!(frame.payload.len(), 8);
        tr.consume_sensitive_frame().unwrap();
        assert_eq!(tr.driver.buf.get(..13), Some([0_u8; 13].as_slice()));
        assert_eq!(
            tr.driver.buf.get(13..),
            Some([b'Z', 0, 0, 0, 5, b'I'].as_slice())
        );
        tr.finish_startup();
        assert!(tr.driver.startup_done);
    }

    #[test]
    fn terminate_and_close_preserves_wrong_runtime_after_suspending_flush() {
        #[derive(Debug)]
        struct SuspendingFlushDriver;

        impl ByteDriver for SuspendingFlushDriver {
            fn poll_send_ring(
                &mut self,
                _: &mut Context<'_>,
                _: &mut TxRing,
                _: bool,
            ) -> Poll<Result<(), Error>> {
                Poll::Pending
            }

            fn poll_recv_into(
                &mut self,
                _: &mut Context<'_>,
                _: &mut RxBuffer,
            ) -> Poll<Result<usize, Error>> {
                Poll::Ready(Ok(0))
            }

            fn cancel_in_flight(&mut self) {}

            async fn close_driver(self) -> Result<(), Error> {
                Ok(())
            }
        }

        let rt1 = compio::runtime::Runtime::new().unwrap();
        let rt2 = compio::runtime::Runtime::new().unwrap();

        // terminate_and_close 在刷出待发包挂起期间切换至错误 runtime 恢复时，直接返回 Error::WrongRuntime 而非 Error::Cleanup。
        let tr = rt1.block_on(async {
            let mut tr = Transport::new(
                SuspendingFlushDriver,
                WireLimits::standard(),
                SendPolicy::BeforeBufferedRead,
                false,
                None,
            )
            .unwrap();
            tr.stage_mut().extend_from_slice(b"Q\0\0\0\x05\0");
            tr.commit_staged().unwrap();
            tr
        });
        let mut fut = std::pin::pin!(tr.terminate_and_close());
        rt1.block_on(poll_fn(|cx| {
            assert!(fut.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }));
        let err = rt2.block_on(poll_fn(|cx| fut.as_mut().poll(cx)));
        assert!(matches!(err, Err(Error::WrongRuntime)));
    }
}
