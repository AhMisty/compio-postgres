//! 基于 `rustls::client::UnbufferedClientConnection` 的跨平台无缓冲 TLS 驱动。
//!
//! 设计特点：
//! - 通过内部 [`RawStreamDriver`] 契约同时驱动完成式（Linux `io_uring` / Windows IOCP / macOS polling）
//!   与 Unix 乐观就绪式套接字，保持全平台与全驱动模式对称。
//! - 密文收发采用 `Option<Vec<u8>>` 所有权交接并保留已初始化容量，发送按 `offset..tx_len` 切片写出而不截断，
//!   在 `Poll::Pending` 唤醒与稳态读写路径上避免额外堆分配与重复零填充。
//! - 按需自动扩容单条记录写缓冲，完整兼容 TLS 1.3 填充记录、发送期间密文控制/应用交错帧与服务端 `KeyUpdate` 响应。
//! - RFC 5929 通道绑定摘要延迟到协商出 `SCRAM-SHA-256-PLUS` 时才计算。

use std::{
    fmt,
    future::poll_fn,
    io,
    num::NonZeroUsize,
    task::{Context, Poll, ready},
};

use compio::net::TcpStream;
use rustls::{
    ProtocolVersion,
    client::UnbufferedClientConnection,
    unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Error,
    transport::{
        ByteDriver, RawStreamDriver,
        completion::CompletionDriver,
        rx_buffer::RxBuffer,
        tls::{
            CertificateDigest, ChannelBindingDigest, NamedGroup, POSTGRES_ALPN, TlsConfig, TlsInfo,
            TlsNegotiation, certificate_digest,
        },
        tx_ring::TxRing,
    },
    wire::encode_ssl_request,
};

/// TLS 1.3 保守密文读取窗口，实际记录长度由 rustls 校验。
const TLS_RECORD_OVERHEAD_CAP: usize = 18 * 1024;
/// 密文接收缓冲剩余可写空间低于该阈值时触发紧凑搬移或按需扩容。
const TLS_RX_MIN_WINDOW: usize = 4 * 1024;
/// 建连握手阶段的密文接收初窗：单次容纳 `MLKEM1024` `ServerHello` 与常规证书链（约 2.7 KiB），
/// 遇到超大后量子证书链（如 `ML-DSA-87`）时在握手期阶梯提升至 18 KiB，进入业务流读满窗口后再提升至完整 `rx_window`。
const TLS_RX_INITIAL_WINDOW: usize = 4 * 1024;
/// 建连握手阶段的密文发送初窗：足以单次容纳携带 `MLKEM1024` 公钥（1568 B）的 `ClientHello`（约 1.8 KiB）
/// 及后续 `Finished` / `Startup`，后续大请求由 `ensure_writable_tail` 按需扩容。
const TLS_TX_INITIAL_WINDOW: usize = 2 * 1024;
/// 密文发送合并默认水位（无显式 `send_buffer_limit` 时使用）。
const DEFAULT_CIPHER_TX_LIMIT: usize = 64 * 1024;

/// 跨平台统一无缓冲 TLS 字节驱动（同时支持完成式与 Unix 乐观就绪式底层驱动）。
pub struct UnbufferedTlsDriver<R: RawStreamDriver = CompletionDriver<TcpStream>> {
    io: R,
    /// 建连期一次性装箱，避免 ~8 KiB 的 `rustls::UnbufferedClientConnection` 内联撑大 `Connection` 与异步状态机栈帧。
    tls: Box<UnbufferedClientConnection>,
    rx_cipher: Option<Vec<u8>>,
    rx_start: usize,
    rx_end: usize,
    rx_read_window: usize,
    rx_window: usize,
    pending_plain: Zeroizing<Vec<u8>>,
    pending_ctrl_tx: Vec<u8>,
    tx_cipher: Option<Vec<u8>>,
    tx_offset: usize,
    tx_len: usize,
    tx_limit: Option<NonZeroUsize>,
    pending_tx_done: bool,
    tls_may_have_rx: bool,
    handshake_done: bool,
    startup_zeroize: bool,
    peer_closed: bool,
    cancelled: bool,
    info: TlsInfo,
    leaf_cert_digest: Option<CertificateDigest>,
}

impl<R: RawStreamDriver> fmt::Debug for UnbufferedTlsDriver<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnbufferedTlsDriver")
            .field("info", &self.info)
            .field("peer_closed", &self.peer_closed)
            .finish_non_exhaustive()
    }
}

impl<R: RawStreamDriver> UnbufferedTlsDriver<R> {
    /// 在已建立的底层字节流驱动上完成 `SSLRequest`（可选）与完整 TLS 握手。
    pub(crate) async fn connect(
        mut io: R,
        tls_config: &TlsConfig,
        receive_capacity: usize,
    ) -> Result<Self, Error> {
        let tx_limit = tls_config.options.send_buffer_limit;
        let rx_window = receive_capacity
            .saturating_add(receive_capacity.div_ceil(16 * 1024).saturating_mul(64))
            .max(TLS_RECORD_OVERHEAD_CAP);
        let rx_read_window = TLS_RX_INITIAL_WINDOW.min(rx_window);
        let mut rx_cipher = Vec::new();
        rx_cipher.try_reserve_exact(rx_read_window)?;
        let tx_initial = tx_limit
            .map_or(TLS_TX_INITIAL_WINDOW, |n| {
                n.get().min(TLS_TX_INITIAL_WINDOW)
            })
            .max(8);
        let mut tx_cipher = Vec::new();
        tx_cipher.try_reserve_exact(tx_initial)?;

        if tls_config.options.negotiation == TlsNegotiation::SslRequest {
            encode_ssl_request(&mut tx_cipher)?;
            let mut offset = 0_usize;
            let mut buf_opt = Some(tx_cipher);
            while offset < 8 {
                poll_fn(|cx| io.poll_write_raw_vec(cx, &mut buf_opt, &mut offset, 8))
                    .await
                    .map_err(map_handshake_err)?;
            }
            tx_cipher = buf_opt.unwrap_or_default();
            tx_cipher.clear();

            rx_cipher.resize(1, 0);
            let mut resp_opt = Some(rx_cipher);
            let read = poll_fn(|cx| io.poll_read_raw_vec(cx, &mut resp_opt, 0, 1))
                .await
                .map_err(map_handshake_err)?;
            rx_cipher = resp_opt.unwrap_or_default();
            if read == 0 {
                return Err(Error::Authentication(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed connection during SSLRequest",
                )));
            }
            match rx_cipher.first().copied() {
                Some(b'S') => rx_cipher.clear(),
                Some(b'N') => {
                    return Err(Error::Authentication(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "server rejected SSLRequest",
                    )));
                }
                _ => {
                    return Err(Error::Authentication(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected server response byte to SSLRequest",
                    )));
                }
            }
        }

        let tls = UnbufferedClientConnection::new(
            std::sync::Arc::clone(&tls_config.config),
            tls_config.server_name.clone(),
        )
        .map_err(|err| Error::Authentication(io::Error::new(io::ErrorKind::InvalidInput, err)))?;

        let mut driver = Self {
            io,
            tls: Box::new(tls),
            rx_cipher: Some(rx_cipher),
            rx_start: 0,
            rx_end: 0,
            rx_read_window,
            rx_window,
            pending_plain: Zeroizing::new(Vec::new()),
            pending_ctrl_tx: Vec::new(),
            tx_cipher: Some(tx_cipher),
            tx_offset: 0,
            tx_len: 0,
            tx_limit,
            pending_tx_done: false,
            tls_may_have_rx: true,
            handshake_done: false,
            startup_zeroize: true,
            peer_closed: false,
            cancelled: false,
            info: TlsInfo {
                negotiation: tls_config.options.negotiation,
                cipher_suite: rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                key_exchange_group: NamedGroup::MLKEM1024,
                channel_binding_available: false,
            },
            leaf_cert_digest: None,
        };

        driver
            .complete_handshake(tls_config.options.negotiation)
            .await?;
        Ok(driver)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn raw_driver_mut(&mut self) -> &mut R {
        &mut self.io
    }

    async fn complete_handshake(&mut self, negotiation: TlsNegotiation) -> Result<(), Error> {
        loop {
            // 显式预算下先把上一段完整编码交给底层，再向 rustls 取得下一条不可重放的握手记录。
            if self.tx_limit.is_some() && self.has_unsent_cipher() {
                poll_fn(|cx| self.poll_flush_cipher(cx))
                    .await
                    .map_err(map_handshake_err)?;
            }
            let room = self.cipher_room();
            let mut need_flush = false;
            let mut need_read = false;
            let mut handshake_done = false;

            {
                let has_unsent = self.has_unsent_cipher();
                let rx_slice = self
                    .rx_cipher
                    .as_mut()
                    .and_then(|b| b.get_mut(self.rx_start..self.rx_end))
                    .unwrap_or_default();
                let UnbufferedStatus { discard, state } = self.tls.process_tls_records(rx_slice);
                let state = state.map_err(|err| {
                    Error::Authentication(io::Error::new(io::ErrorKind::InvalidData, err))
                })?;

                let mut extra_discard = 0_usize;
                match state {
                    ConnectionState::EncodeTlsData(mut enc) => {
                        self.pending_tx_done = true;
                        let buf = self.tx_cipher.get_or_insert_with(Vec::new);
                        let written = encode_handshake_into(&mut enc, buf, self.tx_len, room)?;
                        self.tx_len = self.tx_len.saturating_add(written);
                    }
                    ConnectionState::TransmitTlsData(tx) => {
                        if has_unsent {
                            self.pending_tx_done = true;
                            need_flush = true;
                        } else {
                            tx.done();
                            self.pending_tx_done = false;
                        }
                    }
                    ConnectionState::BlockedHandshake => {
                        if has_unsent {
                            need_flush = true;
                        } else {
                            need_read = true;
                        }
                    }
                    ConnectionState::WriteTraffic(_) => {
                        self.tls_may_have_rx = false;
                        handshake_done = true;
                    }
                    ConnectionState::ReadTraffic(mut traffic) => {
                        while let Some(rec_res) = traffic.next_record() {
                            let rec = rec_res.map_err(|err| {
                                Error::Authentication(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    err,
                                ))
                            })?;
                            extra_discard = extra_discard.saturating_add(rec.discard);
                            if !rec.payload.is_empty() {
                                self.pending_plain.try_reserve(rec.payload.len())?;
                                self.pending_plain.extend_from_slice(rec.payload);
                            }
                        }
                        self.tls_may_have_rx = false;
                        handshake_done = true;
                    }
                    ConnectionState::PeerClosed | ConnectionState::Closed => {
                        return Err(Error::Authentication(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed during handshake",
                        )));
                    }
                    _ => {
                        return Err(Error::Authentication(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected TLS connection state during handshake",
                        )));
                    }
                }
                self.discard_rx_cipher(discard.saturating_add(extra_discard));
            }

            if handshake_done {
                if self.has_unsent_cipher() {
                    poll_fn(|cx| self.poll_flush_cipher(cx))
                        .await
                        .map_err(map_handshake_err)?;
                }
                if self.pending_tx_done {
                    loop {
                        match self.finish_pending_tx_done().map_err(map_handshake_err)? {
                            TxDoneStep::NeedFlush => {
                                poll_fn(|cx| self.poll_flush_cipher(cx))
                                    .await
                                    .map_err(map_handshake_err)?;
                            }
                            TxDoneStep::PeerClosed => {
                                return Err(Error::Authentication(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "TLS peer closed during handshake",
                                )));
                            }
                            TxDoneStep::Done => break,
                        }
                    }
                }
                break;
            }
            if need_flush {
                poll_fn(|cx| self.poll_flush_cipher(cx))
                    .await
                    .map_err(map_handshake_err)?;
                continue;
            }
            if need_read {
                let n = poll_fn(|cx| self.poll_read_cipher(cx))
                    .await
                    .map_err(map_handshake_err)?;
                if n == 0 {
                    return Err(Error::Authentication(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF during TLS handshake",
                    )));
                }
            }
        }

        if self.tls.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(Error::Authentication(io::Error::new(
                io::ErrorKind::InvalidData,
                "negotiated TLS protocol version is not TLS 1.3",
            )));
        }
        let cipher_suite = self
            .tls
            .negotiated_cipher_suite()
            .ok_or_else(|| {
                Error::Authentication(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing negotiated TLS cipher suite",
                ))
            })?
            .suite();
        let key_exchange_group = self
            .tls
            .negotiated_key_exchange_group()
            .ok_or_else(|| {
                Error::Authentication(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing negotiated TLS key exchange group",
                ))
            })?
            .name();
        if negotiation == TlsNegotiation::Direct && self.tls.alpn_protocol() != Some(POSTGRES_ALPN)
        {
            return Err(Error::Authentication(io::Error::new(
                io::ErrorKind::InvalidData,
                "direct TLS server did not negotiate postgresql ALPN",
            )));
        }

        // 仅记录叶证书签名算法；证书 DER 直接复用 rustls 内部持有切片，免去每连接克隆常驻。
        let mut channel_binding_available = false;
        if let Some(leaf) = self.tls.peer_certificates().and_then(|chain| chain.first())
            && let Ok(Some(digest_kind)) = certificate_digest(leaf.as_ref())
        {
            self.leaf_cert_digest = Some(digest_kind);
            channel_binding_available = true;
        }

        self.info = TlsInfo {
            negotiation,
            cipher_suite,
            key_exchange_group,
            channel_binding_available,
        };
        self.handshake_done = true;
        Ok(())
    }

    /// 在 PostgreSQL 终止请求已发送或独立取消通道已读到 EOF 后关闭 TLS 写侧，先发送待传输的控制记录。
    async fn send_close_notify(&mut self) -> Result<(), Error> {
        loop {
            let room = self.cipher_room();
            let state = self
                .tls
                .process_tls_records(&mut [])
                .state
                .map_err(|err| Error::Io(io::Error::new(io::ErrorKind::InvalidData, err)))?;
            let buf = self.tx_cipher.as_mut().ok_or_else(|| Error::Broken)?;
            let (n, last) = match state {
                ConnectionState::WriteTraffic(mut writer) => {
                    let mut cap = room.min(128);
                    loop {
                        match writer.queue_close_notify(ensure_writable_tail(buf, 0, cap)?) {
                            Ok(n) => break (n, true),
                            Err(EncryptError::InsufficientSize(info))
                                if info.required_size <= room =>
                            {
                                cap = info.required_size;
                            }
                            Err(EncryptError::InsufficientSize(_)) => {
                                return Err(Error::Limit(
                                    "TLS close_notify exceeds send_buffer_limit",
                                ));
                            }
                            Err(err @ EncryptError::EncryptExhausted) => {
                                return Err(Error::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    err,
                                )));
                            }
                        }
                    }
                }
                ConnectionState::EncodeTlsData(mut encoder) => {
                    (encode_handshake_into(&mut encoder, buf, 0, room)?, false)
                }
                ConnectionState::TransmitTlsData(transmit) => {
                    transmit.done();
                    continue;
                }
                ConnectionState::ReadTraffic(mut traffic) => {
                    while let Some(record) = traffic.next_record() {
                        let _ = record.map_err(|err| {
                            Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                        })?;
                    }
                    continue;
                }
                ConnectionState::PeerClosed => continue,
                ConnectionState::Closed => return Ok(()),
                _ => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected TLS state during shutdown",
                    )));
                }
            };
            self.tx_offset = 0;
            self.tx_len = n;
            match poll_fn(|cx| self.poll_flush_cipher(cx)).await {
                Err(err) if crate::transport::peer_disconnected(&err) => return Ok(()),
                result => result?,
            }
            if last {
                return Ok(());
            }
        }
    }

    /// 延迟计算 RFC 5929 `tls-server-end-point` 通道绑定摘要（仅在协商出 `SCRAM-SHA-256-PLUS` 时调用，零堆分配）。
    pub(crate) fn compute_channel_binding(&self) -> Option<ChannelBindingDigest> {
        let kind = self.leaf_cert_digest?;
        let leaf = self
            .tls
            .peer_certificates()
            .and_then(|chain| chain.first())?;
        Some(kind.digest(leaf.as_ref()))
    }

    #[inline]
    fn cipher_room(&self) -> usize {
        self.tx_limit.map_or(usize::MAX, |limit| {
            limit
                .get()
                .saturating_sub(self.tx_len.saturating_sub(self.tx_offset))
                .saturating_sub(self.pending_ctrl_tx.len())
        })
    }

    #[inline]
    fn has_unsent_cipher(&self) -> bool {
        self.tx_offset < self.tx_len
    }

    #[inline]
    fn has_in_flight_or_unsent_cipher(&self) -> bool {
        self.tx_cipher.is_none() || self.has_unsent_cipher() || !self.pending_ctrl_tx.is_empty()
    }

    /// 检查密文输入头部是否已收齐至少一条完整 TLS 记录（5 字节记录头 + 载荷长度），并返回该记录载荷长度；
    /// 若载荷声明超过单记录上限仍返回 `Some(record_len)` 以便立即交由 `rustls` 报错，避免半记录空转进入状态机。
    #[inline]
    fn next_complete_rx_record_len(&self) -> Option<usize> {
        let unread = if self.rx_start < self.rx_end {
            self.rx_cipher
                .as_ref()
                .and_then(|b| b.get(self.rx_start..self.rx_end))?
        } else {
            self.io.direct_raw_rx()
        };
        let hdr = unread.first_chunk::<5>()?;
        let record_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if record_len > TLS_RECORD_OVERHEAD_CAP {
            return Some(record_len);
        }
        (unread.len() >= 5_usize.saturating_add(record_len)).then_some(record_len)
    }

    #[inline]
    fn discard_rx_cipher(&mut self, discard: usize) {
        if discard == 0 {
            return;
        }
        let next = self.rx_start.saturating_add(discard).min(self.rx_end);
        if self.startup_zeroize
            && let Some(slice) = self
                .rx_cipher
                .as_mut()
                .and_then(|b| b.get_mut(self.rx_start..next))
        {
            slice.zeroize();
        }
        self.rx_start = next;
        if self.rx_start == self.rx_end {
            // 仅重置逻辑游标，保留底层已初始化容量避免下次读重复零填充。
            self.rx_start = 0;
            self.rx_end = 0;
        }
    }

    #[inline]
    fn discard_rx_input(&mut self, used_direct: bool, discard: usize) {
        if discard == 0 {
            return;
        }
        if used_direct {
            if self.startup_zeroize
                && let Some(slice) = self
                    .io
                    .direct_raw_rx_mut()
                    .and_then(|b| b.get_mut(..discard))
            {
                slice.zeroize();
            }
            self.io.advance_direct_raw_rx(discard);
        } else {
            self.discard_rx_cipher(discard);
        }
    }

    /// 将多发射受管密文中的尾部跨包半记录转存至 `rx_cipher` 并立即归还内核 `BufferRef`。
    fn spill_direct_to_rx_cipher(&mut self) -> Result<usize, Error> {
        let direct = self.io.direct_raw_rx();
        let avail_len = direct.len();
        if avail_len == 0 {
            return Ok(0);
        }
        // 解析 5 字节 TLS 记录头一次预留完整记录容量，避免大记录首次跨片触发两次重分配。
        let reserve_len = if let Some(hdr) = direct.first_chunk::<5>() {
            5_usize
                .saturating_add(usize::from(u16::from_be_bytes([hdr[3], hdr[4]])))
                .min(5 + TLS_RECORD_OVERHEAD_CAP)
                .max(avail_len)
        } else {
            avail_len
        };
        let buf = self.rx_cipher.get_or_insert_with(Vec::new);
        let n = if buf.capacity() >= reserve_len
            && let Some(dst) = buf.get_mut(..avail_len)
        {
            self.io.take_direct_raw_rx_into(dst)
        } else {
            buf.clear();
            buf.try_reserve(reserve_len)?;
            buf.extend_from_slice(self.io.direct_raw_rx());
            self.io.advance_direct_raw_rx(avail_len);
            avail_len
        };
        self.rx_start = 0;
        self.rx_end = n;
        Ok(n)
    }

    /// 优先借用 Linux `io_uring` 多发射受管密文直接就地解密；遇跨包半记录或单次接收时回退至 `rx_cipher`。
    fn poll_read_more_cipher(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, Error>> {
        if self.rx_start == self.rx_end && !self.io.has_pending_rx() {
            if !self.io.direct_raw_rx().is_empty() {
                self.spill_direct_to_rx_cipher()?;
            } else if let Some(res) = self.io.poll_direct_raw_rx(cx) {
                return match res {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(true)) => Poll::Ready(Ok(self.io.direct_raw_rx().len())),
                    Poll::Ready(Ok(false)) => Poll::Ready(Ok(0)),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                };
            }
        }
        self.poll_read_cipher(cx)
    }

    #[inline]
    fn poll_flush_cipher(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        loop {
            if !self.has_unsent_cipher() && self.tx_cipher.is_some() {
                self.tx_offset = 0;
                self.tx_len = 0;
                if !self.pending_ctrl_tx.is_empty() {
                    if let Some(buf) = self.tx_cipher.as_mut() {
                        let n = self.pending_ctrl_tx.len();
                        if let Some(dst) = buf.get_mut(..n) {
                            dst.copy_from_slice(&self.pending_ctrl_tx);
                        } else {
                            buf.clear();
                            buf.try_reserve(n)?;
                            buf.extend_from_slice(&self.pending_ctrl_tx);
                        }
                        self.tx_len = n;
                        self.pending_ctrl_tx.clear();
                    }
                } else {
                    return Poll::Ready(Ok(()));
                }
            }
            // 按 `tx_offset..tx_len` 显式切片发送，绝不 `truncate` 底层已初始化长度，稳态零 `memset`。
            match self.io.poll_write_raw_vec(
                cx,
                &mut self.tx_cipher,
                &mut self.tx_offset,
                self.tx_len,
            ) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    if self.tx_offset >= self.tx_len {
                        self.tx_offset = 0;
                        self.tx_len = 0;
                        if self.pending_ctrl_tx.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                Poll::Ready(Err(err)) => {
                    // 发送失败时必须同时重置偏移、长度与挂起控制缓冲，防止后续关闭路径切片越界。
                    self.tx_offset = 0;
                    self.tx_len = 0;
                    self.pending_ctrl_tx.clear();
                    if self.tx_cipher.is_none() {
                        self.tx_cipher = Some(Vec::new());
                    }
                    return Poll::Ready(Err(err));
                }
            }
        }
    }

    fn poll_read_cipher(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, Error>> {
        if !self.io.has_pending_rx() {
            ready!(self.io.poll_rx_ready(cx))?;
        }
        let direct_multishot = self.io.is_direct_raw_rx_active();
        let target = if self.io.has_pending_rx() {
            // 已有在途完成式接收操作，直接继续轮询，零额外分配与零拷贝。
            0
        } else {
            let buf = self.rx_cipher.get_or_insert_with(Vec::new);
            let mut needed_for_record = 0_usize;
            if self.rx_start == self.rx_end {
                self.rx_start = 0;
                self.rx_end = 0;
            } else {
                let unread = self.rx_end.saturating_sub(self.rx_start);
                // 若队首已有 5 字节 TLS 记录头，按真实剩余记录长度计算压缩与扩容门限，
                // 避免 16 KiB 半记录被拆成多次小 Recv 或无谓倍增缓冲。
                if unread >= 5
                    && let Some(hdr) = buf
                        .get(self.rx_start..self.rx_start.saturating_add(5))
                        .and_then(<[u8]>::first_chunk::<5>)
                {
                    let rec_total = 5_usize
                        .saturating_add(usize::from(u16::from_be_bytes([hdr[3], hdr[4]])))
                        .min(5 + TLS_RECORD_OVERHEAD_CAP);
                    needed_for_record = rec_total.saturating_sub(unread);
                }
                if self.rx_start > 0 {
                    let min_needed = needed_for_record.max(TLS_RX_MIN_WINDOW);
                    if !direct_multishot
                        && self.handshake_done
                        && self.rx_read_window < self.rx_window
                        && buf
                            .len()
                            .max(self.rx_read_window)
                            .saturating_sub(self.rx_end)
                            < min_needed
                    {
                        // 握手完成后首次在初窗内遇到跨包残留记录，立即晋升至完整接收窗口，
                        // 避免稳态流水线长期停留在 4 KiB 初窗反复触发 memmove 紧凑搬移。
                        self.rx_read_window = self.rx_window;
                    }
                    let active_window = if direct_multishot {
                        self.rx_read_window.min(5 + TLS_RECORD_OVERHEAD_CAP)
                    } else {
                        self.rx_read_window
                    };
                    let trailing_free = buf.len().max(active_window).saturating_sub(self.rx_end);
                    if trailing_free < min_needed {
                        buf.copy_within(self.rx_start..self.rx_end, 0);
                        self.rx_start = 0;
                        self.rx_end = unread;
                    }
                }
            }
            // 多发射直解活跃期仅精确拉取补齐单条跨片记录（或 5 字节记录头）所需的尾字节，
            // 将 BufferRef 剩余完整记录留在内核受管缓冲原地解密，消除整块过度拷贝与后续 memmove。
            let target = if direct_multishot {
                let unread = self.rx_end.saturating_sub(self.rx_start);
                let need = if needed_for_record > 0 {
                    needed_for_record
                } else if unread > 0 && unread < 5 {
                    5 - unread
                } else {
                    TLS_RX_MIN_WINDOW
                };
                self.rx_end
                    .checked_add(need)
                    .ok_or_else(|| Error::Limit("TLS ciphertext buffer overflow"))?
            } else {
                let desired_cap = buf.len().max(self.rx_read_window);
                let min_grow_window = if needed_for_record > 0 {
                    needed_for_record
                } else {
                    TLS_RX_MIN_WINDOW
                };
                if desired_cap.saturating_sub(self.rx_end) >= min_grow_window {
                    desired_cap
                } else {
                    self.rx_end
                        .checked_add(min_grow_window.max(self.rx_read_window))
                        .ok_or_else(|| Error::Limit("TLS ciphertext buffer overflow"))?
                }
            };
            if buf.capacity() < target {
                buf.try_reserve(target.saturating_sub(buf.len()))?;
            }
            if buf.len() < target {
                buf.resize(target, 0);
            }
            target
        };

        match self
            .io
            .poll_read_raw_vec(cx, &mut self.rx_cipher, self.rx_end, target)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) if self.rx_start < self.rx_end => {
                Poll::Ready(Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS peer closed before completing a record",
                ))))
            }
            Poll::Ready(Ok(n)) => {
                self.rx_end = self.rx_end.saturating_add(n);
                if !direct_multishot
                    && self.rx_read_window < self.rx_window
                    && (n >= self.rx_read_window.saturating_sub(64)
                        || (self.handshake_done && n >= 16 * 1024)
                        || self.rx_end >= self.rx_read_window)
                {
                    self.rx_read_window = if self.handshake_done {
                        self.rx_window
                    } else {
                        TLS_RECORD_OVERHEAD_CAP.min(self.rx_window)
                    };
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => {
                if self.rx_cipher.is_none() {
                    self.rx_cipher = Some(Vec::new());
                }
                self.rx_start = 0;
                self.rx_end = 0;
                Poll::Ready(Err(err))
            }
        }
    }

    /// 仅以空密文输入步进 `rustls` 状态机，完成已刷出控制记录的 `TransmitTlsData::done()` 确认。
    ///
    /// 绝不传入 `rx_cipher`，避免 `process_tls_records` 优先解密 `rx_cipher` 中的应用数据而跳过 `done()` 确认。
    fn finish_pending_tx_done(&mut self) -> Result<TxDoneStep, Error> {
        loop {
            if !self.pending_tx_done {
                return Ok(TxDoneStep::Done);
            }
            if self.has_in_flight_or_unsent_cipher() {
                return Ok(TxDoneStep::NeedFlush);
            }
            let room = self.cipher_room();
            let UnbufferedStatus { state, .. } = self.tls.process_tls_records(&mut []);
            let state =
                state.map_err(|err| Error::Io(io::Error::new(io::ErrorKind::InvalidData, err)))?;
            match state {
                ConnectionState::TransmitTlsData(tx) => {
                    tx.done();
                    self.pending_tx_done = false;
                }
                ConnectionState::EncodeTlsData(mut enc) => {
                    encode_ctrl_into(
                        &mut enc,
                        &mut self.tx_cipher,
                        &mut self.tx_len,
                        &mut self.pending_ctrl_tx,
                        &mut self.pending_tx_done,
                        room,
                    )?;
                    return Ok(TxDoneStep::NeedFlush);
                }
                ConnectionState::ReadTraffic(mut traffic) => {
                    while let Some(rec_res) = traffic.next_record() {
                        let rec = rec_res.map_err(|err| {
                            Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                        })?;
                        if !rec.payload.is_empty() {
                            self.pending_plain.try_reserve(rec.payload.len())?;
                            self.pending_plain.extend_from_slice(rec.payload);
                            #[cfg(feature = "diagnostics")]
                            crate::diagnostics::tls_received(rec.payload.len());
                        }
                    }
                    self.tls_may_have_rx = false;
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    self.peer_closed = true;
                    self.pending_tx_done = false;
                    self.tls_may_have_rx = false;
                    return Ok(TxDoneStep::PeerClosed);
                }
                _ => {
                    self.pending_tx_done = false;
                    self.tls_may_have_rx = false;
                    return Ok(TxDoneStep::Done);
                }
            }
        }
    }

    /// 推进密文解密与挂起 TLS 控制记录（如 TLS 1.3 `KeyUpdate`），解密明文直接追加至帧缓冲。
    fn step_tls_state(
        &mut self,
        cx: &mut Context<'_>,
        rx: &mut RxBuffer,
    ) -> Result<StepOutcome, Error> {
        let mut decoded_plaintext = 0_usize;

        loop {
            if self.tx_limit.is_some() && self.has_in_flight_or_unsent_cipher() {
                // 写侧挂起时仍可交付已收明文。新控制记录只使用当前剩余预算。
                let _ = self.poll_flush_cipher(cx)?;
            }
            let room = self.cipher_room();
            let has_pending_tx = self.has_in_flight_or_unsent_cipher();
            let used_direct = self.rx_start == self.rx_end && !self.io.direct_raw_rx().is_empty();
            let rx_slice = if used_direct {
                self.io.direct_raw_rx_mut().unwrap_or_default()
            } else {
                self.rx_cipher
                    .as_mut()
                    .and_then(|b| b.get_mut(self.rx_start..self.rx_end))
                    .unwrap_or_default()
            };
            let UnbufferedStatus { discard, state } = self.tls.process_tls_records(rx_slice);
            let state =
                state.map_err(|err| Error::Io(io::Error::new(io::ErrorKind::InvalidData, err)))?;

            match state {
                ConnectionState::EncodeTlsData(mut enc) => {
                    encode_ctrl_into(
                        &mut enc,
                        &mut self.tx_cipher,
                        &mut self.tx_len,
                        &mut self.pending_ctrl_tx,
                        &mut self.pending_tx_done,
                        room,
                    )?;
                    self.discard_rx_input(used_direct, discard);
                }
                ConnectionState::TransmitTlsData(tx) => {
                    if has_pending_tx {
                        self.discard_rx_input(used_direct, discard);
                        return Ok(StepOutcome::NeedFlushCipher(decoded_plaintext));
                    }
                    tx.done();
                    self.pending_tx_done = false;
                    self.discard_rx_input(used_direct, discard);
                }
                ConnectionState::ReadTraffic(mut traffic) => {
                    let mut extra_discard = 0_usize;
                    let mut record_err: Option<Error> = None;
                    while let Some(rec_res) = traffic.next_record() {
                        let rec = match rec_res {
                            Ok(rec) => rec,
                            Err(err) => {
                                record_err = Some(Error::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    err,
                                )));
                                break;
                            }
                        };
                        extra_discard = extra_discard.saturating_add(rec.discard);
                        let payload = rec.payload;
                        if payload.is_empty() {
                            continue;
                        }
                        decoded_plaintext = decoded_plaintext.saturating_add(payload.len());
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::tls_received(payload.len());
                        if let Err(err) = rx.append_slice(payload) {
                            record_err = Some(err);
                            break;
                        }
                    }
                    drop(traffic);

                    let consumed = discard.saturating_add(extra_discard);
                    self.discard_rx_input(used_direct, consumed);
                    if let Some(err) = record_err {
                        return Err(err);
                    }

                    // traffic.next_record() 已完全排空 rustls 内部 received_plaintext 队列。
                    self.tls_may_have_rx = false;
                    if self.pending_tx_done
                        && (decoded_plaintext > 0 || self.next_complete_rx_record_len().is_none())
                    {
                        return Ok(StepOutcome::NeedFlushCipher(decoded_plaintext));
                    }
                    // 若密文缓冲仍积压完整 TLS 记录，按预计明文上限严格保持在接收窗口容量内单遍连续解密。
                    let can_drain_more = consumed > 0
                        && self.next_complete_rx_record_len().is_some_and(|rec_len| {
                            rx.unread_len().saturating_add(rec_len.min(16 * 1024))
                                <= rx.receive_capacity()
                        });
                    if !can_drain_more && decoded_plaintext > 0 {
                        return Ok(StepOutcome::Ready(decoded_plaintext));
                    }
                }
                ConnectionState::WriteTraffic(_) => {
                    self.discard_rx_input(used_direct, discard);
                    self.tls_may_have_rx = false;
                    if self.pending_tx_done {
                        return Ok(StepOutcome::NeedFlushCipher(decoded_plaintext));
                    }
                    if decoded_plaintext > 0 {
                        return Ok(StepOutcome::Ready(decoded_plaintext));
                    }
                    return Ok(StepOutcome::CanWrite);
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    self.peer_closed = true;
                    self.pending_tx_done = false;
                    self.tls_may_have_rx = false;
                    self.discard_rx_input(used_direct, discard);
                    return Ok(StepOutcome::PeerClosed(decoded_plaintext));
                }
                _ => {
                    self.discard_rx_input(used_direct, discard);
                    self.tls_may_have_rx = false;
                    if self.pending_tx_done {
                        return Ok(StepOutcome::NeedFlushCipher(decoded_plaintext));
                    }
                    if decoded_plaintext > 0 {
                        return Ok(StepOutcome::Ready(decoded_plaintext));
                    }
                    return Ok(StepOutcome::NeedReadCipher);
                }
            }
        }
    }
}

enum TxDoneStep {
    Done,
    NeedFlush,
    PeerClosed,
}

enum StepOutcome {
    Ready(usize),
    CanWrite,
    NeedFlushCipher(usize),
    NeedReadCipher,
    PeerClosed(usize),
}

fn map_handshake_err(err: Error) -> Error {
    match err {
        Error::Io(io_err) => Error::Authentication(io_err),
        other => other,
    }
}

#[inline]
fn ensure_writable_tail(out: &mut Vec<u8>, start: usize, cap: usize) -> Result<&mut [u8], Error> {
    let end = start
        .checked_add(cap)
        .ok_or_else(|| Error::Limit("TLS encode buffer overflow"))?;
    if out.capacity() < end {
        out.try_reserve(end.saturating_sub(out.len()))?;
    }
    if out.len() < end {
        out.resize(end, 0);
    }
    out.get_mut(start..end)
        .ok_or_else(|| Error::Limit("invalid TLS encode slice bounds"))
}

/// 编码 TLS 控制记录：若主写缓冲可用且无待转存控制字节则直接追加，否则暂存至冷路径 `pending_ctrl_tx` 以维持严格记录 FIFO。
fn encode_ctrl_into(
    enc: &mut rustls::unbuffered::EncodeTlsData<'_, rustls::client::ClientConnectionData>,
    tx_cipher: &mut Option<Vec<u8>>,
    tx_len: &mut usize,
    pending_ctrl_tx: &mut Vec<u8>,
    pending_tx_done: &mut bool,
    room: usize,
) -> Result<(), Error> {
    if pending_ctrl_tx.is_empty()
        && let Some(mut buf) = tx_cipher.take()
    {
        let res = encode_handshake_into(enc, &mut buf, *tx_len, room);
        *tx_cipher = Some(buf);
        let written = res?;
        *tx_len = tx_len.saturating_add(written);
    } else {
        let start = pending_ctrl_tx.len();
        match encode_handshake_into(enc, pending_ctrl_tx, start, room) {
            Ok(written) => pending_ctrl_tx.truncate(start.saturating_add(written)),
            Err(err) => {
                pending_ctrl_tx.truncate(start);
                return Err(err);
            }
        }
    }
    *pending_tx_done = true;
    Ok(())
}

fn encode_handshake_into(
    enc: &mut rustls::unbuffered::EncodeTlsData<'_, rustls::client::ClientConnectionData>,
    out: &mut Vec<u8>,
    start: usize,
    room: usize,
) -> Result<usize, Error> {
    // 优先复用既有发送尾缓冲剩余容量（满 64 字节即直接尝试编码），避免追加 Finished 等短控制记录触发无谓扩容与清零；
    // 超大证书链或剩余不足由下方 `EncodeError::InsufficientSize` 分支按需扩至精确长度。
    let spare = out.capacity().saturating_sub(start);
    let initial = if spare >= 64 { spare.min(4096) } else { 1024 };
    let mut cap = room.min(initial);
    loop {
        let dst = ensure_writable_tail(out, start, cap)?;
        match enc.encode(dst) {
            Ok(written) => return Ok(written),
            Err(EncodeError::InsufficientSize(info)) => {
                if info.required_size > room {
                    return Err(Error::Limit(
                        "TLS handshake or control record exceeds available send_buffer_limit",
                    ));
                }
                cap = info.required_size;
            }
            Err(EncodeError::AlreadyEncoded) => return Ok(0),
        }
    }
}

#[inline]
fn encrypt_chunk_into(
    wt: &mut rustls::unbuffered::WriteTraffic<'_, rustls::client::ClientConnectionData>,
    plaintext: &[u8],
    out: &mut Vec<u8>,
    start: usize,
    room: usize,
) -> Result<Option<(usize, usize)>, Error> {
    let mut chunk_len = plaintext.len().min(room);
    if chunk_len == 0 {
        return Ok(None);
    }
    let mut cap = chunk_len.saturating_add(64).min(room);
    loop {
        let dst = ensure_writable_tail(out, start, cap)?;
        let chunk = plaintext
            .get(..chunk_len)
            .ok_or_else(|| Error::Limit("invalid TLS plaintext bounds"))?;
        match wt.encrypt(chunk, dst) {
            Ok(written) => return Ok(Some((chunk_len, written))),
            Err(EncryptError::InsufficientSize(info)) if info.required_size <= room => {
                cap = info.required_size;
            }
            Err(EncryptError::InsufficientSize(_)) if start != 0 => return Ok(None),
            Err(EncryptError::InsufficientSize(info)) if chunk_len > 1 => {
                // 由实际加密器报告的开销缩小明文分片；重试前尚未消费发送环。
                chunk_len = chunk_len.saturating_sub(info.required_size - room).max(1);
                cap = room;
            }
            Err(EncryptError::InsufficientSize(_)) => {
                return Err(Error::Limit(
                    "TLS send_buffer_limit cannot hold an application record",
                ));
            }
            Err(EncryptError::EncryptExhausted) => {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TLS traffic encrypter exhausted",
                )));
            }
        }
    }
}

impl<R: RawStreamDriver> ByteDriver for UnbufferedTlsDriver<R> {
    async fn send_sensitive(&mut self, packet: Zeroizing<Vec<u8>>) -> Result<(), Error> {
        crate::transport::send_borrowed_sensitive(self, packet).await
    }

    #[inline]
    fn has_pending_tx(&self) -> bool {
        self.has_in_flight_or_unsent_cipher() || self.pending_tx_done
    }

    fn poll_send_ring(
        &mut self,
        cx: &mut Context<'_>,
        tx: &mut TxRing,
        promote_ready: bool,
    ) -> Poll<Result<(), Error>> {
        let target = self
            .tx_limit
            .map_or(DEFAULT_CIPHER_TX_LIMIT, NonZeroUsize::get);
        loop {
            ready!(self.poll_flush_cipher(cx))?;

            let mut encrypted_any = false;
            if tx.has_sendable(promote_ready) {
                let tx_buf = self.tx_cipher.get_or_insert_with(Vec::new);
                if self.tx_len == 0 {
                    self.tx_offset = 0;
                }

                // 单次获取 WriteTraffic 句柄后连续把发送环内多段明文合并加密进单块 tx_cipher，
                // 直接原地借用不相交字段避免 tx_cipher 移出与 DropGuard，同时按批次大小一次预留密文容量。
                while self.tx_len < target && tx.has_sendable(promote_ready) {
                    if self.tx_limit.is_some() && self.tx_len > 0 {
                        break;
                    }
                    let room = self
                        .tx_limit
                        .map_or(usize::MAX, |limit| limit.get().saturating_sub(self.tx_len));
                    let UnbufferedStatus { state, .. } = self.tls.process_tls_records(&mut []);
                    let state = state.map_err(|err| {
                        Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                    })?;
                    let mut should_break = false;
                    match state {
                        ConnectionState::WriteTraffic(mut wt) => {
                            while self.tx_len < target {
                                let Some(plain) = tx.peek_for_send(promote_ready) else {
                                    should_break = true;
                                    break;
                                };
                                let room = self.tx_limit.map_or(usize::MAX, |limit| {
                                    limit.get().saturating_sub(self.tx_len)
                                });
                                // 大块密文首次加密时按目标窗口一次预留，消除每 16 KiB 记录倍增重分配。
                                if plain.len() > 2048 {
                                    let want = plain
                                        .len()
                                        .min(target.saturating_sub(self.tx_len))
                                        .saturating_add(256)
                                        .min(room);
                                    let want_end = self.tx_len.saturating_add(want);
                                    if tx_buf.capacity() < want_end {
                                        tx_buf
                                            .try_reserve(want_end.saturating_sub(tx_buf.len()))?;
                                    }
                                }
                                // 单条 TLS 明文记录上限 16 KiB。
                                let chunk_len = plain.len().min(16 * 1024);
                                let chunk = plain.get(..chunk_len).unwrap_or_default();
                                let Some((consumed, written)) =
                                    encrypt_chunk_into(&mut wt, chunk, tx_buf, self.tx_len, room)?
                                else {
                                    should_break = true;
                                    break;
                                };
                                self.tx_len = self.tx_len.saturating_add(written);
                                tx.advance_in_flight(consumed);
                                encrypted_any = true;
                                #[cfg(feature = "diagnostics")]
                                crate::diagnostics::tls_written(consumed);
                            }
                        }
                        ConnectionState::ReadTraffic(mut traffic) => {
                            while let Some(rec_res) = traffic.next_record() {
                                let rec = rec_res.map_err(|err| {
                                    Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                                })?;
                                if !rec.payload.is_empty() {
                                    self.pending_plain.try_reserve(rec.payload.len())?;
                                    self.pending_plain.extend_from_slice(rec.payload);
                                    #[cfg(feature = "diagnostics")]
                                    crate::diagnostics::tls_received(rec.payload.len());
                                }
                            }
                            self.tls_may_have_rx = false;
                        }
                        ConnectionState::EncodeTlsData(mut enc) => {
                            let written =
                                encode_handshake_into(&mut enc, tx_buf, self.tx_len, room)?;
                            self.tx_len = self.tx_len.saturating_add(written);
                            self.pending_tx_done = true;
                            encrypted_any = true;
                            should_break = true;
                        }
                        ConnectionState::TransmitTlsData(t) => {
                            if self.tx_len == 0 {
                                t.done();
                                self.pending_tx_done = false;
                            } else {
                                self.pending_tx_done = true;
                                should_break = true;
                            }
                        }
                        ConnectionState::PeerClosed | ConnectionState::Closed => {
                            self.peer_closed = true;
                            return Poll::Ready(Err(Error::Io(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "TLS connection closed",
                            ))));
                        }
                        _ => should_break = true,
                    }
                    if should_break {
                        break;
                    }
                }
            }
            if self.has_unsent_cipher() {
                ready!(self.poll_flush_cipher(cx))?;
            }
            if self.pending_tx_done {
                match self.finish_pending_tx_done()? {
                    TxDoneStep::NeedFlush => continue,
                    TxDoneStep::PeerClosed => {
                        if tx.has_unsent() {
                            return Poll::Ready(Err(Error::Io(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "TLS connection closed by peer",
                            ))));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    TxDoneStep::Done => {}
                }
            }
            if !encrypted_any || !tx.has_sendable(promote_ready) {
                return Poll::Ready(Ok(()));
            }
        }
    }

    fn poll_recv_into(
        &mut self,
        cx: &mut Context<'_>,
        rx: &mut RxBuffer,
    ) -> Poll<Result<usize, Error>> {
        if !self.pending_plain.is_empty() {
            let n = self.pending_plain.len();
            rx.append_slice(&self.pending_plain)?;
            self.pending_plain.zeroize();
            return Poll::Ready(Ok(n));
        }
        loop {
            if self.peer_closed {
                return Poll::Ready(Ok(0));
            }
            // 若存在挂起的 TLS 控制记录确认（如服务端 KeyUpdate 回复），以非阻塞方式推进发送与 TransmitTlsData::done()；
            // 普通应用数据发送在途（tx_cipher == None）时绝不阻塞接收侧武装 Recv，
            // 使完成式驱动可在单次 io_uring_enter 中同时提交 Send + Recv 并消除全双工写满死锁。
            while self.pending_tx_done {
                if self.has_in_flight_or_unsent_cipher() {
                    match self.poll_flush_cipher(cx)? {
                        Poll::Ready(()) => {}
                        Poll::Pending => break,
                    }
                }
                match self.finish_pending_tx_done()? {
                    TxDoneStep::NeedFlush => {}
                    TxDoneStep::PeerClosed | TxDoneStep::Done => break,
                }
            }
            if !self.pending_plain.is_empty() {
                let n = self.pending_plain.len();
                rx.append_slice(&self.pending_plain)?;
                self.pending_plain.zeroize();
                return Poll::Ready(Ok(n));
            }
            if self.peer_closed {
                return Poll::Ready(Ok(0));
            }
            // 密文缓冲尚未凑齐一条完整 TLS 记录且无残余内部明文时循环直读密文，
            // 跳过空缓冲与跨 MTU 分片半记录时的冗余 rustls 状态机步进。
            while self.next_complete_rx_record_len().is_none() && !self.tls_may_have_rx {
                let read = ready!(self.poll_read_more_cipher(cx))?;
                if read == 0 {
                    self.peer_closed = true;
                    return Poll::Ready(Ok(0));
                }
            }
            match self.step_tls_state(cx, rx)? {
                StepOutcome::Ready(n) if n > 0 => return Poll::Ready(Ok(n)),
                StepOutcome::NeedFlushCipher(n) => {
                    // 纯接收期间遇到服务端 KeyUpdate 时立刻尝试刷出加密回复并完成 TransmitTlsData::done()；
                    // 若写侧挂起且尚未解码出明文，继续武装密文接收以防全双工写满死锁。
                    let mut tx_still_pending = false;
                    loop {
                        match self.poll_flush_cipher(cx)? {
                            Poll::Pending => {
                                tx_still_pending = true;
                                break;
                            }
                            Poll::Ready(()) => {
                                if !self.pending_tx_done {
                                    break;
                                }
                                match self.finish_pending_tx_done()? {
                                    TxDoneStep::NeedFlush => {}
                                    TxDoneStep::PeerClosed | TxDoneStep::Done => break,
                                }
                            }
                        }
                    }
                    let mut delivered = n;
                    if !self.pending_plain.is_empty() {
                        let extra = self.pending_plain.len();
                        rx.append_slice(&self.pending_plain)?;
                        self.pending_plain.zeroize();
                        delivered = delivered.saturating_add(extra);
                    }
                    if delivered > 0 {
                        return Poll::Ready(Ok(delivered));
                    }
                    if self.peer_closed {
                        return Poll::Ready(Ok(0));
                    }
                    if tx_still_pending {
                        if self.next_complete_rx_record_len().is_some() {
                            return Poll::Pending;
                        }
                        let read = ready!(self.poll_read_more_cipher(cx))?;
                        if read == 0 {
                            self.peer_closed = true;
                            return Poll::Ready(Ok(0));
                        }
                    }
                }
                StepOutcome::PeerClosed(n) => {
                    return Poll::Ready(Ok(n));
                }
                StepOutcome::Ready(_) | StepOutcome::CanWrite | StepOutcome::NeedReadCipher => {
                    let read = ready!(self.poll_read_more_cipher(cx))?;
                    if read == 0 {
                        self.peer_closed = true;
                        return Poll::Ready(Ok(0));
                    }
                }
            }
        }
    }

    #[cold]
    fn cancel_in_flight(&mut self) {
        self.io.cancel_raw();
        self.cancelled = true;
        self.tx_offset = 0;
        self.tx_len = 0;
        self.pending_tx_done = false;
        self.pending_ctrl_tx.clear();
        if self.tx_cipher.is_none() {
            self.tx_cipher = Some(Vec::new());
        }
        if self.rx_cipher.is_none() {
            self.rx_cipher = Some(Vec::new());
            self.rx_start = 0;
            self.rx_end = 0;
        }
    }

    fn trim_driver(&mut self) {
        if self.rx_start == self.rx_end
            && let Some(buf) = self.rx_cipher.as_mut()
        {
            self.rx_start = 0;
            self.rx_end = 0;
            if buf.capacity() > self.rx_window.saturating_mul(2) {
                buf.truncate(self.rx_window);
                buf.shrink_to(self.rx_window);
            }
        }
        if self.pending_plain.is_empty() && self.pending_plain.capacity() > 4096 {
            self.pending_plain = Zeroizing::new(Vec::new());
        }
        if self.pending_ctrl_tx.is_empty() && self.pending_ctrl_tx.capacity() > 4096 {
            self.pending_ctrl_tx = Vec::new();
        }
        let target = self
            .tx_limit
            .map_or(DEFAULT_CIPHER_TX_LIMIT, NonZeroUsize::get);
        if !self.has_unsent_cipher()
            && let Some(buf) = self.tx_cipher.as_mut()
            && buf.capacity() > target.saturating_mul(2)
        {
            self.tx_offset = 0;
            self.tx_len = 0;
            buf.truncate(target);
            buf.shrink_to(target);
        }
    }

    fn tls_info(&self) -> Option<&TlsInfo> {
        Some(&self.info)
    }

    fn tls_channel_binding(&self) -> Option<ChannelBindingDigest> {
        self.compute_channel_binding()
    }

    #[inline]
    fn prefers_record_coalescing(&self) -> bool {
        true
    }

    #[inline]
    fn finish_startup(&mut self) {
        self.startup_zeroize = false;
    }

    async fn close_driver(mut self) -> Result<(), Error> {
        let notify =
            if self.cancelled || self.has_in_flight_or_unsent_cipher() || self.pending_tx_done {
                self.io.cancel_raw();
                Ok(())
            } else {
                self.send_close_notify().await
            };
        crate::transport::finish_close(notify, self.io.close_raw().await)
    }
}

#[cfg(all(test, feature = "tls"))]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use std::{cell::Cell, pin::pin, rc::Rc, sync::Arc, task::Waker};

    use rustls::pki_types::ServerName;

    use super::*;

    #[derive(Debug, Default)]
    struct MockRawStream {
        write_calls: usize,
        read_calls: usize,
        last_read_start: usize,
        last_read_end: usize,
        cancelled: bool,
        closed: Rc<Cell<bool>>,
        notified: Rc<Cell<bool>>,
        server: Option<rustls::ServerConnection>,
        write_error: Option<io::ErrorKind>,
        close_error: Option<io::ErrorKind>,
    }

    impl RawStreamDriver for MockRawStream {
        fn poll_write_raw_vec(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut Option<Vec<u8>>,
            offset: &mut usize,
            end: usize,
        ) -> Poll<Result<(), Error>> {
            self.write_calls += 1;
            if let Some(kind) = self.write_error {
                return Poll::Ready(Err(Error::Io(kind.into())));
            }
            if let Some(peer) = &mut self.server {
                let mut bytes = buf.as_deref().unwrap().get(*offset..end).unwrap();
                let n = peer.read_tls(&mut bytes)?;
                let state = peer.process_new_packets().map_err(io::Error::other)?;
                self.notified.set(state.peer_has_closed());
                *offset = offset.saturating_add(n);
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }

        fn has_pending_rx(&self) -> bool {
            false
        }

        fn poll_read_raw_vec(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut Option<Vec<u8>>,
            start: usize,
            end: usize,
        ) -> Poll<Result<usize, Error>> {
            self.read_calls += 1;
            self.last_read_start = start;
            self.last_read_end = end;
            if let Some(peer) = &mut self.server {
                let mut dst = buf.as_deref_mut().unwrap().get_mut(start..end).unwrap();
                return Poll::Ready(Ok(peer.write_tls(&mut dst)?));
            }
            Poll::Pending
        }

        fn cancel_raw(&mut self) {
            self.cancelled = true;
        }

        async fn close_raw(self) -> Result<(), Error> {
            self.closed.set(true);
            match self.close_error {
                Some(kind) => Err(Error::Io(kind.into())),
                None => Ok(()),
            }
        }
    }

    #[test]
    #[ignore = "使用 bash scripts/test-postgres.sh --tls-only 生成临时证书"]
    fn established_tls_shutdown_reports_alert_and_socket_errors() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let certs =
            CertificateDer::pem_file_iter(std::env::var("CPG_TLS_SERVER_CERT_PEM").unwrap())
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key =
            PrivateKeyDer::from_pem_file(std::env::var("CPG_TLS_SERVER_KEY_PEM").unwrap()).unwrap();
        let mut server = rustls::ServerConfig::builder_with_provider(
            crate::TlsSecurityPolicy::PostQuantumKem.crypto_provider(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        server.alpn_protocols = vec![POSTGRES_ALPN.to_vec()];
        let server = Arc::new(server);
        let ca = std::fs::read(std::env::var("CPG_TLS_CA_PEM").unwrap()).unwrap();
        let tls = TlsConfig::from_ca_pem(
            &std::env::var("CPG_TLS_SERVER_NAME").unwrap(),
            &ca,
            crate::TlsOptions::direct(),
        )
        .unwrap();
        use io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected, Other, TimedOut};
        let runtime = compio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            for (limit, write, socket) in [
                (None, None, None),
                (None, Some(BrokenPipe), None),
                (None, Some(ConnectionReset), None),
                (None, Some(NotConnected), None),
                (None, Some(TimedOut), None),
                (None, None, Some(Other)),
                (None, Some(TimedOut), Some(Other)),
                (NonZeroUsize::new(1), None, None),
            ] {
                let raw = MockRawStream {
                    server: Some(rustls::ServerConnection::new(server.clone()).unwrap()),
                    ..MockRawStream::default()
                };
                let closed = raw.closed.clone();
                let notified = raw.notified.clone();
                let mut driver = UnbufferedTlsDriver::connect(raw, &tls, 4096).await.unwrap();
                // 在已验证的真实握手之后单独控制关闭报文的预算和底层 I/O 结果。
                driver.tx_limit = limit;
                driver.io.write_error = write;
                driver.io.close_error = socket;
                let result = driver.close_driver().await;
                assert!(closed.get());
                assert_eq!(notified.get(), write.is_none() && limit.is_none());
                match (limit, write, socket) {
                    (Some(_), _, _) => assert!(matches!(result, Err(Error::Limit(_)))),
                    (_, Some(TimedOut), Some(Other)) => {
                        assert!(matches!(result, Err(Error::Cleanup { primary, cleanup })
                        if matches!(*primary, Error::Io(ref e) if e.kind() == TimedOut)
                        && matches!(*cleanup, Error::Io(ref e) if e.kind() == Other)));
                    }
                    (_, Some(TimedOut), None) => {
                        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == TimedOut));
                    }
                    (_, None, Some(Other)) => {
                        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == Other));
                    }
                    _ => assert!(result.is_ok()),
                }
            }
        });
    }

    fn make_test_driver(rx_window: usize) -> UnbufferedTlsDriver<MockRawStream> {
        let provider = crate::TlsSecurityPolicy::PostQuantumKem.crypto_provider();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from("localhost").unwrap().to_owned();
        let tls = UnbufferedClientConnection::new(client_cfg, server_name).unwrap();
        UnbufferedTlsDriver {
            io: MockRawStream::default(),
            tls: Box::new(tls),
            rx_cipher: Some(vec![0_u8; rx_window]),
            rx_start: 0,
            rx_end: 0,
            rx_window,
            rx_read_window: rx_window,
            pending_plain: Zeroizing::new(Vec::new()),
            pending_ctrl_tx: Vec::new(),
            tx_cipher: Some(Vec::new()),
            tx_offset: 0,
            tx_len: 0,
            tx_limit: None,
            pending_tx_done: false,
            handshake_done: false,
            startup_zeroize: true,
            tls_may_have_rx: false,
            peer_closed: false,
            cancelled: false,
            info: TlsInfo {
                negotiation: TlsNegotiation::Direct,
                cipher_suite: rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                key_exchange_group: NamedGroup::MLKEM1024,
                channel_binding_available: false,
            },
            leaf_cert_digest: None,
        }
    }

    #[test]
    fn strict_budget_rejects_unsendable_handshake_without_a_write() {
        let mut drv = make_test_driver(4096);
        drv.tx_limit = Some(NonZeroUsize::MIN);
        {
            let mut handshake = pin!(drv.complete_handshake(TlsNegotiation::Direct));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                handshake.as_mut().poll(&mut cx),
                Poll::Ready(Err(Error::Limit(_)))
            ));
        }
        assert_eq!(drv.io.write_calls, 0);
        assert_eq!(drv.tx_len, 0);
    }

    #[test]
    fn pending_write_and_control_records_share_the_explicit_budget() {
        let mut cx = Context::from_waker(Waker::noop());
        let mut rx = RxBuffer::new(4096, 64 * 1024, false).unwrap();
        let mut fits = make_test_driver(4096);
        fits.tx_limit = NonZeroUsize::new(4096);
        fits.tx_cipher = None;
        fits.tx_len = 256;
        fits.tx_offset = 64;
        // 用 rustls 的真实 EncodeTlsData 输出检验在途写与并行控制队列的合并记账。
        assert!(matches!(
            fits.step_tls_state(&mut cx, &mut rx),
            Ok(StepOutcome::NeedFlushCipher(0))
        ));
        assert!(fits.io.write_calls > 0);
        assert!(!fits.pending_ctrl_tx.is_empty());
        assert_eq!(fits.cipher_room() + fits.pending_ctrl_tx.len() + 192, 4096);

        let mut full = make_test_driver(4096);
        full.tx_limit = NonZeroUsize::new(256);
        full.tx_cipher = None;
        full.tx_len = 256;
        full.tls_may_have_rx = true;
        let mut tr = crate::transport::Transport::new(
            full,
            crate::WireLimits::standard(),
            crate::SendPolicy::BeforeBufferedRead,
            false,
            None,
        )
        .unwrap();
        {
            let mut receive = pin!(tr.next_frame());
            assert!(matches!(
                receive.as_mut().poll(&mut cx),
                Poll::Ready(Err(Error::Limit(_)))
            ));
        }
        // 污染后的传输不能再交付帧或复用该控制状态。
        assert!(tr.is_broken());
        assert!(tr.driver.io.cancelled);
        assert!(tr.driver.pending_ctrl_tx.is_empty());
    }

    #[test]
    fn poll_recv_into_does_not_block_behind_in_flight_app_send_and_header_compacts() {
        let mut drv = make_test_driver(16 * 1024);
        // 1. 模拟应用密文在途（tx_cipher == None 且 pending_tx_done == false），
        // poll_recv_into 绝不能阻塞在 poll_flush_cipher，必须立刻武装底层读。
        drv.tx_cipher = None;
        drv.tx_len = 256;
        let mut rx = RxBuffer::new(16 * 1024, 64 * 1024, false).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            drv.poll_recv_into(&mut cx, &mut rx),
            Poll::Pending
        ));
        assert_eq!(
            drv.io.read_calls, 1,
            "应用发送在途期间必须允许直接武装 Recv"
        );
        assert_eq!(
            drv.io.write_calls, 0,
            "普通应用发送在途不应被 poll_recv_into 阻塞抢占"
        );

        // 2. 密文接收缓冲中存在已消费前缀（rx_start=8192）且头部声明 16384 字节大记录时，
        // 即使尾部余量 >= TLS_RX_MIN_WINDOW，也必须立即紧凑搬移并一次申请足以装下完整记录的读窗。
        if let Some(buf) = drv.rx_cipher.as_mut()
            && let Some(hdr) = buf.get_mut(8192..8197)
        {
            hdr.copy_from_slice(&[0x17, 0x03, 0x03, 0x40, 0x00]);
        }
        drv.rx_start = 8192;
        drv.rx_end = 8197;
        assert!(matches!(drv.poll_read_cipher(&mut cx), Poll::Pending));
        assert_eq!(
            drv.io.last_read_start, 5,
            "大 TLS 记录前应先紧凑搬移到起始位置"
        );
        assert!(
            drv.io.last_read_end >= 16389,
            "单次读窗末端 {} 必须覆盖完整 TLS 记录 (16389 B)",
            drv.io.last_read_end
        );

        // 3. trim_driver 在空闲态应收缩膨胀后的内部密文与挂起缓冲。
        drv.rx_start = 0;
        drv.rx_end = 0;
        drv.rx_cipher = Some(vec![0_u8; 256 * 1024]);
        drv.tx_cipher = Some(vec![0_u8; 256 * 1024]);
        drv.tx_offset = 0;
        drv.tx_len = 0;
        drv.pending_plain = Zeroizing::new(Vec::with_capacity(16 * 1024));
        drv.pending_ctrl_tx = Vec::with_capacity(16 * 1024);
        drv.trim_driver();
        assert!(drv.rx_cipher.as_ref().unwrap().capacity() <= 32 * 1024);
        assert!(drv.tx_cipher.as_ref().unwrap().capacity() <= DEFAULT_CIPHER_TX_LIMIT * 2);
        assert_eq!(drv.pending_plain.capacity(), 0);
        assert_eq!(drv.pending_ctrl_tx.capacity(), 0);

        // 4. cancel_in_flight() 置位 cancelled 后，close_driver 绝不再尝试写出 close_notify。
        drv.pending_ctrl_tx.extend_from_slice(b"ctrl");
        drv.cancel_in_flight();
        assert!(drv.cancelled);
        assert!(drv.pending_ctrl_tx.is_empty());
        assert!(drv.io.cancelled);
        let mut close_fut = pin!(drv.close_driver());
        assert!(matches!(
            close_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn rx_read_window_promotes_after_handshake_on_split_record() {
        let full_window = 32 * 1024;
        let split_offset = TLS_RX_INITIAL_WINDOW - 1500;
        let mut drv = make_test_driver(full_window);
        drv.rx_cipher = Some(vec![0_u8; TLS_RX_INITIAL_WINDOW]);
        drv.rx_read_window = TLS_RX_INITIAL_WINDOW;
        let mut cx = Context::from_waker(Waker::noop());

        // 握手未完成时，即使遇到跨记录尾部余量不足也不提前扩窗，保持握手读窗精简。
        if let Some(buf) = drv.rx_cipher.as_mut()
            && let Some(hdr) = buf.get_mut(split_offset..split_offset + 5)
        {
            hdr.copy_from_slice(&[0x17, 0x03, 0x03, 0x08, 0x00]);
        }
        drv.rx_start = split_offset;
        drv.rx_end = split_offset + 5;
        assert!(matches!(drv.poll_read_cipher(&mut cx), Poll::Pending));
        assert_eq!(drv.rx_read_window, TLS_RX_INITIAL_WINDOW);

        // 握手完成后，遇到尾部余量不足立即解锁完整 rx_window，避免在初窗边界反复 memmove。
        drv.handshake_done = true;
        drv.rx_read_window = TLS_RX_INITIAL_WINDOW;
        if let Some(buf) = drv.rx_cipher.as_mut()
            && let Some(hdr) = buf.get_mut(split_offset..split_offset + 5)
        {
            hdr.copy_from_slice(&[0x17, 0x03, 0x03, 0x08, 0x00]);
        }
        drv.rx_start = split_offset;
        drv.rx_end = split_offset + 5;
        assert!(matches!(drv.poll_read_cipher(&mut cx), Poll::Pending));
        assert_eq!(drv.rx_read_window, full_window);
        assert_eq!(
            drv.io.last_read_start,
            split_offset + 5,
            "扩窗后直接原地续读，无需搬移未消费密文"
        );
        assert_eq!(drv.io.last_read_end, full_window);
    }

    #[test]
    fn handshake_client_hello_fits_initial_tx_window_without_realloc() {
        let mut drv = make_test_driver(TLS_RX_INITIAL_WINDOW);
        let mut out = Vec::new();
        out.try_reserve_exact(TLS_TX_INITIAL_WINDOW).unwrap();
        let UnbufferedStatus { state, .. } = drv.tls.process_tls_records(&mut []);
        let mut enc = match state.unwrap() {
            ConnectionState::EncodeTlsData(enc) => Some(enc),
            _ => None,
        }
        .unwrap();
        let written = encode_handshake_into(&mut enc, &mut out, 0, usize::MAX).unwrap();
        assert!(written > 0 && written <= TLS_TX_INITIAL_WINDOW);
        assert_eq!(
            out.capacity(),
            TLS_TX_INITIAL_WINDOW,
            "纯后量子 MLKEM1024 ClientHello 编码必须复用 2 KiB 初窗且零扩容"
        );
    }

    #[test]
    fn startup_zeroize_scrubs_discarded_decrypted_records_until_finished() {
        let mut drv = make_test_driver(64);
        drv.rx_cipher.as_mut().unwrap().fill(0x5A);
        drv.rx_start = 4;
        drv.rx_end = 20;
        drv.discard_rx_cipher(12);
        assert_eq!(drv.rx_start, 16);
        assert_eq!(
            drv.rx_cipher.as_ref().unwrap().get(4..16),
            Some([0_u8; 12].as_slice())
        );
        assert_eq!(
            drv.rx_cipher.as_ref().unwrap().get(16..20),
            Some([0x5A_u8; 4].as_slice())
        );

        drv.finish_startup();
        drv.discard_rx_cipher(4);
        assert_eq!((drv.rx_start, drv.rx_end), (0, 0));
        assert_eq!(
            drv.rx_cipher.as_ref().unwrap().get(16..20),
            Some([0x5A_u8; 4].as_slice())
        );
    }
}
