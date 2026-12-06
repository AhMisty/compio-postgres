//! 基于 `rustls::client::UnbufferedClientConnection` 的跨平台无缓冲 TLS 驱动。
//!
//! 设计特点：
//! - 通过内部 [`RawStreamDriver`] 契约统一驱动跨平台完成式底层流（Linux `io_uring` / Windows IOCP / macOS polling），保持全平台行为与架构对称。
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
        ByteDriver, DrainAction, RawStreamDriver,
        completion::{
            CompletionDriver, DirectDrainOutcome, advance_direct_tail, drain_direct_slice,
            partition_multi_chunk, spill_direct_tail,
        },
        rx_buffer::RxBuffer,
        tls::{
            CertificateDigest, ChannelBindingDigest, NamedGroup, POSTGRES_ALPN, TlsConfig, TlsInfo,
            TlsNegotiation, certificate_digest,
        },
        tx_ring::TxRing,
    },
    wire::{Frame, encode_ssl_request},
};

/// 单条 TLS 1.3 应用记录最大明文字节数（RFC 8446 §5.1）。
const MAX_TLS_PLAINTEXT: usize = 16 * 1024;
/// 单条 TLS 1.3 应用记录最小封装与 AEAD 认证标签开销（5 字节记录头 + 1 字节内部类型 + 16 字节标签）。
const MIN_TLS13_RECORD_OVERHEAD: usize = 22;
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

/// 建连期敏感缓冲容器：当建连/认证中途因取消（`Future` 丢弃）或展开退出而尚未调用 `finish_startup` 时，
/// `Drop` 自动清零已缓冲的密文/原地解密握手载荷与挂起控制记录；稳态 `startup_zeroize == false` 时析构零额外清零开销。
struct CipherBuffers {
    rx_cipher: Option<Vec<u8>>,
    pending_ctrl_tx: Vec<u8>,
    tx_cipher: Option<Vec<u8>>,
    tx_gather: Vec<u8>,
    startup_zeroize: bool,
}

impl Drop for CipherBuffers {
    fn drop(&mut self) {
        if self.startup_zeroize {
            self.pending_ctrl_tx.zeroize();
            self.tx_gather.zeroize();
            if let Some(buf) = self.tx_cipher.as_mut() {
                buf.zeroize();
            }
            if let Some(buf) = self.rx_cipher.as_mut() {
                buf.zeroize();
            }
        }
    }
}

#[derive(Clone, Copy)]
enum DirectPlainBacking {
    RxCipher,
    DirectRaw { deferred_advance: usize },
}

/// TLS 1.3 应用记录原地解密后的零拷贝明文帧跨度（直接借用 `rx_cipher` 或内核 `direct_raw_rx`，免除 `16 KiB` 记录向 `RxBuffer` 二次拷贝）。
#[derive(Clone, Copy)]
struct DirectPlainSpan {
    backing: DirectPlainBacking,
    pos: usize,
    frame_end: usize,
    end: usize,
    frame_tag: u8,
    max_frame_len: usize,
}

/// 跨平台统一无缓冲 TLS 字节驱动。
pub struct UnbufferedTlsDriver<R: RawStreamDriver = CompletionDriver<TcpStream>> {
    io: R,
    /// 建连期一次性装箱，避免 ~8 KiB 的 `rustls::UnbufferedClientConnection` 内联撑大 `Connection` 与异步状态机栈帧。
    tls: Box<UnbufferedClientConnection>,
    bufs: CipherBuffers,
    rx_start: usize,
    rx_end: usize,
    rx_read_window: usize,
    rx_window: usize,
    direct_plain: Option<DirectPlainSpan>,
    pending_plain: Zeroizing<Vec<u8>>,
    tx_offset: usize,
    tx_len: usize,
    tx_limit: Option<NonZeroUsize>,
    pending_tx_done: bool,
    tls_may_have_rx: bool,
    /// `rustls` 的 `HandshakeDeframer` 在 `rx_cipher[rx_start..rx_start + in_place_hs_len]` 内持有的原地解密握手前缀字节数（对应 `outer_discard`）；
    /// 非零期间每次步进 `process_tls_records` 均须传入 `rx_cipher[rx_start..rx_end]`，禁止传入空切片。
    in_place_hs_len: usize,
    handshake_done: bool,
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
    #[cfg(all(test, feature = "tls"))]
    pub(crate) async fn connect(
        io: R,
        tls_config: &TlsConfig,
        receive_capacity: usize,
    ) -> Result<Self, Error> {
        Self::connect_with_initial(io, tls_config, receive_capacity, None)
            .await
            .map(|(driver, _)| driver)
    }

    /// 在已建立的底层字节流驱动上完成 `SSLRequest`（可选）与 TLS 1.3 握手，
    /// 并在发送预算可容纳时将 `ClientFinished` 与首条应用层明文（如 PostgreSQL `StartupMessage`）合并为单次底层写提交。
    pub(crate) async fn connect_with_initial(
        io: R,
        tls_config: &TlsConfig,
        receive_capacity: usize,
        initial_plain: Option<&[u8]>,
    ) -> Result<(Self, bool), Error> {
        Self::connect_with_initial_mode(io, tls_config, receive_capacity, initial_plain, false)
            .await
    }

    /// 按显式多发射接收偏好在底层字节流驱动上完成 `SSLRequest`（可选）与 TLS 1.3 握手。
    pub(crate) async fn connect_with_initial_mode(
        mut io: R,
        tls_config: &TlsConfig,
        receive_capacity: usize,
        initial_plain: Option<&[u8]>,
        prefer_multishot: bool,
    ) -> Result<(Self, bool), Error> {
        tls_config.options.validate()?;
        let tx_limit = tls_config.options.send_buffer_limit;
        let rx_window = receive_capacity
            .saturating_add(receive_capacity.div_ceil(16 * 1024).saturating_mul(64))
            .max(TLS_RECORD_OVERHEAD_CAP);
        let rx_read_window = TLS_RX_INITIAL_WINDOW.min(rx_window);
        let tx_initial = tx_limit.map_or(TLS_TX_INITIAL_WINDOW, |n| {
            n.get().min(TLS_TX_INITIAL_WINDOW)
        });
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
            if tx_cipher.capacity() == 0 {
                tx_cipher.try_reserve_exact(1)?;
            }
            tx_cipher.resize(1, 0);
            let mut resp_opt = Some(tx_cipher);
            let read = poll_fn(|cx| io.poll_read_raw_vec(cx, &mut resp_opt, 0, 1))
                .await
                .map_err(map_handshake_err)?;
            tx_cipher = resp_opt.unwrap_or_default();
            if read == 0 {
                return Err(Error::Authentication(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed connection during SSLRequest",
                )));
            }
            let accepted = tx_cipher.first().copied();
            tx_cipher.clear();
            match accepted {
                Some(b'S') => {}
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
        io.enable_multishot_if_requested(prefer_multishot);
        let mut rx_cipher = Vec::new();
        if !io.is_direct_raw_rx_active() {
            rx_cipher.try_reserve_exact(rx_read_window)?;
        }

        let tls = UnbufferedClientConnection::new(
            std::sync::Arc::clone(&tls_config.config),
            tls_config.server_name.clone(),
        )
        .map_err(|err| Error::Authentication(io::Error::new(io::ErrorKind::InvalidInput, err)))?;

        let mut driver = Self {
            io,
            tls: Box::new(tls),
            bufs: CipherBuffers {
                rx_cipher: Some(rx_cipher),
                pending_ctrl_tx: Vec::new(),
                tx_cipher: Some(tx_cipher),
                tx_gather: Vec::new(),
                startup_zeroize: true,
            },
            rx_start: 0,
            rx_end: 0,
            rx_read_window,
            rx_window,
            direct_plain: None,
            pending_plain: Zeroizing::new(Vec::new()),
            tx_offset: 0,
            tx_len: 0,
            tx_limit,
            pending_tx_done: false,
            tls_may_have_rx: true,
            in_place_hs_len: 0,
            handshake_done: false,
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

        let initial_sent = driver
            .complete_handshake_with(tls_config.options.negotiation, initial_plain)
            .await?;
        driver.io.set_optimistic_raw_rx(false);
        Ok((driver, initial_sent))
    }

    #[cfg(all(test, feature = "tls"))]
    async fn complete_handshake(&mut self, negotiation: TlsNegotiation) -> Result<(), Error> {
        let _ = self.complete_handshake_with(negotiation, None).await?;
        Ok(())
    }

    async fn complete_handshake_with(
        &mut self,
        negotiation: TlsNegotiation,
        initial_plain: Option<&[u8]>,
    ) -> Result<bool, Error> {
        let mut initial_sent = false;
        let mut allow_new_outer = false;
        let mut negotiated_info: Option<TlsInfo> = None;
        loop {
            let room = self.cipher_room();
            let mut need_flush = false;
            let mut need_read = false;
            let mut handshake_done = false;
            let mut drained_blocked = false;
            let mut did_encode_ctrl = false;
            let mut server_flight_done = false;

            let used_direct = allow_new_outer
                && self.rx_start == self.rx_end
                && !self.io.direct_raw_rx().is_empty();
            let was_hs_len = if used_direct { 0 } else { self.in_place_hs_len };
            let (total_discard, next_hs_len, step_res) = {
                let has_unsent = self.has_unsent_cipher() || !self.bufs.pending_ctrl_tx.is_empty();
                let only_ccs_unsent = has_unsent
                    && unsent_is_only_tls13_ccs(
                        self.bufs.tx_cipher.as_deref(),
                        self.tx_offset,
                        self.tx_len,
                        &self.bufs.pending_ctrl_tx,
                    );
                let rx_slice: &mut [u8] = if used_direct {
                    self.io.direct_raw_rx_mut().unwrap_or_default()
                } else if was_hs_len > 0 || allow_new_outer {
                    self.bufs
                        .rx_cipher
                        .as_mut()
                        .and_then(|b| b.get_mut(self.rx_start..self.rx_end))
                        .unwrap_or_default()
                } else {
                    &mut []
                };
                if rx_slice.len() < was_hs_len {
                    return Err(Error::Broken);
                }
                if let Some(fed_len) = single_record_feed_len(rx_slice, was_hs_len, allow_new_outer)
                {
                    allow_new_outer = false;
                    let feed_slice = rx_slice.get_mut(..fed_len).unwrap_or_default();
                    let UnbufferedStatus { discard, state } =
                        self.tls.process_tls_records(feed_slice);
                    let state_ok_non_closed = matches!(
                        state,
                        Ok(ConnectionState::WriteTraffic(_)
                            | ConnectionState::BlockedHandshake
                            | ConnectionState::TransmitTlsData(_)
                            | ConnectionState::EncodeTlsData(_)
                            | ConnectionState::ReadTraffic(_))
                    );
                    let mut extra_discard = 0_usize;
                    let step_res: Result<(), Error> = match state {
                        Err(err) => Err(Error::Authentication(io::Error::new(
                            io::ErrorKind::InvalidData,
                            err,
                        ))),
                        Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                            did_encode_ctrl = true;
                            match encode_ctrl_into(
                                &mut enc,
                                &mut self.bufs.tx_cipher,
                                &mut self.tx_len,
                                &mut self.bufs.pending_ctrl_tx,
                                &mut self.pending_tx_done,
                                room,
                            ) {
                                Ok(()) => Ok(()),
                                Err(Error::Limit(_))
                                    if !used_direct
                                        && (self.tx_offset < self.tx_len
                                            || !self.bufs.pending_ctrl_tx.is_empty()) =>
                                {
                                    // 发送预算紧致（如多条 mTLS 客户端证书与签名记录）时先刷空已积攒密文，再对同一 enc 重试编码。
                                    let flush_res = poll_fn(|cx| {
                                        poll_flush_cipher_parts(
                                            &mut self.io,
                                            &mut self.bufs.tx_cipher,
                                            &mut self.bufs.pending_ctrl_tx,
                                            self.bufs.startup_zeroize,
                                            &mut self.tx_offset,
                                            &mut self.tx_len,
                                            cx,
                                        )
                                    })
                                    .await
                                    .map_err(map_handshake_err);
                                    match flush_res {
                                        Ok(()) => {
                                            let retry_room = cipher_room_parts(
                                                self.tx_limit,
                                                self.tx_offset,
                                                self.tx_len,
                                                self.bufs.pending_ctrl_tx.len(),
                                            );
                                            encode_ctrl_into(
                                                &mut enc,
                                                &mut self.bufs.tx_cipher,
                                                &mut self.tx_len,
                                                &mut self.bufs.pending_ctrl_tx,
                                                &mut self.pending_tx_done,
                                                retry_room,
                                            )
                                        }
                                        Err(err) => Err(err),
                                    }
                                }
                                Err(err) => Err(err),
                            }
                        }
                        Ok(ConnectionState::TransmitTlsData(mut tx)) => {
                            let ready_for_app_data = tx.may_encrypt_app_data().is_some();
                            if ready_for_app_data {
                                server_flight_done = true;
                            }
                            let can_coalesce_initial = ready_for_app_data
                                && initial_plain.is_some_and(|plain| {
                                    !plain.is_empty()
                                        && plain.len() <= MAX_TLS_PLAINTEXT
                                        && self.bufs.pending_ctrl_tx.is_empty()
                                        && plain.len().saturating_add(MIN_TLS13_RECORD_OVERHEAD)
                                            <= room
                                });
                            // 若待发区仅有 6 字节 TLS 1.3 中间盒兼容 `ChangeCipherSpec`（对端按 RFC 8446 §5 静默丢弃、绝不阻塞等待），
                            // 直接 `tx.done()` 继续推进后续握手记录，使其与 `HelloRetryRequest` 的第二条 `ClientHello` 或收尾
                            // `ClientFinished`（及首条 `StartupMessage`）合并为单次底层写提交，省去一次多余系统调用并防止在直连 ALPN 校验前写出。
                            if has_unsent && !only_ccs_unsent && !can_coalesce_initial {
                                self.pending_tx_done = true;
                                need_flush = true;
                            } else {
                                tx.done();
                                self.pending_tx_done = false;
                            }
                            Ok(())
                        }
                        Ok(ConnectionState::BlockedHandshake) => {
                            if has_unsent && !only_ccs_unsent {
                                need_flush = true;
                            } else {
                                drained_blocked = true;
                            }
                            Ok(())
                        }
                        Ok(ConnectionState::WriteTraffic(_wt)) => {
                            self.tls_may_have_rx = false;
                            handshake_done = true;
                            Ok(())
                        }
                        Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                            let mut batch_rx_plain = 0_usize;
                            let mut rt_err: Option<Error> = None;
                            while let Some(rec_res) = traffic.next_record() {
                                match rec_res {
                                    Ok(rec) => {
                                        extra_discard = extra_discard.saturating_add(rec.discard);
                                        if !rec.payload.is_empty() {
                                            if let Err(err) =
                                                self.pending_plain.try_reserve(rec.payload.len())
                                            {
                                                rt_err = Some(err.into());
                                                break;
                                            }
                                            self.pending_plain.extend_from_slice(rec.payload);
                                            batch_rx_plain =
                                                batch_rx_plain.saturating_add(rec.payload.len());
                                        }
                                    }
                                    Err(err) => {
                                        rt_err = Some(Error::Authentication(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            err,
                                        )));
                                        break;
                                    }
                                }
                            }
                            #[cfg(feature = "diagnostics")]
                            if batch_rx_plain > 0 {
                                crate::diagnostics::tls_received(batch_rx_plain);
                            }
                            #[cfg(not(feature = "diagnostics"))]
                            let _ = batch_rx_plain;
                            if let Some(err) = rt_err {
                                Err(err)
                            } else {
                                self.tls_may_have_rx = false;
                                handshake_done = true;
                                Ok(())
                            }
                        }
                        Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                            Err(Error::Authentication(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "TLS peer closed during handshake",
                            )))
                        }
                        Ok(_) => Err(Error::Authentication(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected TLS connection state during handshake",
                        ))),
                    };
                    let total = discard.saturating_add(extra_discard);
                    let next_hs = if state_ok_non_closed && step_res.is_ok() {
                        fed_len.saturating_sub(total)
                    } else {
                        0
                    };
                    (total, next_hs, step_res)
                } else {
                    allow_new_outer = false;
                    if has_unsent && !only_ccs_unsent {
                        need_flush = true;
                    } else {
                        need_read = true;
                    }
                    (0, was_hs_len, Ok(()))
                }
            };
            self.discard_rx_input(used_direct, total_discard);
            if next_hs_len > 0 && used_direct {
                self.spill_direct_to_rx_cipher_with_hs(next_hs_len)?;
            } else {
                self.in_place_hs_len = next_hs_len;
            }
            step_res?;
            if drained_blocked {
                if self.next_complete_rx_record_len().is_some() {
                    allow_new_outer = true;
                } else {
                    need_read = true;
                }
            }
            // 一旦服务端 ServerFinished 处理完毕（客户端开始编码收尾飞包且对端证书已就位、TransmitTlsData 允许加密应用数据
            // 或 is_handshaking() 变为 false），在向网络刷出任何客户端收尾记录（含非合包路径的 mTLS 客户端证书链、
            // CertificateVerify 与 ClientFinished）之前，先严格校验版本、套件、组与直连 ALPN。
            if (server_flight_done
                || !self.tls.is_handshaking()
                || (did_encode_ctrl && self.tls.peer_certificates().is_some()))
                && negotiated_info.is_none()
            {
                negotiated_info = Some(self.validate_negotiated_parameters(negotiation)?);
            }

            if handshake_done {
                let negotiated_info = match negotiated_info {
                    Some(info) => info,
                    None => self.validate_negotiated_parameters(negotiation)?,
                };
                let avail_room = self.cipher_room();
                if let Some(plain) = initial_plain
                    && !plain.is_empty()
                    && plain.len() <= MAX_TLS_PLAINTEXT
                    && self.bufs.pending_ctrl_tx.is_empty()
                    && plain.len().saturating_add(MIN_TLS13_RECORD_OVERHEAD) <= avail_room
                {
                    let mut written_initial = None;
                    let mut initial_discard;
                    {
                        let (d1, state) = step_records_preserving_hs(
                            &mut self.tls,
                            &mut self.bufs.rx_cipher,
                            self.rx_start,
                            self.rx_end,
                            &mut self.in_place_hs_len,
                        );
                        initial_discard = d1;
                        let state = state.map_err(|err| {
                            Error::Authentication(io::Error::new(io::ErrorKind::InvalidData, err))
                        })?;
                        match state {
                            ConnectionState::WriteTraffic(mut wt) => {
                                let pre_encrypt_len = self.tx_len;
                                let buf = self.bufs.tx_cipher.get_or_insert_with(Vec::new);
                                written_initial = encrypt_whole_record_into(
                                    &mut wt,
                                    plain,
                                    buf,
                                    pre_encrypt_len,
                                    avail_room,
                                )
                                .map_err(map_handshake_err)?
                                .map(|w| (pre_encrypt_len, w));
                            }
                            ConnectionState::EncodeTlsData(mut enc) => {
                                if let Err(err) = encode_ctrl_into(
                                    &mut enc,
                                    &mut self.bufs.tx_cipher,
                                    &mut self.tx_len,
                                    &mut self.bufs.pending_ctrl_tx,
                                    &mut self.pending_tx_done,
                                    avail_room,
                                ) {
                                    if matches!(err, Error::Limit(_))
                                        && (self.tx_offset < self.tx_len
                                            || !self.bufs.pending_ctrl_tx.is_empty())
                                    {
                                        poll_fn(|cx| {
                                            poll_flush_cipher_parts(
                                                &mut self.io,
                                                &mut self.bufs.tx_cipher,
                                                &mut self.bufs.pending_ctrl_tx,
                                                self.bufs.startup_zeroize,
                                                &mut self.tx_offset,
                                                &mut self.tx_len,
                                                cx,
                                            )
                                        })
                                        .await
                                        .map_err(map_handshake_err)?;
                                        let retry_room = cipher_room_parts(
                                            self.tx_limit,
                                            self.tx_offset,
                                            self.tx_len,
                                            self.bufs.pending_ctrl_tx.len(),
                                        );
                                        encode_ctrl_into(
                                            &mut enc,
                                            &mut self.bufs.tx_cipher,
                                            &mut self.tx_len,
                                            &mut self.bufs.pending_ctrl_tx,
                                            &mut self.pending_tx_done,
                                            retry_room,
                                        )?;
                                    } else {
                                        return Err(err);
                                    }
                                }
                            }
                            ConnectionState::TransmitTlsData(tx) => {
                                if self.tx_offset >= self.tx_len
                                    && self.bufs.pending_ctrl_tx.is_empty()
                                {
                                    tx.done();
                                    self.pending_tx_done = false;
                                } else {
                                    self.pending_tx_done = true;
                                }
                            }
                            ConnectionState::ReadTraffic(mut traffic) => {
                                let mut extra_discard = 0_usize;
                                let mut batch_rx = 0_usize;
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
                                        batch_rx = batch_rx.saturating_add(rec.payload.len());
                                    }
                                }
                                #[cfg(feature = "diagnostics")]
                                if batch_rx > 0 {
                                    crate::diagnostics::tls_received(batch_rx);
                                }
                                #[cfg(not(feature = "diagnostics"))]
                                let _ = batch_rx;
                                initial_discard = initial_discard.saturating_add(extra_discard);
                                self.in_place_hs_len =
                                    self.in_place_hs_len.saturating_sub(extra_discard);
                            }
                            ConnectionState::PeerClosed | ConnectionState::Closed => {
                                return Err(Error::Authentication(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "TLS peer closed during handshake",
                                )));
                            }
                            _ => {}
                        }
                    }
                    finish_step_rx_discard(
                        &mut self.bufs.rx_cipher,
                        &mut self.rx_start,
                        &mut self.rx_end,
                        &mut self.in_place_hs_len,
                        self.bufs.startup_zeroize,
                        initial_discard,
                    );
                    if let Some((pre_encrypt_len, written)) = written_initial {
                        self.tx_len = pre_encrypt_len.saturating_add(written);
                        let post_discard = {
                            let (mut d2, post_state) = step_records_preserving_hs(
                                &mut self.tls,
                                &mut self.bufs.rx_cipher,
                                self.rx_start,
                                self.rx_end,
                                &mut self.in_place_hs_len,
                            );
                            let post_state = post_state.map_err(|err| {
                                Error::Authentication(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    err,
                                ))
                            })?;
                            match post_state {
                                ConnectionState::EncodeTlsData(enc) => {
                                    let buf = self.bufs.tx_cipher.get_or_insert_with(Vec::new);
                                    prepend_post_encrypt_key_update(
                                        enc,
                                        buf,
                                        pre_encrypt_len,
                                        &mut self.tx_len,
                                        &mut self.pending_tx_done,
                                        self.tx_limit,
                                    )?;
                                }
                                ConnectionState::TransmitTlsData(tx) => {
                                    if self.tx_offset >= self.tx_len
                                        && self.bufs.pending_ctrl_tx.is_empty()
                                    {
                                        tx.done();
                                        self.pending_tx_done = false;
                                    } else {
                                        self.pending_tx_done = true;
                                    }
                                }
                                ConnectionState::ReadTraffic(mut traffic) => {
                                    let mut extra_discard = 0_usize;
                                    let mut batch_rx = 0_usize;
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
                                            batch_rx = batch_rx.saturating_add(rec.payload.len());
                                        }
                                    }
                                    #[cfg(feature = "diagnostics")]
                                    if batch_rx > 0 {
                                        crate::diagnostics::tls_received(batch_rx);
                                    }
                                    #[cfg(not(feature = "diagnostics"))]
                                    let _ = batch_rx;
                                    self.in_place_hs_len =
                                        self.in_place_hs_len.saturating_sub(extra_discard);
                                    d2 = d2.saturating_add(extra_discard);
                                }
                                ConnectionState::PeerClosed | ConnectionState::Closed => {
                                    return Err(Error::Authentication(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "TLS peer closed during handshake",
                                    )));
                                }
                                _ => {}
                            }
                            d2
                        };
                        finish_step_rx_discard(
                            &mut self.bufs.rx_cipher,
                            &mut self.rx_start,
                            &mut self.rx_end,
                            &mut self.in_place_hs_len,
                            self.bufs.startup_zeroize,
                            post_discard,
                        );
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::tls_written(plain.len());
                        initial_sent = true;
                    }
                }
                if self.has_unsent_cipher() || !self.bufs.pending_ctrl_tx.is_empty() {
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
                self.info = negotiated_info;
                self.handshake_done = true;
                break;
            }
            if need_flush {
                poll_fn(|cx| self.poll_flush_cipher(cx))
                    .await
                    .map_err(map_handshake_err)?;
                continue;
            }
            if need_read {
                let n = poll_fn(|cx| self.poll_read_more_cipher(cx))
                    .await
                    .map_err(map_handshake_err)?;
                if n == 0 {
                    return Err(Error::Authentication(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF during TLS handshake",
                    )));
                }
                allow_new_outer = true;
            }
        }

        Ok(initial_sent)
    }

    fn validate_negotiated_parameters(
        &mut self,
        negotiation: TlsNegotiation,
    ) -> Result<TlsInfo, Error> {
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
        // 畸形 DER 或不受支持的 RSA-PSS 参数直接向上传播错误，禁止静默降级通道绑定。
        let mut channel_binding_available = false;
        if let Some(leaf) = self.tls.peer_certificates().and_then(|chain| chain.first())
            && let Some(digest_kind) = certificate_digest(leaf.as_ref())?
        {
            self.leaf_cert_digest = Some(digest_kind);
            channel_binding_available = true;
        }

        Ok(TlsInfo {
            negotiation,
            cipher_suite,
            key_exchange_group,
            channel_binding_available,
        })
    }

    /// 在 PostgreSQL 终止请求已发送或独立取消通道已读到 EOF 后关闭 TLS 写侧，先发送待传输的控制记录。
    async fn send_close_notify(&mut self) -> Result<(), Error> {
        loop {
            let room = self.cipher_room();
            let mut total_discard;
            let step = {
                let (d0, state) = step_records_preserving_hs(
                    &mut self.tls,
                    &mut self.bufs.rx_cipher,
                    self.rx_start,
                    self.rx_end,
                    &mut self.in_place_hs_len,
                );
                total_discard = d0;
                let state = state
                    .map_err(|err| Error::Io(io::Error::new(io::ErrorKind::InvalidData, err)))?;
                let buf = self.bufs.tx_cipher.as_mut().ok_or_else(|| Error::Broken)?;
                match state {
                    ConnectionState::WriteTraffic(mut writer) => {
                        let mut cap = room.min(128);
                        loop {
                            match writer.queue_close_notify(ensure_writable_tail(buf, 0, cap)?) {
                                Ok(n) => break Some((n, true)),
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
                        Some((encode_handshake_into(&mut encoder, buf, 0, room)?, false))
                    }
                    ConnectionState::TransmitTlsData(transmit) => {
                        transmit.done();
                        None
                    }
                    ConnectionState::ReadTraffic(mut traffic) => {
                        let mut extra_discard = 0_usize;
                        while let Some(record) = traffic.next_record() {
                            let rec = record.map_err(|err| {
                                Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                            })?;
                            extra_discard = extra_discard.saturating_add(rec.discard);
                        }
                        total_discard = total_discard.saturating_add(extra_discard);
                        self.in_place_hs_len = self.in_place_hs_len.saturating_sub(extra_discard);
                        None
                    }
                    ConnectionState::PeerClosed => None,
                    ConnectionState::Closed => return Ok(()),
                    _ => {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected TLS state during shutdown",
                        )));
                    }
                }
            };
            self.discard_rx_cipher(total_discard);
            let Some((n, last)) = step else {
                continue;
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
        cipher_room_parts(
            self.tx_limit,
            self.tx_offset,
            self.tx_len,
            self.bufs.pending_ctrl_tx.len(),
        )
    }

    #[inline]
    fn has_unsent_cipher(&self) -> bool {
        self.tx_offset < self.tx_len
    }

    #[inline]
    fn has_in_flight_or_unsent_cipher(&self) -> bool {
        self.bufs.tx_cipher.is_none()
            || self.has_unsent_cipher()
            || !self.bufs.pending_ctrl_tx.is_empty()
    }

    /// 检查给定未消费密文切片头部是否已收齐至少一条完整 TLS 记录并返回其载荷长度。
    #[inline(always)]
    fn slice_next_complete_record_len(unread: &[u8]) -> Option<usize> {
        let hdr = unread.first_chunk::<5>()?;
        let record_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if !matches!(hdr[0], 20..=23) || hdr[1] != 0x03 || record_len >= TLS_RECORD_OVERHEAD_CAP {
            return Some(record_len);
        }
        (unread.len() >= 5_usize.saturating_add(record_len)).then_some(record_len)
    }

    /// 检查尚未进入原地握手重组器的原始密文头部是否已收齐至少一条完整外层 TLS 记录，并返回其载荷长度；
    /// 若载荷声明超过单记录上限仍返回 `Some(record_len)` 以便立即交由 `rustls` 报错，避免半记录空转进入状态机。
    #[inline]
    fn next_complete_rx_record_len(&self) -> Option<usize> {
        let unread = if self.rx_start < self.rx_end {
            let raw_start = self.rx_start.saturating_add(self.in_place_hs_len);
            self.bufs
                .rx_cipher
                .as_ref()
                .and_then(|b| b.get(raw_start..self.rx_end))?
        } else {
            self.io.direct_raw_rx()
        };
        Self::slice_next_complete_record_len(unread)
    }

    #[inline]
    fn discard_rx_cipher(&mut self, discard: usize) {
        if discard == 0 {
            return;
        }
        let next = self.rx_start.saturating_add(discard).min(self.rx_end);
        if self.bufs.startup_zeroize
            && let Some(slice) = self
                .bufs
                .rx_cipher
                .as_mut()
                .and_then(|b| b.get_mut(self.rx_start..next))
        {
            slice.zeroize();
        }
        self.rx_start = next;
        if self.rx_start == self.rx_end && self.direct_plain.is_none() {
            // 仅重置逻辑游标，保留底层已初始化容量避免下次读重复零填充。
            self.in_place_hs_len = 0;
            self.rx_start = 0;
            self.rx_end = 0;
        }
    }

    #[inline]
    fn direct_plain_backing_slice(&self, end: usize) -> Option<&[u8]> {
        let d = self.direct_plain.as_ref()?;
        match d.backing {
            DirectPlainBacking::RxCipher => self.bufs.rx_cipher.as_deref()?.get(..end),
            DirectPlainBacking::DirectRaw { .. } => self.io.direct_raw_rx().get(..end),
        }
    }

    #[inline]
    fn clear_direct_plain(&mut self) {
        if let Some(d) = self.direct_plain.take() {
            match d.backing {
                DirectPlainBacking::RxCipher => {
                    if self.rx_start == self.rx_end {
                        self.in_place_hs_len = 0;
                        self.rx_start = 0;
                        self.rx_end = 0;
                    }
                }
                DirectPlainBacking::DirectRaw { deferred_advance } => {
                    self.io.advance_direct_raw_rx(deferred_advance);
                }
            }
        }
    }

    #[cold]
    fn spill_active_direct_plain(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
        let copy_res = if let Some(d) = self.direct_plain {
            let remaining = self
                .direct_plain_backing_slice(d.end)
                .and_then(|b| b.get(d.pos..d.end))
                .unwrap_or_default();
            if remaining.is_empty() {
                Ok(())
            } else {
                rx.append_slice(remaining)
            }
        } else {
            Ok(())
        };
        self.clear_direct_plain();
        copy_res
    }

    #[inline]
    fn discard_rx_input(&mut self, used_direct: bool, discard: usize) {
        if discard == 0 {
            return;
        }
        if used_direct {
            if self.bufs.startup_zeroize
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

    #[inline]
    fn clear_pending_plain(&mut self) {
        if self.bufs.startup_zeroize {
            self.pending_plain.zeroize();
        } else {
            self.pending_plain.clear();
        }
    }

    /// 将多发射受管密文中的尾部跨包半记录（或含原地解密握手前缀 `hs_len` 的剩余段）转存至 `rx_cipher` 并立即归还内核 `BufferRef`。
    fn spill_direct_to_rx_cipher_with_hs(&mut self, hs_len: usize) -> Result<usize, Error> {
        let direct = self.io.direct_raw_rx();
        let avail_len = direct.len();
        if avail_len == 0 {
            self.in_place_hs_len = 0;
            return Ok(0);
        }
        // 解析 `hs_len` 之后的 5 字节外层 TLS 记录头一次预留完整记录容量，避免大记录首次跨片触发两次重分配。
        let min_record_cap = (5 + TLS_RECORD_OVERHEAD_CAP).min(self.rx_window);
        let reserve_len = if let Some(hdr) = direct.get(hs_len..).and_then(<[u8]>::first_chunk::<5>)
        {
            hs_len
                .saturating_add(
                    5_usize
                        .saturating_add(usize::from(u16::from_be_bytes([hdr[3], hdr[4]])))
                        .min(5 + TLS_RECORD_OVERHEAD_CAP),
                )
                .max(avail_len)
        } else {
            avail_len.max(min_record_cap)
        };
        let buf = self.bufs.rx_cipher.get_or_insert_with(Vec::new);
        if buf.capacity() < reserve_len {
            buf.try_reserve(reserve_len.saturating_sub(buf.len()))?;
        }
        let src = self.io.direct_raw_rx();
        if let Some(dst) = buf.get_mut(..avail_len) {
            dst.copy_from_slice(src);
        } else {
            buf.clear();
            buf.extend_from_slice(src);
        }
        if self.bufs.startup_zeroize
            && let Some(raw_mut) = self.io.direct_raw_rx_mut()
        {
            raw_mut.zeroize();
        }
        self.io.advance_direct_raw_rx(avail_len);
        self.rx_start = 0;
        self.rx_end = avail_len;
        self.in_place_hs_len = hs_len.min(avail_len);
        Ok(avail_len)
    }

    /// 优先借用 Linux `io_uring` 多发射受管密文直接就地解密；遇跨包半记录或单次接收时回退至 `rx_cipher`。
    fn poll_read_more_cipher(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, Error>> {
        if self.rx_start == self.rx_end && !self.io.has_pending_rx() {
            let direct_len = self.io.direct_raw_rx().len();
            if direct_len > 0 {
                if Self::slice_next_complete_record_len(self.io.direct_raw_rx()).is_some() {
                    return Poll::Ready(Ok(direct_len));
                }
                self.spill_direct_to_rx_cipher_with_hs(0)?;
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
        poll_flush_cipher_parts(
            &mut self.io,
            &mut self.bufs.tx_cipher,
            &mut self.bufs.pending_ctrl_tx,
            self.bufs.startup_zeroize,
            &mut self.tx_offset,
            &mut self.tx_len,
            cx,
        )
    }

    fn poll_read_cipher(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, Error>> {
        let direct_multishot = self.io.is_direct_raw_rx_active();
        let target = if self.io.has_pending_rx() {
            // 已有在途完成式接收操作，直接继续轮询，零额外分配与零拷贝。
            0
        } else {
            let buf = self.bufs.rx_cipher.get_or_insert_with(Vec::new);
            let mut needed_for_record = 0_usize;
            if self.rx_start == self.rx_end {
                self.in_place_hs_len = 0;
                self.rx_start = 0;
                self.rx_end = 0;
            } else {
                let unread = self.rx_end.saturating_sub(self.rx_start);
                let raw_start = self.rx_start.saturating_add(self.in_place_hs_len);
                let raw_unread = self.rx_end.saturating_sub(raw_start);
                // 若尚未原地解密的外层密文首部已有 5 字节记录头，按真实剩余记录长度计算压缩与扩容门限，
                // 避免 16 KiB 半记录被拆成多次小 Recv 或无谓倍增缓冲。
                if raw_unread >= 5
                    && let Some(hdr) = buf
                        .get(raw_start..raw_start.saturating_add(5))
                        .and_then(<[u8]>::first_chunk::<5>)
                {
                    let rec_total = 5_usize
                        .saturating_add(usize::from(u16::from_be_bytes([hdr[3], hdr[4]])))
                        .min(5 + TLS_RECORD_OVERHEAD_CAP);
                    needed_for_record = rec_total.saturating_sub(raw_unread);
                }
                if self.rx_start > 0 {
                    let min_needed = needed_for_record.max(TLS_RX_MIN_WINDOW);
                    if !direct_multishot
                        && self.handshake_done
                        && self.rx_read_window < self.rx_window
                        && buf
                            .capacity()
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
                    let trailing_free = buf
                        .capacity()
                        .max(active_window)
                        .saturating_sub(self.rx_end);
                    if trailing_free < min_needed {
                        let old_end = self.rx_end;
                        buf.copy_within(self.rx_start..old_end, 0);
                        if self.bufs.startup_zeroize
                            && let Some(stale) = buf.get_mut(unread..old_end)
                        {
                            stale.zeroize();
                        }
                        self.rx_start = 0;
                        self.rx_end = unread;
                    }
                }
            }
            // 多发射直解活跃期仅精确拉取补齐单条跨片记录（或 5 字节记录头）所需的尾字节，
            // 将 BufferRef 剩余完整记录留在内核受管缓冲原地解密，消除整块过度拷贝与后续 memmove。
            let target = if direct_multishot {
                let need = if needed_for_record > 0 {
                    needed_for_record
                } else {
                    TLS_RX_INITIAL_WINDOW.min(self.rx_window)
                };
                self.rx_end
                    .checked_add(need)
                    .ok_or_else(|| Error::Limit("TLS ciphertext buffer overflow"))?
            } else {
                let desired_cap = buf.capacity().max(self.rx_read_window);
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
            .poll_read_raw_vec(cx, &mut self.bufs.rx_cipher, self.rx_end, target)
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
                if self.bufs.rx_cipher.is_none() {
                    self.bufs.rx_cipher = Some(Vec::new());
                }
                self.in_place_hs_len = 0;
                self.rx_start = 0;
                self.rx_end = 0;
                Poll::Ready(Err(err))
            }
        }
    }

    /// 步进 `rustls` 状态机以完成已刷出控制记录的 `TransmitTlsData::done()` 确认。
    ///
    /// 常规稳态下传入空密文输入以避免抢先解密未消费应用记录；仅当 `HandshakeDeframer` 持有原地分片时传入未消费密文切片以维持切片不变量。
    fn finish_pending_tx_done(&mut self) -> Result<TxDoneStep, Error> {
        loop {
            if !self.pending_tx_done {
                return Ok(TxDoneStep::Done);
            }
            if self.has_in_flight_or_unsent_cipher() {
                return Ok(TxDoneStep::NeedFlush);
            }
            let room = self.cipher_room();
            let mut total_discard;
            let step = {
                let (d0, state) = step_records_preserving_hs(
                    &mut self.tls,
                    &mut self.bufs.rx_cipher,
                    self.rx_start,
                    self.rx_end,
                    &mut self.in_place_hs_len,
                );
                total_discard = d0;
                let state = state
                    .map_err(|err| Error::Io(io::Error::new(io::ErrorKind::InvalidData, err)))?;
                match state {
                    ConnectionState::TransmitTlsData(tx) => {
                        tx.done();
                        self.pending_tx_done = false;
                        None
                    }
                    ConnectionState::EncodeTlsData(mut enc) => {
                        encode_ctrl_into(
                            &mut enc,
                            &mut self.bufs.tx_cipher,
                            &mut self.tx_len,
                            &mut self.bufs.pending_ctrl_tx,
                            &mut self.pending_tx_done,
                            room,
                        )?;
                        Some(TxDoneStep::NeedFlush)
                    }
                    ConnectionState::ReadTraffic(mut traffic) => {
                        let mut extra_discard = 0_usize;
                        let mut batch_rx = 0_usize;
                        while let Some(rec_res) = traffic.next_record() {
                            let rec = rec_res.map_err(|err| {
                                Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                            })?;
                            extra_discard = extra_discard.saturating_add(rec.discard);
                            if !rec.payload.is_empty() {
                                self.pending_plain.try_reserve(rec.payload.len())?;
                                self.pending_plain.extend_from_slice(rec.payload);
                                batch_rx = batch_rx.saturating_add(rec.payload.len());
                            }
                        }
                        total_discard = total_discard.saturating_add(extra_discard);
                        self.in_place_hs_len = self.in_place_hs_len.saturating_sub(extra_discard);
                        #[cfg(feature = "diagnostics")]
                        if batch_rx > 0 {
                            crate::diagnostics::tls_received(batch_rx);
                        }
                        #[cfg(not(feature = "diagnostics"))]
                        let _ = batch_rx;
                        self.tls_may_have_rx = false;
                        None
                    }
                    ConnectionState::PeerClosed | ConnectionState::Closed => {
                        self.peer_closed = true;
                        self.pending_tx_done = false;
                        self.tls_may_have_rx = false;
                        Some(TxDoneStep::PeerClosed)
                    }
                    _ => {
                        self.pending_tx_done = false;
                        self.tls_may_have_rx = false;
                        Some(TxDoneStep::Done)
                    }
                }
            };
            self.discard_rx_cipher(total_discard);
            if let Some(done) = step {
                return Ok(done);
            }
        }
    }

    /// 推进密文解密与挂起 TLS 控制记录（如 TLS 1.3 `KeyUpdate`），解密明文直接追加至帧缓冲。
    fn step_tls_state(
        &mut self,
        cx: &mut Context<'_>,
        rx: &mut RxBuffer,
        tx_blocked: bool,
    ) -> Result<StepOutcome, Error> {
        let mut decoded_plaintext = 0_usize;
        #[cfg(feature = "diagnostics")]
        let mut reported_plaintext = 0_usize;

        loop {
            if self.tx_limit.is_some() && self.has_in_flight_or_unsent_cipher() {
                // 写侧挂起时仍可交付已收明文。新控制记录只使用当前严格剩余预算。
                let _ = self.poll_flush_cipher(cx)?;
            }
            let room = self.cipher_room();
            let has_pending_tx = self.has_in_flight_or_unsent_cipher();
            let used_direct = self.rx_start == self.rx_end && !self.io.direct_raw_rx().is_empty();

            // 单次获取底层密文可变切片（与 self.tls 不相交字段拆分借用），在同一寄存器游标上逐条喂入并解密已收齐的
            // 外层 TLS 记录（O(K) 无重复扫描），退出时单次提交游标并精确保持 `in_place_hs_len == outer_discard`。
            let mut raw_cursor = 0_usize;
            let mut hs_len = if used_direct { 0 } else { self.in_place_hs_len };
            let mut allow_new_outer = self.handshake_done
                && (!self.pending_tx_done || tx_blocked)
                && !self.tls_may_have_rx;
            enum InnerAction {
                ContinueOuter,
                Return(Result<StepOutcome, Error>),
            }
            let mut in_place_span: Option<(usize, usize, usize, u8, usize)> = None;
            let action = {
                let raw_slice: &mut [u8] = if used_direct {
                    self.io.direct_raw_rx_mut().unwrap_or_default()
                } else {
                    self.bufs
                        .rx_cipher
                        .as_mut()
                        .and_then(|b| b.get_mut(self.rx_start..self.rx_end))
                        .unwrap_or_default()
                };
                loop {
                    let rx_slice = raw_slice.get_mut(raw_cursor..).unwrap_or_default();
                    if rx_slice.len() < hs_len {
                        hs_len = 0;
                        break InnerAction::Return(Err(Error::Broken));
                    }
                    let Some(fed_len) = single_record_feed_len(rx_slice, hs_len, allow_new_outer)
                    else {
                        self.tls_may_have_rx = false;
                        if self.pending_tx_done {
                            break InnerAction::Return(Ok(StepOutcome::NeedFlushCipher(
                                decoded_plaintext,
                            )));
                        }
                        if decoded_plaintext > 0 {
                            break InnerAction::Return(Ok(StepOutcome::Ready(decoded_plaintext)));
                        }
                        break InnerAction::Return(Ok(StepOutcome::NeedReadCipher));
                    };
                    allow_new_outer = false;
                    let feed_slice = rx_slice.get_mut(..fed_len).unwrap_or_default();
                    let feed_addr = feed_slice.as_ptr().addr();
                    let feed_len = feed_slice.len();
                    let UnbufferedStatus { discard, state } =
                        self.tls.process_tls_records(feed_slice);
                    let state = match state {
                        Ok(s) => s,
                        Err(err) => {
                            hs_len = 0;
                            raw_cursor = raw_cursor.saturating_add(discard);
                            break InnerAction::Return(Err(Error::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err,
                            ))));
                        }
                    };

                    match state {
                        ConnectionState::ReadTraffic(mut traffic) => {
                            let can_direct_plain = !self.bufs.startup_zeroize
                                && hs_len == 0
                                && !self.pending_tx_done
                                && self.direct_plain.is_none();
                            let mut extra_discard = 0_usize;
                            let mut record_err: Option<Error> = None;
                            let mut pending_in_place: Option<(usize, usize)> = None;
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
                                if can_direct_plain
                                    && pending_in_place.is_none()
                                    && self.pending_plain.is_empty()
                                {
                                    let in_place_rel =
                                        payload.as_ptr().addr().checked_sub(feed_addr).filter(
                                            |&rel| rel.saturating_add(payload.len()) <= feed_len,
                                        );
                                    if let Some(rel) = in_place_rel {
                                        pending_in_place = Some((rel, payload.len()));
                                        decoded_plaintext =
                                            decoded_plaintext.saturating_add(payload.len());
                                        continue;
                                    }
                                }
                                if pending_in_place.is_some() {
                                    if let Err(err) = self.pending_plain.try_reserve(payload.len())
                                    {
                                        record_err = Some(err.into());
                                        break;
                                    }
                                    self.pending_plain.extend_from_slice(payload);
                                    decoded_plaintext =
                                        decoded_plaintext.saturating_add(payload.len());
                                    continue;
                                }
                                if let Err(err) = rx.append_slice(payload) {
                                    record_err = Some(err);
                                    break;
                                }
                                decoded_plaintext = decoded_plaintext.saturating_add(payload.len());
                            }
                            drop(traffic);

                            let consumed = discard.saturating_add(extra_discard);
                            hs_len = fed_len.saturating_sub(consumed);
                            let rec_base_cursor = raw_cursor;
                            raw_cursor = raw_cursor.saturating_add(consumed);
                            if let Some(err) = record_err {
                                if self.bufs.startup_zeroize {
                                    self.pending_plain.zeroize();
                                } else {
                                    self.pending_plain.clear();
                                }
                                hs_len = 0;
                                break InnerAction::Return(Err(err));
                            }

                            if let Some((rel, len)) = pending_in_place {
                                let abs_in_raw = rec_base_cursor.saturating_add(rel);
                                let plain_slice = raw_slice
                                    .get(abs_in_raw..abs_in_raw.saturating_add(len))
                                    .unwrap_or_default();
                                let has_more_records = single_record_feed_len(
                                    raw_slice.get(raw_cursor..).unwrap_or_default(),
                                    hs_len,
                                    true,
                                )
                                .is_some();
                                let can_partition = if hs_len == 0
                                    && !self.pending_tx_done
                                    && self.pending_plain.is_empty()
                                {
                                    if !rx.has_unread() {
                                        !has_more_records || len >= 2048
                                    } else if len >= 2048 {
                                        match rx.has_complete_frame() {
                                            Ok(has_complete) => !has_complete,
                                            Err(err) => {
                                                hs_len = 0;
                                                break InnerAction::Return(Err(err));
                                            }
                                        }
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };
                                if can_partition {
                                    match partition_multi_chunk(rx, plain_slice) {
                                        Ok(Some((part_pos, frame_tag, part_frame_end))) => {
                                            in_place_span = Some((
                                                abs_in_raw.saturating_add(part_pos),
                                                abs_in_raw.saturating_add(part_frame_end),
                                                abs_in_raw.saturating_add(len),
                                                frame_tag,
                                                rx.max_frame_len(),
                                            ));
                                            self.tls_may_have_rx = false;
                                            break InnerAction::Return(Ok(StepOutcome::Ready(
                                                decoded_plaintext,
                                            )));
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            hs_len = 0;
                                            break InnerAction::Return(Err(err));
                                        }
                                    }
                                } else {
                                    if let Err(err) = rx.append_slice(plain_slice) {
                                        if self.bufs.startup_zeroize {
                                            self.pending_plain.zeroize();
                                        } else {
                                            self.pending_plain.clear();
                                        }
                                        hs_len = 0;
                                        break InnerAction::Return(Err(err));
                                    }
                                    if !self.pending_plain.is_empty() {
                                        let spill_res = rx.append_slice(&self.pending_plain);
                                        if self.bufs.startup_zeroize {
                                            self.pending_plain.zeroize();
                                        } else {
                                            self.pending_plain.clear();
                                        }
                                        if let Err(err) = spill_res {
                                            hs_len = 0;
                                            break InnerAction::Return(Err(err));
                                        }
                                    }
                                }
                            }

                            // traffic.next_record() 已完全排空 rustls 内部 received_plaintext 队列。
                            self.tls_may_have_rx = hs_len > 0;
                            let rem_cipher = raw_slice.get(raw_cursor..).unwrap_or_default();
                            let next_rec_len = single_record_feed_len(rem_cipher, hs_len, true);
                            if self.pending_tx_done
                                && (decoded_plaintext > 0 || next_rec_len.is_none())
                            {
                                break InnerAction::Return(Ok(StepOutcome::NeedFlushCipher(
                                    decoded_plaintext,
                                )));
                            }
                            let can_drain_more = consumed > 0
                                && next_rec_len.is_some_and(|rec_len| {
                                    rx.unread_len().saturating_add(rec_len.min(16 * 1024))
                                        <= rx.receive_capacity()
                                });
                            if !can_drain_more {
                                if decoded_plaintext > 0 {
                                    break InnerAction::Return(Ok(StepOutcome::Ready(
                                        decoded_plaintext,
                                    )));
                                }
                                break InnerAction::ContinueOuter;
                            }
                            if hs_len == 0 && (!self.pending_tx_done || tx_blocked) {
                                allow_new_outer = true;
                            }
                        }
                        ConnectionState::EncodeTlsData(mut enc) => {
                            let res = encode_ctrl_into(
                                &mut enc,
                                &mut self.bufs.tx_cipher,
                                &mut self.tx_len,
                                &mut self.bufs.pending_ctrl_tx,
                                &mut self.pending_tx_done,
                                room,
                            );
                            hs_len = fed_len.saturating_sub(discard);
                            raw_cursor = raw_cursor.saturating_add(discard);
                            if hs_len > 0 {
                                self.tls_may_have_rx = true;
                            }
                            if let Err(err) = res {
                                hs_len = 0;
                                break InnerAction::Return(Err(err));
                            }
                            break InnerAction::ContinueOuter;
                        }
                        ConnectionState::TransmitTlsData(tx) => {
                            hs_len = fed_len.saturating_sub(discard);
                            raw_cursor = raw_cursor.saturating_add(discard);
                            if has_pending_tx {
                                if tx_blocked && decoded_plaintext == 0 {
                                    let rem_cipher =
                                        raw_slice.get(raw_cursor..).unwrap_or_default();
                                    if single_record_feed_len(rem_cipher, hs_len, true).is_some() {
                                        self.tls_may_have_rx = false;
                                        allow_new_outer = true;
                                        continue;
                                    }
                                    self.tls_may_have_rx = false;
                                }
                                break InnerAction::Return(Ok(StepOutcome::NeedFlushCipher(
                                    decoded_plaintext,
                                )));
                            }
                            tx.done();
                            self.pending_tx_done = false;
                            break InnerAction::ContinueOuter;
                        }
                        ConnectionState::WriteTraffic(_) => {
                            hs_len = fed_len.saturating_sub(discard);
                            raw_cursor = raw_cursor.saturating_add(discard);
                            self.tls_may_have_rx = false;
                            if self.pending_tx_done {
                                break InnerAction::Return(Ok(StepOutcome::NeedFlushCipher(
                                    decoded_plaintext,
                                )));
                            }
                            let rem_cipher = raw_slice.get(raw_cursor..).unwrap_or_default();
                            if let Some(next_len) = single_record_feed_len(rem_cipher, hs_len, true)
                            {
                                let within_rx_cap = decoded_plaintext == 0
                                    || rx.unread_len().saturating_add(next_len.min(16 * 1024))
                                        <= rx.receive_capacity();
                                if within_rx_cap {
                                    allow_new_outer = true;
                                    continue;
                                }
                                self.tls_may_have_rx = hs_len > 0;
                            }
                            if decoded_plaintext > 0 {
                                break InnerAction::Return(Ok(StepOutcome::Ready(
                                    decoded_plaintext,
                                )));
                            }
                            break InnerAction::Return(Ok(StepOutcome::CanWrite));
                        }
                        ConnectionState::PeerClosed | ConnectionState::Closed => {
                            hs_len = 0;
                            raw_cursor = raw_cursor.saturating_add(discard);
                            self.peer_closed = true;
                            self.pending_tx_done = false;
                            self.tls_may_have_rx = false;
                            break InnerAction::Return(Ok(StepOutcome::PeerClosed(
                                decoded_plaintext,
                            )));
                        }
                        _ => {
                            hs_len = fed_len.saturating_sub(discard);
                            raw_cursor = raw_cursor.saturating_add(discard);
                            self.tls_may_have_rx = false;
                            if self.pending_tx_done {
                                break InnerAction::Return(Ok(StepOutcome::NeedFlushCipher(
                                    decoded_plaintext,
                                )));
                            }
                            let rem_cipher = raw_slice.get(raw_cursor..).unwrap_or_default();
                            if single_record_feed_len(rem_cipher, hs_len, true).is_some() {
                                allow_new_outer = true;
                                continue;
                            }
                            if decoded_plaintext > 0 {
                                break InnerAction::Return(Ok(StepOutcome::Ready(
                                    decoded_plaintext,
                                )));
                            }
                            break InnerAction::Return(Ok(StepOutcome::NeedReadCipher));
                        }
                    }
                }
            };
            if let Some((pos_in_raw, frame_end_in_raw, end_in_raw, frame_tag, max_frame_len)) =
                in_place_span
            {
                if used_direct {
                    self.direct_plain = Some(DirectPlainSpan {
                        backing: DirectPlainBacking::DirectRaw {
                            deferred_advance: raw_cursor,
                        },
                        pos: pos_in_raw,
                        frame_end: frame_end_in_raw,
                        end: end_in_raw,
                        frame_tag,
                        max_frame_len,
                    });
                    self.in_place_hs_len = 0;
                } else {
                    let base = self.rx_start;
                    self.direct_plain = Some(DirectPlainSpan {
                        backing: DirectPlainBacking::RxCipher,
                        pos: base.saturating_add(pos_in_raw),
                        frame_end: base.saturating_add(frame_end_in_raw),
                        end: base.saturating_add(end_in_raw),
                        frame_tag,
                        max_frame_len,
                    });
                    self.discard_rx_cipher(raw_cursor);
                    self.in_place_hs_len = 0;
                }
            } else {
                self.discard_rx_input(used_direct, raw_cursor);
                if hs_len > 0 && used_direct {
                    self.spill_direct_to_rx_cipher_with_hs(hs_len)?;
                } else {
                    self.in_place_hs_len = hs_len;
                }
            }
            #[cfg(feature = "diagnostics")]
            {
                let delta = decoded_plaintext.saturating_sub(reported_plaintext);
                if delta > 0 {
                    crate::diagnostics::tls_received(delta);
                    reported_plaintext = decoded_plaintext;
                }
            }
            if let InnerAction::Return(outcome) = action {
                return outcome;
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

/// 计算单步喂入 `rustls::UnbufferedConnectionCommon::process_tls_records` 的密文前缀长度：
/// - `allow_new_outer == false` 时仅传入 `..hs_len`（排空已原地重组但尚未消费完的握手消息及挂起控制记录，零新外层记录输入）；
/// - `allow_new_outer == true` 时最多追加 1 条完整外层 TLS 记录（`hs_len + 5 + record_len`；若 5 字节头非法或声明超长则传入 `hs_len + 5` 令 `rustls` 立即返回协议错误）。
#[inline]
fn single_record_feed_len(rx_slice: &[u8], hs_len: usize, allow_new_outer: bool) -> Option<usize> {
    if !allow_new_outer {
        return Some(hs_len.min(rx_slice.len()));
    }
    let after = rx_slice.get(hs_len..)?;
    let hdr = after.first_chunk::<5>()?;
    let record_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if !matches!(hdr[0], 20..=23) || hdr[1] != 0x03 || record_len >= TLS_RECORD_OVERHEAD_CAP {
        return Some(hs_len.saturating_add(5).min(rx_slice.len()));
    }
    let frame_len = 5_usize.checked_add(record_len)?;
    (after.len() >= frame_len).then_some(hs_len.saturating_add(frame_len))
}

#[inline]
fn update_hs_len_after_step(
    fed_len: usize,
    discard: usize,
    state: &Result<ConnectionState<'_, '_, rustls::client::ClientConnectionData>, rustls::Error>,
) -> usize {
    match state {
        Ok(
            ConnectionState::WriteTraffic(_)
            | ConnectionState::BlockedHandshake
            | ConnectionState::TransmitTlsData(_)
            | ConnectionState::EncodeTlsData(_)
            | ConnectionState::ReadTraffic(_),
        ) => fed_len.saturating_sub(discard),
        _ => 0,
    }
}

#[inline]
fn step_records_preserving_hs<'a>(
    tls: &'a mut UnbufferedClientConnection,
    rx_cipher: &'a mut Option<Vec<u8>>,
    rx_start: usize,
    rx_end: usize,
    in_place_hs_len: &mut usize,
) -> (
    usize,
    Result<ConnectionState<'a, 'a, rustls::client::ClientConnectionData>, rustls::Error>,
) {
    let was_hs_len = *in_place_hs_len;
    let rx_slice: &'a mut [u8] = if was_hs_len > 0 {
        let hs_end = rx_start.saturating_add(was_hs_len).min(rx_end);
        rx_cipher
            .as_mut()
            .and_then(|b| b.get_mut(rx_start..hs_end))
            .unwrap_or_default()
    } else {
        &mut []
    };
    let fed_len = rx_slice.len();
    let UnbufferedStatus { discard, state } = tls.process_tls_records(rx_slice);
    *in_place_hs_len = update_hs_len_after_step(fed_len, discard, &state);
    (discard, state)
}

#[inline]
fn finish_step_rx_discard(
    rx_cipher: &mut Option<Vec<u8>>,
    rx_start: &mut usize,
    rx_end: &mut usize,
    in_place_hs_len: &mut usize,
    startup_zeroize: bool,
    discard: usize,
) {
    if discard == 0 {
        return;
    }
    let next = rx_start.saturating_add(discard).min(*rx_end);
    if startup_zeroize
        && let Some(used) = rx_cipher.as_mut().and_then(|b| b.get_mut(*rx_start..next))
    {
        used.zeroize();
    }
    *rx_start = next;
    if *rx_start == *rx_end {
        *in_place_hs_len = 0;
        *rx_start = 0;
        *rx_end = 0;
    }
}

#[inline]
fn unsent_is_only_tls13_ccs(
    tx_cipher: Option<&[u8]>,
    tx_offset: usize,
    tx_len: usize,
    pending_ctrl_tx: &[u8],
) -> bool {
    pending_ctrl_tx.is_empty()
        && tx_cipher
            .and_then(|buf| buf.get(tx_offset..tx_len))
            .is_some_and(|s| s == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
}

#[inline]
fn cipher_room_parts(
    tx_limit: Option<NonZeroUsize>,
    tx_offset: usize,
    tx_len: usize,
    pending_ctrl_len: usize,
) -> usize {
    tx_limit.map_or(usize::MAX, |limit| {
        limit
            .get()
            .saturating_sub(tx_len.saturating_sub(tx_offset))
            .saturating_sub(pending_ctrl_len)
    })
}

#[inline]
fn poll_flush_cipher_parts<R: RawStreamDriver>(
    io: &mut R,
    tx_cipher: &mut Option<Vec<u8>>,
    pending_ctrl_tx: &mut Vec<u8>,
    startup_zeroize: bool,
    tx_offset: &mut usize,
    tx_len: &mut usize,
    cx: &mut Context<'_>,
) -> Poll<Result<(), Error>> {
    loop {
        if *tx_offset >= *tx_len && tx_cipher.is_some() {
            *tx_offset = 0;
            *tx_len = 0;
            if !pending_ctrl_tx.is_empty() {
                if let Some(buf) = tx_cipher.as_mut() {
                    let n = pending_ctrl_tx.len();
                    if let Some(dst) = buf.get_mut(..n) {
                        dst.copy_from_slice(pending_ctrl_tx);
                    } else {
                        buf.clear();
                        buf.try_reserve(n)?;
                        buf.extend_from_slice(pending_ctrl_tx);
                    }
                    *tx_len = n;
                    if startup_zeroize {
                        pending_ctrl_tx.zeroize();
                    } else {
                        pending_ctrl_tx.clear();
                    }
                }
            } else {
                return Poll::Ready(Ok(()));
            }
        }
        // 按 `tx_offset..tx_len` 显式切片发送，绝不 `truncate` 底层已初始化长度，稳态零 `memset`。
        match io.poll_write_raw_vec(cx, tx_cipher, tx_offset, *tx_len) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {
                if *tx_offset >= *tx_len {
                    *tx_offset = 0;
                    *tx_len = 0;
                    if pending_ctrl_tx.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            Poll::Ready(Err(err)) => {
                // 发送失败时必须同时重置偏移、长度与挂起控制缓冲，防止后续关闭路径切片越界。
                *tx_offset = 0;
                *tx_len = 0;
                if startup_zeroize {
                    pending_ctrl_tx.zeroize();
                } else {
                    pending_ctrl_tx.clear();
                }
                if tx_cipher.is_none() {
                    *tx_cipher = Some(Vec::new());
                }
                return Poll::Ready(Err(err));
            }
        }
    }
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

/// 将完整单条明文（如握手尾随的 `StartupMessage`）仅在 `room` 足以整体容纳时加密进 `out[start..]`，绝不截断部分明文。
fn encrypt_whole_record_into(
    wt: &mut rustls::unbuffered::WriteTraffic<'_, rustls::client::ClientConnectionData>,
    plaintext: &[u8],
    out: &mut Vec<u8>,
    start: usize,
    room: usize,
) -> Result<Option<usize>, Error> {
    if plaintext.is_empty() || plaintext.len().saturating_add(MIN_TLS13_RECORD_OVERHEAD) > room {
        return Ok(None);
    }
    let mut cap = plaintext.len().saturating_add(64).min(room);
    loop {
        let dst = ensure_writable_tail(out, start, cap)?;
        match wt.encrypt(plaintext, dst) {
            Ok(written) => return Ok(Some(written)),
            Err(EncryptError::InsufficientSize(info)) if info.required_size <= room => {
                cap = info.required_size;
            }
            Err(EncryptError::InsufficientSize(_)) => return Ok(None),
            Err(EncryptError::EncryptExhausted) => {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS traffic encrypter exhausted",
                )));
            }
        }
    }
}

#[inline]
fn rotate_key_update_before_app(
    tx_buf: &mut [u8],
    pre_encrypt_len: usize,
    app_end: usize,
    ku_len: usize,
) -> Result<(), Error> {
    if ku_len == 0 {
        return Ok(());
    }
    let new_end = app_end
        .checked_add(ku_len)
        .ok_or_else(|| Error::Limit("TLS encode buffer overflow"))?;
    let span = tx_buf
        .get_mut(pre_encrypt_len..new_end)
        .ok_or_else(|| Error::Limit("invalid TLS encode slice bounds"))?;
    span.rotate_right(ku_len);
    Ok(())
}

/// 当 `WriteTraffic::encrypt` 跨越 AEAD 序列号阈值时，`rustls` 将旧密钥 `K` 加密的 `KeyUpdate` 排入待发控制队列，
/// 并用新密钥 `K + 1` 将当前明文记录加密写入 `tx_buf[pre_encrypt_len..*tx_len]`。
/// 本辅助函数将 `KeyUpdate` 追加编码至末尾后对 `[pre_encrypt_len..new_end]` 右旋，确保线字节序严格满足旧密钥记录在前、新密钥记录在后。
#[cold]
#[inline(never)]
fn prepend_post_encrypt_key_update(
    mut enc: rustls::unbuffered::EncodeTlsData<'_, rustls::client::ClientConnectionData>,
    tx_buf: &mut Vec<u8>,
    pre_encrypt_len: usize,
    tx_len: &mut usize,
    pending_tx_done: &mut bool,
    tx_limit: Option<NonZeroUsize>,
) -> Result<(), Error> {
    let app_end = *tx_len;
    let room = tx_limit.map_or(usize::MAX, |limit| limit.get().saturating_sub(app_end));
    let ku_len = encode_handshake_into(&mut enc, tx_buf, app_end, room)?;
    rotate_key_update_before_app(tx_buf, pre_encrypt_len, app_end, ku_len)?;
    *tx_len = app_end.saturating_add(ku_len);
    *pending_tx_done = true;
    Ok(())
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
    let record_overhead = (chunk_len / (16 * 1024))
        .saturating_add(1)
        .saturating_mul(64);
    let mut cap = chunk_len.saturating_add(record_overhead).min(room);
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
                    io::ErrorKind::InvalidData,
                    "TLS traffic encrypter exhausted",
                )));
            }
        }
    }
}

#[derive(Clone, Copy)]
struct EncryptBudget {
    start: usize,
    target: usize,
    room: usize,
    zeroize_plain: bool,
}

/// 跨多段 `TxRing` 待发切片收集至懒分配复用缓冲并单次加密为一条 TLS 1.3 应用记录，
/// 消除多份大栈数组零填充与单态化体积，同时避免双切片拆成多条 AEAD 记录。
#[inline(never)]
fn encrypt_gathered_multi_slice(
    wt: &mut rustls::unbuffered::WriteTraffic<'_, rustls::client::ClientConnectionData>,
    tx: &mut TxRing,
    promote_ready: bool,
    out: &mut Vec<u8>,
    tx_gather: &mut Vec<u8>,
    budget: EncryptBudget,
    gather_cap: usize,
) -> Result<Option<(usize, usize)>, Error> {
    tx_gather.clear();
    if tx_gather.capacity() < gather_cap {
        tx_gather.try_reserve(gather_cap.saturating_sub(tx_gather.len()))?;
    }
    {
        let (iovs, count, _) = tx.peek_iovecs(promote_ready);
        for slice in iovs.get(..count).unwrap_or_default() {
            let rem = gather_cap.saturating_sub(tx_gather.len());
            if rem == 0 {
                break;
            }
            let take = slice.len().min(rem);
            if let Some(src) = slice.get(..take) {
                tx_gather.extend_from_slice(src);
            }
        }
    }
    let res = encrypt_chunk_into(wt, tx_gather.as_slice(), out, budget.start, budget.room);
    if budget.zeroize_plain {
        tx_gather.zeroize();
    } else {
        tx_gather.clear();
    }
    if let Ok(Some((consumed, _))) = res {
        tx.advance_vectored(consumed);
    }
    res
}

#[inline]
fn encrypt_next_tx_record(
    mut wt: rustls::unbuffered::WriteTraffic<'_, rustls::client::ClientConnectionData>,
    tx: &mut TxRing,
    promote_ready: bool,
    out: &mut Vec<u8>,
    tx_gather: &mut Vec<u8>,
    budget: EncryptBudget,
) -> Result<Option<(usize, usize)>, Error> {
    if tx.has_multiple_send_slices(promote_ready) {
        let mut tiny_scratch = [0_u8; 256];
        let mut tiny_gathered: Option<usize> = None;
        let multi_total = {
            let (iovs, count, total) = tx.peek_iovecs(promote_ready);
            if count >= 2 && iovs.first().is_some_and(|s| s.len() < MAX_TLS_PLAINTEXT) {
                let cap = total.min(MAX_TLS_PLAINTEXT);
                if cap <= 256 {
                    let mut cursor = 0_usize;
                    for slice in iovs.get(..count).unwrap_or_default() {
                        let rem = cap.saturating_sub(cursor);
                        if rem == 0 {
                            break;
                        }
                        let take = slice.len().min(rem);
                        if let (Some(dst), Some(src)) = (
                            tiny_scratch.get_mut(cursor..cursor.saturating_add(take)),
                            slice.get(..take),
                        ) {
                            dst.copy_from_slice(src);
                            cursor = cursor.saturating_add(take);
                        }
                    }
                    tiny_gathered = Some(cursor);
                }
                Some(cap)
            } else {
                None
            }
        };
        if let Some(gathered) = tiny_gathered {
            let plain = tiny_scratch.get(..gathered).unwrap_or_default();
            let res = encrypt_chunk_into(&mut wt, plain, out, budget.start, budget.room);
            if budget.zeroize_plain
                && let Some(used) = tiny_scratch.get_mut(..gathered)
            {
                used.zeroize();
            }
            if let Ok(Some((consumed, _))) = res {
                tx.advance_vectored(consumed);
            }
            return res;
        }
        if let Some(gather_cap) = multi_total {
            if gather_cap > 2048 {
                let want = gather_cap
                    .min(budget.target.saturating_sub(budget.start))
                    .saturating_add(256)
                    .min(budget.room);
                let want_end = budget.start.saturating_add(want);
                if out.capacity() < want_end {
                    out.try_reserve(want_end.saturating_sub(out.len()))?;
                }
            }
            return encrypt_gathered_multi_slice(
                &mut wt,
                tx,
                promote_ready,
                out,
                tx_gather,
                budget,
                gather_cap,
            );
        }
    }

    let Some(plain) = tx.peek_for_send(promote_ready) else {
        return Ok(None);
    };
    let batch_plain = plain.len().min(
        budget
            .target
            .saturating_sub(budget.start)
            .max(MAX_TLS_PLAINTEXT),
    );
    // 大块载荷首次加密时按批次目标窗口一次性预留密文容量；单次 wt.encrypt 限制在 MAX_TLS_PLAINTEXT 内，
    // 使每条加密记录拥有精确的起始边界以保证自动 KeyUpdate 记录保序旋转。
    if batch_plain > 2048 {
        let overhead = (batch_plain / MAX_TLS_PLAINTEXT)
            .saturating_add(1)
            .saturating_mul(64);
        let want = batch_plain.saturating_add(overhead).min(budget.room);
        let want_end = budget.start.saturating_add(want);
        if out.capacity() < want_end {
            out.try_reserve(want_end.saturating_sub(out.len()))?;
        }
    }
    let chunk_len = plain.len().min(MAX_TLS_PLAINTEXT);
    let chunk = plain.get(..chunk_len).unwrap_or_default();
    let res = encrypt_chunk_into(&mut wt, chunk, out, budget.start, budget.room)?;
    if let Some((consumed, _)) = res {
        tx.advance_in_flight(consumed);
    }
    Ok(res)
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
                if self.bufs.tx_cipher.is_none() {
                    self.bufs.tx_cipher = Some(Vec::new());
                }
                if self.tx_len == 0 {
                    self.tx_offset = 0;
                }

                // 在发送预算允许范围内将发送环内多段明文合并加密进单块 tx_cipher，
                // 每条记录后立即核对是否触发出站 KeyUpdate 控制帧并保证记录级线字节序。
                while self.tx_len < target && tx.has_sendable(promote_ready) {
                    let room = cipher_room_parts(
                        self.tx_limit,
                        self.tx_offset,
                        self.tx_len,
                        self.bufs.pending_ctrl_tx.len(),
                    );
                    if self.tx_len > 0 && room <= MIN_TLS13_RECORD_OVERHEAD {
                        break;
                    }
                    let mut total_rx_discard = 0_usize;
                    let mut should_break = false;
                    let step_err: Result<(), Error> = (|| {
                        let (d0, state) = step_records_preserving_hs(
                            &mut self.tls,
                            &mut self.bufs.rx_cipher,
                            self.rx_start,
                            self.rx_end,
                            &mut self.in_place_hs_len,
                        );
                        total_rx_discard = d0;
                        let state = state.map_err(|err| {
                            Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                        })?;
                        match state {
                            ConnectionState::WriteTraffic(mut cur_wt) => {
                                let tx_buf = self.bufs.tx_cipher.get_or_insert_with(Vec::new);
                                let mut batch_plain_written = 0_usize;
                                let mut write_res: Result<(), Error> = Ok(());
                                loop {
                                    let room = cipher_room_parts(
                                        self.tx_limit,
                                        self.tx_offset,
                                        self.tx_len,
                                        self.bufs.pending_ctrl_tx.len(),
                                    );
                                    if self.tx_len > 0 && room <= MIN_TLS13_RECORD_OVERHEAD {
                                        should_break = true;
                                        break;
                                    }
                                    let pre_encrypt_len = self.tx_len;
                                    let enc_step = encrypt_next_tx_record(
                                        cur_wt,
                                        tx,
                                        promote_ready,
                                        tx_buf,
                                        &mut self.bufs.tx_gather,
                                        EncryptBudget {
                                            start: pre_encrypt_len,
                                            target,
                                            room,
                                            zeroize_plain: self.bufs.startup_zeroize,
                                        },
                                    );
                                    let Some((consumed, written)) = (match enc_step {
                                        Ok(v) => v,
                                        Err(err) => {
                                            write_res = Err(err);
                                            break;
                                        }
                                    }) else {
                                        should_break = true;
                                        break;
                                    };
                                    self.tx_len = pre_encrypt_len.saturating_add(written);
                                    encrypted_any = true;
                                    batch_plain_written =
                                        batch_plain_written.saturating_add(consumed);

                                    finish_step_rx_discard(
                                        &mut self.bufs.rx_cipher,
                                        &mut self.rx_start,
                                        &mut self.rx_end,
                                        &mut self.in_place_hs_len,
                                        self.bufs.startup_zeroize,
                                        total_rx_discard,
                                    );
                                    total_rx_discard = 0;

                                    let (d1, post_state) = step_records_preserving_hs(
                                        &mut self.tls,
                                        &mut self.bufs.rx_cipher,
                                        self.rx_start,
                                        self.rx_end,
                                        &mut self.in_place_hs_len,
                                    );
                                    total_rx_discard = d1;
                                    let post_state = match post_state.map_err(|err| {
                                        Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                                    }) {
                                        Ok(s) => s,
                                        Err(err) => {
                                            write_res = Err(err);
                                            break;
                                        }
                                    };
                                    match post_state {
                                        ConnectionState::EncodeTlsData(enc) => {
                                            if let Err(err) = prepend_post_encrypt_key_update(
                                                enc,
                                                tx_buf,
                                                pre_encrypt_len,
                                                &mut self.tx_len,
                                                &mut self.pending_tx_done,
                                                self.tx_limit,
                                            ) {
                                                write_res = Err(err);
                                                break;
                                            }
                                            should_break = true;
                                            break;
                                        }
                                        ConnectionState::WriteTraffic(next_wt)
                                            if self.tx_len < target
                                                && tx.has_sendable(promote_ready) =>
                                        {
                                            cur_wt = next_wt;
                                        }
                                        _ => break,
                                    }
                                }
                                #[cfg(feature = "diagnostics")]
                                if batch_plain_written > 0 {
                                    crate::diagnostics::tls_written(batch_plain_written);
                                }
                                #[cfg(not(feature = "diagnostics"))]
                                let _ = batch_plain_written;
                                write_res?;
                            }
                            ConnectionState::ReadTraffic(mut traffic) => {
                                let mut extra_discard = 0_usize;
                                let mut batch_rx = 0_usize;
                                while let Some(rec_res) = traffic.next_record() {
                                    let rec = rec_res.map_err(|err| {
                                        Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                                    })?;
                                    extra_discard = extra_discard.saturating_add(rec.discard);
                                    if !rec.payload.is_empty() {
                                        self.pending_plain.try_reserve(rec.payload.len())?;
                                        self.pending_plain.extend_from_slice(rec.payload);
                                        batch_rx = batch_rx.saturating_add(rec.payload.len());
                                    }
                                }
                                total_rx_discard = total_rx_discard.saturating_add(extra_discard);
                                self.in_place_hs_len =
                                    self.in_place_hs_len.saturating_sub(extra_discard);
                                #[cfg(feature = "diagnostics")]
                                if batch_rx > 0 {
                                    crate::diagnostics::tls_received(batch_rx);
                                }
                                #[cfg(not(feature = "diagnostics"))]
                                let _ = batch_rx;
                                self.tls_may_have_rx = false;
                            }
                            ConnectionState::EncodeTlsData(mut enc) => {
                                if let Err(err) = encode_ctrl_into(
                                    &mut enc,
                                    &mut self.bufs.tx_cipher,
                                    &mut self.tx_len,
                                    &mut self.bufs.pending_ctrl_tx,
                                    &mut self.pending_tx_done,
                                    room,
                                ) {
                                    if matches!(err, Error::Limit(_))
                                        && (self.tx_offset < self.tx_len
                                            || !self.bufs.pending_ctrl_tx.is_empty())
                                    {
                                        // 先对本轮刚积攒的未刷出密文执行一次非阻塞刷新，再按更新后的严格剩余预算重试编码同一控制记录。
                                        let _ = poll_flush_cipher_parts(
                                            &mut self.io,
                                            &mut self.bufs.tx_cipher,
                                            &mut self.bufs.pending_ctrl_tx,
                                            self.bufs.startup_zeroize,
                                            &mut self.tx_offset,
                                            &mut self.tx_len,
                                            cx,
                                        )?;
                                        let retry_room = cipher_room_parts(
                                            self.tx_limit,
                                            self.tx_offset,
                                            self.tx_len,
                                            self.bufs.pending_ctrl_tx.len(),
                                        );
                                        encode_ctrl_into(
                                            &mut enc,
                                            &mut self.bufs.tx_cipher,
                                            &mut self.tx_len,
                                            &mut self.bufs.pending_ctrl_tx,
                                            &mut self.pending_tx_done,
                                            retry_room,
                                        )?;
                                    } else {
                                        return Err(err);
                                    }
                                }
                                encrypted_any = true;
                                should_break = true;
                            }
                            ConnectionState::TransmitTlsData(t) => {
                                if self.tx_offset >= self.tx_len
                                    && self.bufs.pending_ctrl_tx.is_empty()
                                {
                                    t.done();
                                    self.pending_tx_done = false;
                                } else {
                                    self.pending_tx_done = true;
                                    should_break = true;
                                }
                            }
                            ConnectionState::PeerClosed | ConnectionState::Closed => {
                                self.peer_closed = true;
                                return Err(Error::Io(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "TLS connection closed",
                                )));
                            }
                            _ => should_break = true,
                        }
                        Ok(())
                    })();
                    finish_step_rx_discard(
                        &mut self.bufs.rx_cipher,
                        &mut self.rx_start,
                        &mut self.rx_end,
                        &mut self.in_place_hs_len,
                        self.bufs.startup_zeroize,
                        total_rx_discard,
                    );
                    step_err?;
                    if should_break {
                        break;
                    }
                }
            }
            if self.has_unsent_cipher() || !self.bufs.pending_ctrl_tx.is_empty() {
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
        if self.direct_plain.is_some() {
            self.spill_active_direct_plain(rx)?;
        }
        if !self.pending_plain.is_empty() {
            let n = self.pending_plain.len();
            rx.append_slice(&self.pending_plain)?;
            self.clear_pending_plain();
            return Poll::Ready(Ok(n));
        }
        loop {
            if self.peer_closed {
                return Poll::Ready(Ok(0));
            }
            // 若存在挂起的 TLS 控制记录确认（如服务端 KeyUpdate 回复），以非阻塞方式推进发送与 TransmitTlsData::done()；
            // 普通应用数据发送在途（tx_cipher == None）时绝不阻塞接收侧武装 Recv，
            // 使完成式驱动可在单次 io_uring_enter 中同时提交 Send + Recv 并消除全双工写满死锁。
            let mut tx_blocked = false;
            while self.pending_tx_done {
                if self.has_in_flight_or_unsent_cipher() {
                    match self.poll_flush_cipher(cx)? {
                        Poll::Ready(()) => {}
                        Poll::Pending => {
                            tx_blocked = true;
                            break;
                        }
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
                self.clear_pending_plain();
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
            match self.step_tls_state(cx, rx, tx_blocked)? {
                StepOutcome::Ready(n) if n > 0 => return Poll::Ready(Ok(n)),
                StepOutcome::NeedFlushCipher(n) => {
                    // 纯接收期间遇到服务端 KeyUpdate 时立刻尝试刷出加密回复并完成 TransmitTlsData::done()；
                    // 若写侧挂起且尚未解码出明文，在 tx_blocked 模式下先解密缓冲中后续记录，再武装密文接收以防全双工写满死锁。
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
                        self.clear_pending_plain();
                        delivered = delivered.saturating_add(extra);
                    }
                    if delivered > 0 {
                        return Poll::Ready(Ok(delivered));
                    }
                    if self.peer_closed {
                        return Poll::Ready(Ok(0));
                    }
                    if tx_still_pending {
                        if !tx_blocked
                            && (self.next_complete_rx_record_len().is_some()
                                || self.tls_may_have_rx)
                        {
                            continue;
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
                    if self.next_complete_rx_record_len().is_some() || self.tls_may_have_rx {
                        continue;
                    }
                    let read = ready!(self.poll_read_more_cipher(cx))?;
                    if read == 0 {
                        self.peer_closed = true;
                        return Poll::Ready(Ok(0));
                    }
                }
            }
        }
    }

    #[inline]
    fn has_direct_frame(&self) -> bool {
        self.direct_plain.is_some()
    }

    #[inline]
    fn prefers_drop_idle_rx(&self) -> bool {
        self.handshake_done && !self.bufs.startup_zeroize
    }

    #[inline]
    fn current_direct_frame(&self) -> Option<Frame<'_>> {
        let d = self.direct_plain.as_ref()?;
        let payload_start = d.pos.checked_add(5)?;
        let backing = self.direct_plain_backing_slice(d.end)?;
        let payload = backing.get(payload_start..d.frame_end)?;
        Some(Frame {
            tag: d.frame_tag,
            payload,
        })
    }

    #[inline]
    fn consume_direct_frame(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
        let Some(mut d) = self.direct_plain else {
            return Ok(());
        };
        d.pos = d.frame_end;
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::frame();
        let next = {
            let remaining = self
                .direct_plain_backing_slice(d.end)
                .and_then(|b| b.get(d.pos..d.end))
                .unwrap_or_default();
            advance_direct_tail(rx, remaining, d.max_frame_len)
        };
        match next {
            Ok(Some((next_tag, next_total))) => {
                d.frame_tag = next_tag;
                d.frame_end = d.pos.saturating_add(next_total);
                self.direct_plain = Some(d);
                Ok(())
            }
            Ok(None) => {
                self.clear_direct_plain();
                Ok(())
            }
            Err(err) => {
                self.clear_direct_plain();
                Err(err)
            }
        }
    }

    #[cold]
    fn consume_sensitive_direct_frame(&mut self, rx: &mut RxBuffer) -> Result<(), Error> {
        if let Some(d) = self.direct_plain {
            match d.backing {
                DirectPlainBacking::RxCipher => {
                    if let Some(slice) = self
                        .bufs
                        .rx_cipher
                        .as_mut()
                        .and_then(|b| b.get_mut(d.pos..d.frame_end))
                    {
                        slice.zeroize();
                    }
                }
                DirectPlainBacking::DirectRaw { .. } => {
                    if let Some(slice) = self
                        .io
                        .direct_raw_rx_mut()
                        .and_then(|b| b.get_mut(d.pos..d.frame_end))
                    {
                        slice.zeroize();
                    }
                }
            }
        }
        self.consume_direct_frame(rx)
    }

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
        let Some(mut d) = self.direct_plain else {
            return Ok(());
        };
        let DirectDrainOutcome {
            pos,
            tag,
            frame_end,
            keep_direct,
            spill_needed,
            spill_malformed,
            err_out,
        } = {
            let backing = self.direct_plain_backing_slice(d.end).unwrap_or_default();
            drain_direct_slice(
                backing,
                d.pos,
                d.frame_tag,
                d.frame_end,
                d.max_frame_len,
                max_diagnostic_bytes,
                on_frame,
            )
        };
        if let Some(err) = err_out {
            self.clear_direct_plain();
            return Err(err);
        }
        if spill_needed {
            let res = {
                let remaining = self
                    .direct_plain_backing_slice(d.end)
                    .and_then(|b| b.get(pos..d.end))
                    .unwrap_or_default();
                spill_direct_tail(rx, remaining, spill_malformed)
            };
            self.clear_direct_plain();
            res?;
            return Ok(());
        }
        if keep_direct {
            d.pos = pos;
            d.frame_tag = tag;
            d.frame_end = frame_end;
            self.direct_plain = Some(d);
        } else {
            self.clear_direct_plain();
        }
        Ok(())
    }

    #[inline]
    fn drain_direct_prefix<F>(
        &mut self,
        rx: &mut RxBuffer,
        mut consume_prefix: F,
    ) -> Result<bool, Error>
    where
        F: FnMut(&[u8], usize) -> (usize, bool),
    {
        let Some(mut d) = self.direct_plain else {
            return Ok(false);
        };
        let (consumed, stopped) = {
            let unread = self
                .direct_plain_backing_slice(d.end)
                .and_then(|b| b.get(d.pos..d.end))
                .unwrap_or_default();
            consume_prefix(unread, d.max_frame_len)
        };
        if consumed == 0 {
            return Ok(stopped);
        }
        let next_pos = d.pos.saturating_add(consumed).min(d.end);
        d.pos = next_pos;
        let next = {
            let remaining = self
                .direct_plain_backing_slice(d.end)
                .and_then(|b| b.get(next_pos..d.end))
                .unwrap_or_default();
            advance_direct_tail(rx, remaining, d.max_frame_len)
        };
        match next {
            Ok(Some((next_tag, next_total))) => {
                d.frame_tag = next_tag;
                d.frame_end = next_pos.saturating_add(next_total);
                self.direct_plain = Some(d);
                Ok(stopped)
            }
            Ok(None) => {
                self.clear_direct_plain();
                Ok(stopped)
            }
            Err(err) => {
                self.clear_direct_plain();
                Err(err)
            }
        }
    }

    #[inline]
    fn set_optimistic_recv(&mut self, active: bool) {
        self.io.set_optimistic_raw_rx(active);
    }

    #[cold]
    fn cancel_in_flight(&mut self) {
        self.io.cancel_raw();
        self.cancelled = true;
        self.tx_offset = 0;
        self.tx_len = 0;
        self.pending_tx_done = false;
        if self.bufs.startup_zeroize {
            self.bufs.pending_ctrl_tx.zeroize();
            self.bufs.tx_gather.zeroize();
            if let Some(buf) = self.bufs.tx_cipher.as_mut() {
                buf.zeroize();
            }
            if let Some(buf) = self.bufs.rx_cipher.as_mut() {
                buf.zeroize();
            }
        } else {
            self.bufs.pending_ctrl_tx.clear();
            self.bufs.tx_gather.clear();
        }
        self.clear_pending_plain();
        self.direct_plain = None;
        self.in_place_hs_len = 0;
        self.rx_start = 0;
        self.rx_end = 0;
        if self.bufs.tx_cipher.is_none() {
            self.bufs.tx_cipher = Some(Vec::new());
        }
        if self.bufs.rx_cipher.is_none() {
            self.bufs.rx_cipher = Some(Vec::new());
        }
    }

    fn trim_driver(&mut self) {
        if self.direct_plain.is_none() && self.rx_start == self.rx_end && !self.io.has_pending_rx()
        {
            self.in_place_hs_len = 0;
            self.rx_start = 0;
            self.rx_end = 0;
            let rx_keep = TLS_RX_INITIAL_WINDOW.min(self.rx_window);
            self.rx_read_window = rx_keep;
            if self.io.is_direct_raw_rx_active() {
                self.bufs.rx_cipher = Some(Vec::new());
            } else if let Some(buf) = self.bufs.rx_cipher.as_mut()
                && buf.capacity() > rx_keep
            {
                if buf.len() >= rx_keep {
                    buf.truncate(rx_keep);
                    buf.shrink_to_fit();
                } else {
                    buf.shrink_to(rx_keep);
                }
            }
        }
        if self.pending_plain.is_empty() && self.pending_plain.capacity() > 0 {
            self.pending_plain = Zeroizing::new(Vec::new());
        }
        if self.bufs.pending_ctrl_tx.is_empty() && self.bufs.pending_ctrl_tx.capacity() > 0 {
            self.bufs.pending_ctrl_tx = Vec::new();
        }
        if self.bufs.tx_gather.capacity() > 0 {
            if self.bufs.startup_zeroize {
                self.bufs.tx_gather.zeroize();
            }
            self.bufs.tx_gather = Vec::new();
        }
        let tx_keep = self.tx_limit.map_or(TLS_TX_INITIAL_WINDOW, |n| {
            n.get().min(TLS_TX_INITIAL_WINDOW)
        });
        if !self.has_unsent_cipher()
            && let Some(buf) = self.bufs.tx_cipher.as_mut()
        {
            self.tx_offset = 0;
            self.tx_len = 0;
            if buf.capacity() > tx_keep {
                if buf.len() >= tx_keep {
                    buf.truncate(tx_keep);
                    buf.shrink_to_fit();
                } else {
                    buf.shrink_to(tx_keep);
                }
            }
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
        self.bufs.startup_zeroize = false;
        self.io.finish_startup();
    }

    async fn close_driver(mut self) -> Result<(), Error> {
        self.clear_direct_plain();
        let notify =
            if self.cancelled || self.has_in_flight_or_unsent_cipher() || self.pending_tx_done {
                self.io.cancel_raw();
                Ok(())
            } else {
                let res = self.send_close_notify().await;
                if res.is_err() {
                    self.io.cancel_raw();
                }
                res
            };
        crate::transport::finish_close(notify, self.io.close_raw().await)
    }

    async fn terminate_and_close_driver(mut self, mut tx: TxRing) -> Result<(), Error> {
        self.clear_direct_plain();
        if !self.cancelled
            && !self.has_in_flight_or_unsent_cipher()
            && !self.pending_tx_done
            && tx.has_sendable(true)
        {
            let target = self
                .tx_limit
                .map_or(DEFAULT_CIPHER_TX_LIMIT, NonZeroUsize::get);
            let mut close_rx_discard = 0_usize;
            let coalesced = (|| -> Result<Option<usize>, Error> {
                let tx_buf = self.bufs.tx_cipher.get_or_insert_with(Vec::new);
                self.tx_offset = 0;
                self.tx_len = 0;
                let (d0, state) = step_records_preserving_hs(
                    &mut self.tls,
                    &mut self.bufs.rx_cipher,
                    self.rx_start,
                    self.rx_end,
                    &mut self.in_place_hs_len,
                );
                close_rx_discard = d0;
                let state = state
                    .map_err(|err| Error::Io(io::Error::new(io::ErrorKind::InvalidData, err)))?;
                let mut cur_wt = match state {
                    ConnectionState::WriteTraffic(wt) => wt,
                    ConnectionState::EncodeTlsData(mut enc) => {
                        let room = self
                            .tx_limit
                            .map_or(usize::MAX, |limit| limit.get().saturating_sub(self.tx_len));
                        let written = encode_handshake_into(&mut enc, tx_buf, self.tx_len, room)?;
                        self.tx_len = self.tx_len.saturating_add(written);
                        self.pending_tx_done = true;
                        return Ok(None);
                    }
                    ConnectionState::TransmitTlsData(t) => {
                        t.done();
                        self.pending_tx_done = false;
                        return Ok(None);
                    }
                    ConnectionState::ReadTraffic(mut traffic) => {
                        let mut extra_discard = 0_usize;
                        while let Some(rec_res) = traffic.next_record() {
                            let rec = rec_res.map_err(|err| {
                                Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                            })?;
                            extra_discard = extra_discard.saturating_add(rec.discard);
                        }
                        close_rx_discard = close_rx_discard.saturating_add(extra_discard);
                        self.in_place_hs_len = self.in_place_hs_len.saturating_sub(extra_discard);
                        self.tls_may_have_rx = false;
                        return Ok(None);
                    }
                    ConnectionState::PeerClosed | ConnectionState::Closed => {
                        self.peer_closed = true;
                        self.pending_tx_done = false;
                        self.tls_may_have_rx = false;
                        return Ok(None);
                    }
                    _ => return Ok(None),
                };
                let mut plain_written = 0_usize;
                let res: Result<Option<usize>, Error> = 'coalesce: {
                    loop {
                        let room = self
                            .tx_limit
                            .map_or(usize::MAX, |limit| limit.get().saturating_sub(self.tx_len));
                        if self.tx_len > 0 && room <= MIN_TLS13_RECORD_OVERHEAD {
                            break 'coalesce Ok(None);
                        }
                        let pre_encrypt_len = self.tx_len;
                        let enc_step = encrypt_next_tx_record(
                            cur_wt,
                            &mut tx,
                            true,
                            tx_buf,
                            &mut self.bufs.tx_gather,
                            EncryptBudget {
                                start: pre_encrypt_len,
                                target,
                                room,
                                zeroize_plain: self.bufs.startup_zeroize,
                            },
                        );
                        let Some((consumed, written)) = (match enc_step {
                            Ok(v) => v,
                            Err(err) => break 'coalesce Err(err),
                        }) else {
                            break 'coalesce Ok(None);
                        };
                        self.tx_len = pre_encrypt_len.saturating_add(written);
                        plain_written = plain_written.saturating_add(consumed);

                        finish_step_rx_discard(
                            &mut self.bufs.rx_cipher,
                            &mut self.rx_start,
                            &mut self.rx_end,
                            &mut self.in_place_hs_len,
                            self.bufs.startup_zeroize,
                            close_rx_discard,
                        );
                        close_rx_discard = 0;

                        let (d1, post_state) = step_records_preserving_hs(
                            &mut self.tls,
                            &mut self.bufs.rx_cipher,
                            self.rx_start,
                            self.rx_end,
                            &mut self.in_place_hs_len,
                        );
                        close_rx_discard = d1;
                        let post_state = match post_state.map_err(|err| {
                            Error::Io(io::Error::new(io::ErrorKind::InvalidData, err))
                        }) {
                            Ok(s) => s,
                            Err(err) => break 'coalesce Err(err),
                        };
                        match post_state {
                            ConnectionState::EncodeTlsData(enc) => {
                                if let Err(err) = prepend_post_encrypt_key_update(
                                    enc,
                                    tx_buf,
                                    pre_encrypt_len,
                                    &mut self.tx_len,
                                    &mut self.pending_tx_done,
                                    self.tx_limit,
                                ) {
                                    break 'coalesce Err(err);
                                }
                                break 'coalesce Ok(None);
                            }
                            ConnectionState::WriteTraffic(next_wt) => {
                                cur_wt = next_wt;
                                if !tx.has_sendable(true) {
                                    break;
                                }
                            }
                            _ => break 'coalesce Ok(None),
                        }
                    }
                    let room = self
                        .tx_limit
                        .map_or(usize::MAX, |limit| limit.get().saturating_sub(self.tx_len));
                    if room <= MIN_TLS13_RECORD_OVERHEAD {
                        break 'coalesce Ok(None);
                    }
                    let terminate_cipher_end = self.tx_len;
                    let mut cap = 64_usize.min(room);
                    loop {
                        let tail = match ensure_writable_tail(tx_buf, self.tx_len, cap) {
                            Ok(s) => s,
                            Err(err) => break 'coalesce Err(err),
                        };
                        match cur_wt.queue_close_notify(tail) {
                            Ok(n) => {
                                self.tx_len = self.tx_len.saturating_add(n);
                                break 'coalesce Ok(Some(terminate_cipher_end));
                            }
                            Err(EncryptError::InsufficientSize(info))
                                if info.required_size <= room =>
                            {
                                cap = info.required_size;
                            }
                            Err(EncryptError::InsufficientSize(_)) => break 'coalesce Ok(None),
                            Err(err @ EncryptError::EncryptExhausted) => {
                                break 'coalesce Err(Error::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    err,
                                )));
                            }
                        }
                    }
                };
                #[cfg(feature = "diagnostics")]
                if plain_written > 0 {
                    crate::diagnostics::tls_written(plain_written);
                }
                #[cfg(not(feature = "diagnostics"))]
                let _ = plain_written;
                res
            })();
            self.discard_rx_cipher(close_rx_discard);

            match coalesced {
                Ok(Some(terminate_cipher_end)) => {
                    // 注意 poll_flush_cipher 出错前会先重置 tx_offset，故在轮询前后同时记录已写出水位。
                    let mut sent_terminate = false;
                    let flush = poll_fn(|cx| {
                        if self.tx_offset >= terminate_cipher_end {
                            sent_terminate = true;
                        }
                        let res = self.poll_flush_cipher(cx);
                        if self.tx_offset >= terminate_cipher_end
                            || res.is_ready() && matches!(res, Poll::Ready(Ok(())))
                        {
                            sent_terminate = true;
                        }
                        res
                    })
                    .await;
                    let flush = match flush {
                        Err(err) if sent_terminate && crate::transport::peer_disconnected(&err) => {
                            self.io.cancel_raw();
                            Ok(())
                        }
                        Err(err) => {
                            self.io.cancel_raw();
                            Err(err)
                        }
                        Ok(()) => Ok(()),
                    };
                    return crate::transport::finish_close(flush, self.io.close_raw().await);
                }
                Ok(None) => {}
                Err(err) => {
                    self.io.cancel_raw();
                    return crate::transport::finish_close(Err(err), self.io.close_raw().await);
                }
            }
        }

        let terminate = poll_fn(|cx| self.poll_send_ring(cx, &mut tx, true)).await;
        let close = if terminate.is_ok() {
            self.close_driver().await
        } else {
            self.cancel_in_flight();
            self.close_driver().await
        };
        crate::transport::finish_close(terminate, close)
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
        block_writes: bool,
        direct_rx: Vec<u8>,
        direct_pos: usize,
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
            if self.block_writes {
                return Poll::Pending;
            }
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

        fn direct_raw_rx(&self) -> &[u8] {
            self.direct_rx.get(self.direct_pos..).unwrap_or_default()
        }

        fn direct_raw_rx_mut(&mut self) -> Option<&mut [u8]> {
            if self.direct_pos < self.direct_rx.len() {
                self.direct_rx.get_mut(self.direct_pos..)
            } else {
                None
            }
        }

        fn advance_direct_raw_rx(&mut self, n: usize) {
            self.direct_pos = self.direct_pos.saturating_add(n).min(self.direct_rx.len());
            if self.direct_pos >= self.direct_rx.len() {
                self.direct_rx.clear();
                self.direct_pos = 0;
            }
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
                let vec = buf.as_mut().unwrap();
                if vec.len() < end {
                    vec.resize(end, 0);
                }
                let mut dst = vec.get_mut(start..end).unwrap();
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

            // 非合包直连模式下若服务端未协商 "postgresql" ALPN，须在向网络刷出 ClientFinished 前即拦截（仅写过 1 次 ClientHello）。
            let mut no_alpn_server_cfg = (*server).clone();
            no_alpn_server_cfg.alpn_protocols.clear();
            let no_alpn_server = Arc::new(no_alpn_server_cfg);
            let raw_no_alpn = MockRawStream {
                server: Some(rustls::ServerConnection::new(no_alpn_server).unwrap()),
                ..MockRawStream::default()
            };
            let mut drv_no_alpn = UnbufferedTlsDriver {
                io: raw_no_alpn,
                tls: Box::new(
                    UnbufferedClientConnection::new(tls.config.clone(), tls.server_name.clone())
                        .unwrap(),
                ),
                bufs: CipherBuffers {
                    rx_cipher: Some(Vec::new()),
                    pending_ctrl_tx: Vec::new(),
                    tx_cipher: Some(Vec::new()),
                    tx_gather: Vec::new(),
                    startup_zeroize: true,
                },
                rx_start: 0,
                rx_end: 0,
                rx_read_window: 4096,
                rx_window: 4096,
                direct_plain: None,
                pending_plain: Zeroizing::new(Vec::new()),
                tx_offset: 0,
                tx_len: 0,
                tx_limit: None,
                pending_tx_done: false,
                tls_may_have_rx: false,
                in_place_hs_len: 0,
                handshake_done: false,
                peer_closed: false,
                cancelled: false,
                info: TlsInfo {
                    negotiation: TlsNegotiation::Direct,
                    cipher_suite: rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                    key_exchange_group: NamedGroup::MLKEM1024,
                    channel_binding_available: false,
                },
                leaf_cert_digest: None,
            };
            let err = drv_no_alpn
                .complete_handshake(TlsNegotiation::Direct)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Authentication(_)));
            assert_eq!(
                drv_no_alpn.io.write_calls, 1,
                "ALPN 不匹配时严禁在校验前向网络刷出第二飞包（mTLS 身份或 ClientFinished）"
            );

            // 全双工写满阻塞（poll_write_raw_vec -> Poll::Pending）期间收到服务端 KeyUpdate + 后续应用数据记录时，
            // poll_recv_into 必须正常解密交付后续应用数据以打破全双工死锁。
            let raw_ku = MockRawStream {
                server: Some(rustls::ServerConnection::new(server.clone()).unwrap()),
                ..MockRawStream::default()
            };
            let mut drv_ku = UnbufferedTlsDriver::connect(raw_ku, &tls, 4096)
                .await
                .unwrap();
            drv_ku.finish_startup();
            {
                use std::io::Write as _;
                let peer = drv_ku.io.server.as_mut().unwrap();
                peer.refresh_traffic_keys().unwrap();
                peer.writer().write_all(b"Z\0\0\0\x05I").unwrap();
            }
            drv_ku.io.block_writes = true;
            let mut rx_buf = RxBuffer::new(4096, 65536, true).unwrap();
            rx_buf.finish_startup();
            let mut cx = Context::from_waker(Waker::noop());
            let recv_res = drv_ku.poll_recv_into(&mut cx, &mut rx_buf);
            assert!(matches!(recv_res, Poll::Ready(Ok(6))));
            assert!(rx_buf.has_complete_frame().unwrap());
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
            bufs: CipherBuffers {
                rx_cipher: Some(vec![0_u8; rx_window]),
                pending_ctrl_tx: Vec::new(),
                tx_cipher: Some(Vec::new()),
                tx_gather: Vec::new(),
                startup_zeroize: true,
            },
            rx_start: 0,
            rx_end: 0,
            rx_window,
            rx_read_window: rx_window,
            direct_plain: None,
            pending_plain: Zeroizing::new(Vec::new()),
            tx_offset: 0,
            tx_len: 0,
            tx_limit: None,
            pending_tx_done: false,
            handshake_done: false,
            tls_may_have_rx: false,
            in_place_hs_len: 0,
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
        fits.bufs.tx_cipher = None;
        fits.tx_len = 256;
        fits.tx_offset = 64;
        // 用 rustls 的真实 EncodeTlsData 输出检验在途写与并行控制队列的合并记账。
        assert!(matches!(
            fits.step_tls_state(&mut cx, &mut rx, false),
            Ok(StepOutcome::NeedFlushCipher(0))
        ));
        assert!(fits.io.write_calls > 0);
        assert!(!fits.bufs.pending_ctrl_tx.is_empty());
        assert_eq!(
            fits.cipher_room() + fits.bufs.pending_ctrl_tx.len() + 192,
            4096
        );

        let mut full = make_test_driver(4096);
        full.tx_limit = NonZeroUsize::new(256);
        full.bufs.tx_cipher = None;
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
        assert!(tr.driver.bufs.pending_ctrl_tx.is_empty());
    }

    #[test]
    fn poll_recv_into_does_not_block_behind_in_flight_app_send_and_header_compacts() {
        let mut drv = make_test_driver(16 * 1024);
        // 1. 模拟应用密文在途（tx_cipher == None 且 pending_tx_done == false），
        // poll_recv_into 绝不能阻塞在 poll_flush_cipher，必须立刻武装底层读。
        drv.bufs.tx_cipher = None;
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
        if let Some(buf) = drv.bufs.rx_cipher.as_mut()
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
        drv.bufs.rx_cipher = Some(vec![0_u8; 256 * 1024]);
        drv.bufs.tx_cipher = Some(vec![0_u8; 256 * 1024]);
        drv.tx_offset = 0;
        drv.tx_len = 0;
        drv.pending_plain = Zeroizing::new(Vec::with_capacity(16 * 1024));
        drv.bufs.pending_ctrl_tx = Vec::with_capacity(16 * 1024);
        drv.trim_driver();
        assert!(drv.bufs.rx_cipher.as_ref().unwrap().capacity() <= 32 * 1024);
        assert!(drv.bufs.tx_cipher.as_ref().unwrap().capacity() <= DEFAULT_CIPHER_TX_LIMIT * 2);
        assert_eq!(drv.pending_plain.capacity(), 0);
        assert_eq!(drv.bufs.pending_ctrl_tx.capacity(), 0);

        // 4. cancel_in_flight() 置位 cancelled 后，close_driver 绝不再尝试写出 close_notify。
        drv.bufs.pending_ctrl_tx.extend_from_slice(b"ctrl");
        drv.cancel_in_flight();
        assert!(drv.cancelled);
        assert!(drv.bufs.pending_ctrl_tx.is_empty());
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
        drv.bufs.rx_cipher = Some(vec![0_u8; TLS_RX_INITIAL_WINDOW]);
        drv.rx_read_window = TLS_RX_INITIAL_WINDOW;
        let mut cx = Context::from_waker(Waker::noop());

        // 握手未完成时，即使遇到跨记录尾部余量不足也不提前扩窗，保持握手读窗精简。
        if let Some(buf) = drv.bufs.rx_cipher.as_mut()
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
        if let Some(buf) = drv.bufs.rx_cipher.as_mut()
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
        drv.bufs.rx_cipher.as_mut().unwrap().fill(0x5A);
        drv.rx_start = 4;
        drv.rx_end = 20;
        drv.discard_rx_cipher(12);
        assert_eq!(drv.rx_start, 16);
        assert_eq!(
            drv.bufs.rx_cipher.as_ref().unwrap().get(4..16),
            Some([0_u8; 12].as_slice())
        );
        assert_eq!(
            drv.bufs.rx_cipher.as_ref().unwrap().get(16..20),
            Some([0x5A_u8; 4].as_slice())
        );

        drv.finish_startup();
        drv.discard_rx_cipher(4);
        assert_eq!((drv.rx_start, drv.rx_end), (0, 0));
        assert_eq!(
            drv.bufs.rx_cipher.as_ref().unwrap().get(16..20),
            Some([0x5A_u8; 4].as_slice())
        );
    }

    #[test]
    fn non_tls_five_byte_header_forwards_immediately_to_rustls_rejection() {
        // 非 TLS 5 字节头（如明文 HTTP 响应或 PostgreSQL ErrorResponse）必须立即放行给 rustls 报错，不得苦等数万字节。
        assert!(
            UnbufferedTlsDriver::<MockRawStream>::slice_next_complete_record_len(b"HTTP/")
                .is_some()
        );
        assert!(
            UnbufferedTlsDriver::<MockRawStream>::slice_next_complete_record_len(&[
                b'E', 0x00, 0x00, 0x04, 0x00
            ])
            .is_some()
        );
        // 合法但尚未收齐载荷的 TLS 1.3 应用记录头仍返回 None 等待完整记录。
        assert_eq!(
            UnbufferedTlsDriver::<MockRawStream>::slice_next_complete_record_len(&[
                0x17, 0x03, 0x03, 0x01, 0x00
            ]),
            None
        );
    }

    #[test]
    fn post_encrypt_key_update_rotates_control_record_ahead_of_application_ciphertext() {
        let mut buf = b"PREFIX|NEW_KEY_APP".to_vec();
        let pre_encrypt_len = b"PREFIX|".len();
        let app_end = buf.len();
        buf.extend_from_slice(b"<OLD_KEY_KU>");
        let ku_len = b"<OLD_KEY_KU>".len();
        rotate_key_update_before_app(&mut buf, pre_encrypt_len, app_end, ku_len).unwrap();
        assert_eq!(buf.as_slice(), b"PREFIX|<OLD_KEY_KU>NEW_KEY_APP");

        // 使用真实 rustls EncodeTlsData 验证出站控制记录在应用记录前保序插入与预算门控。
        let mut drv = make_test_driver(TLS_RX_INITIAL_WINDOW);
        let mut tx_buf = b"PREV_REC|APP_REC".to_vec();
        let pre_len = b"PREV_REC|".len();
        let mut tx_len = tx_buf.len();
        let mut pending_done = false;
        let UnbufferedStatus { state, .. } = drv.tls.process_tls_records(&mut []);
        let enc = match state.unwrap() {
            ConnectionState::EncodeTlsData(enc) => Some(enc),
            _ => None,
        }
        .unwrap();
        prepend_post_encrypt_key_update(
            enc,
            &mut tx_buf,
            pre_len,
            &mut tx_len,
            &mut pending_done,
            None,
        )
        .unwrap();
        assert!(pending_done);
        assert!(tx_len > b"PREV_REC|APP_REC".len());
        assert_eq!(tx_buf.get(..pre_len), Some(b"PREV_REC|".as_slice()));
        assert_eq!(
            tx_buf.get(tx_len - b"APP_REC".len()..tx_len),
            Some(b"APP_REC".as_slice())
        );

        // 预算不足以容纳排队控制记录时显式返回 Error::Limit。
        let mut tight_drv = make_test_driver(TLS_RX_INITIAL_WINDOW);
        let mut tight_buf = b"APP".to_vec();
        let mut tight_len = tight_buf.len();
        let mut tight_done = false;
        let UnbufferedStatus { state: s2, .. } = tight_drv.tls.process_tls_records(&mut []);
        let enc2 = match s2.unwrap() {
            ConnectionState::EncodeTlsData(enc) => Some(enc),
            _ => None,
        }
        .unwrap();
        assert!(matches!(
            prepend_post_encrypt_key_update(
                enc2,
                &mut tight_buf,
                0,
                &mut tight_len,
                &mut tight_done,
                NonZeroUsize::new(32),
            ),
            Err(Error::Limit(_))
        ));

        // 启动阶段 cancel_in_flight 清零 rx_cipher 与 tx_cipher。
        let mut cancel_drv = make_test_driver(32);
        cancel_drv.bufs.rx_cipher = Some(vec![0xAA; 16]);
        cancel_drv.bufs.tx_cipher = Some(vec![0xBB; 16]);
        cancel_drv.bufs.pending_ctrl_tx = vec![0xCC; 8];
        cancel_drv.cancel_in_flight();
        assert!(cancel_drv.bufs.rx_cipher.as_ref().unwrap().is_empty());
        assert!(cancel_drv.bufs.tx_cipher.as_ref().unwrap().is_empty());
        assert!(cancel_drv.bufs.pending_ctrl_tx.is_empty());

        // 单外层记录喂入与原地握手重组长度推进不变量（覆盖同记录多握手消息返回 EncodeTlsData 场景）。
        let rec1 = [0x16_u8, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        let rec2 = [0x16_u8, 0x03, 0x03, 0x00, 0x03, 5, 6, 7];
        let partial = [0x16_u8, 0x03, 0x03, 0x00, 0x08, 9, 10];
        let combined = [&rec1[..], &rec2[..], &partial[..]].concat();
        // 排空阶段（allow_new_outer == false）严格只传入已原地重组前缀。
        assert_eq!(single_record_feed_len(&combined, 0, false), Some(0));
        assert_eq!(
            single_record_feed_len(&combined, rec1.len(), false),
            Some(rec1.len())
        );
        // 喂入阶段（allow_new_outer == true）严格只追加单条完整外层记录，消除多记录 O(K²) 扫描与 EncodeTlsData 偏移失步。
        assert_eq!(single_record_feed_len(&combined, 0, true), Some(rec1.len()));
        assert_eq!(
            single_record_feed_len(&combined, rec1.len(), true),
            Some(rec1.len() + rec2.len())
        );
        assert_eq!(
            single_record_feed_len(&combined, rec1.len() + rec2.len(), true),
            None
        );

        // 模拟单条外层记录打包 [ServerFinished, NewSessionTicket] 返回 (discard = 0, Ok(EncodeTlsData)) 时，
        // update_hs_len_after_step 精确保留整条外层记录偏移 rec1.len()（与 hs_deframer.outer_discard 严格一致）。
        let mut enc_drv = make_test_driver(TLS_RX_INITIAL_WINDOW);
        let UnbufferedStatus {
            state: enc_state, ..
        } = enc_drv.tls.process_tls_records(&mut []);
        assert!(matches!(enc_state, Ok(ConnectionState::EncodeTlsData(_))));
        assert_eq!(
            update_hs_len_after_step(rec1.len(), 0, &enc_state),
            rec1.len()
        );
        drop(enc_state);

        let blocked: Result<
            ConnectionState<'_, '_, rustls::client::ClientConnectionData>,
            rustls::Error,
        > = Ok(ConnectionState::BlockedHandshake);
        assert_eq!(
            update_hs_len_after_step(rec1.len(), 0, &blocked),
            rec1.len()
        );
        assert_eq!(
            update_hs_len_after_step(rec1.len() + rec2.len(), rec1.len() + rec2.len(), &blocked),
            0
        );

        // direct_raw_rx 持有完整尾随记录时 poll_read_more_cipher 零拷贝立即返回 Ready，绝不误挂底层 poll_read_cipher 死锁；
        // 仅含半条记录时则转存至 rx_cipher 并继续向底层请求补齐尾字节。
        let mut multishot_drv = make_test_driver(TLS_RX_INITIAL_WINDOW);
        multishot_drv.rx_start = 0;
        multishot_drv.rx_end = 0;
        multishot_drv.io.direct_rx = vec![0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            multishot_drv.poll_read_more_cipher(&mut cx),
            Poll::Ready(Ok(9))
        ));
        assert_eq!(multishot_drv.io.read_calls, 0);
        assert_eq!(multishot_drv.rx_end, 0);

        multishot_drv.io.direct_rx = vec![0x17, 0x03, 0x03, 0x00, 0x10, 1, 2];
        multishot_drv.io.direct_pos = 0;
        assert!(matches!(
            multishot_drv.poll_read_more_cipher(&mut cx),
            Poll::Pending
        ));
        assert_eq!(multishot_drv.io.read_calls, 1);
        assert_eq!(multishot_drv.rx_end, 7);
        assert!(multishot_drv.io.direct_raw_rx().is_empty());

        // cipher_room_parts 严格同时扣除在途未确认密文与排队控制密文，不突破 send_buffer_limit。
        assert_eq!(
            cipher_room_parts(NonZeroUsize::new(256), 10, 250, 4),
            256 - (250 - 10) - 4
        );
    }
}
