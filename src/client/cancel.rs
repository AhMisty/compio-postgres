//! 独立查询取消句柄与协议 3.2 变长取消通道（TCP / TLS / Unix）。

#[cfg(unix)]
use std::path::Path;
use std::{fmt, net::SocketAddr, sync::Arc};

use compio::net::TcpStream;
use zeroize::{Zeroize as _, Zeroizing};

#[cfg(feature = "tls-custom")]
use crate::transport::tls::{TlsConfig, UnbufferedTlsDriver};
use crate::{
    Error,
    config::{SendPolicy, WireLimits},
    transport::{ByteDriver, IoOwner, Transport, completion::CompletionDriver},
    wire::encode_cancel,
};

/// 取消密钥内部载荷：包裹于 `Arc` 内部，确保跨线程并发释放最后一个强引用时原子触发 `Drop` 清零，
/// 彻底消除外层 `Arc::get_mut` 的 TOCTOU 清零漏清竞态。
struct CancelKeyBytes {
    len: u16,
    bytes: [u8; crate::wire::MAX_CANCEL_KEY_LEN],
}

impl Drop for CancelKeyBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// 单次堆分配承载的共享取消密钥：释放最后一个强引用时原子原地清零密钥字节。
#[derive(Clone)]
pub(crate) struct CancelSecret(Arc<CancelKeyBytes>);

impl CancelSecret {
    pub(crate) fn from_slice(src: &[u8]) -> Self {
        let mut bytes = Zeroizing::new([0_u8; crate::wire::MAX_CANCEL_KEY_LEN]);
        let copy_len = src.len().min(bytes.len());
        if let (Some(dst), Some(slice)) = (bytes.get_mut(..copy_len), src.get(..copy_len)) {
            dst.copy_from_slice(slice);
        }
        Self(Arc::new(CancelKeyBytes {
            len: u16::try_from(copy_len).unwrap_or(u16::MAX),
            bytes: *bytes,
        }))
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        usize::from(self.0.len)
    }
}

impl std::ops::Deref for CancelSecret {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0.bytes.get(..self.len()).unwrap_or_default()
    }
}

/// 可跨线程克隆的查询取消凭证（释放最后一个引用时自动清零取消密钥）。
#[derive(Clone)]
pub struct CancelHandle {
    process_id: i32,
    secret_key: CancelSecret,
}

impl fmt::Debug for CancelHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelHandle")
            .field("process_id", &self.process_id)
            .field("secret_key_len", &self.secret_key.len())
            .finish()
    }
}

impl CancelHandle {
    pub(crate) fn new(process_id: i32, secret_key: CancelSecret) -> Self {
        Self {
            process_id,
            secret_key,
        }
    }

    /// 后端进程号。
    #[must_use]
    #[inline]
    pub const fn process_id(&self) -> i32 {
        self.process_id
    }

    /// 取消密钥字节长度（协议 3.2 下为 `4..=256` 字节，不暴露密钥明文）。
    #[must_use]
    #[inline]
    pub fn secret_key_len(&self) -> usize {
        self.secret_key.len()
    }

    /// 通过明文 TCP 向服务端发送一次独立 `CancelRequest`。
    pub async fn cancel_tcp(&self, endpoint: SocketAddr) -> Result<(), Error> {
        let transport = IoOwner::bind_io(async {
            let stream = TcpStream::connect(endpoint).await?;
            stream.set_nodelay(true)?;
            self.cancel_transport(CompletionDriver::new(stream))
        })
        .await?;
        self.send_cancel(transport).await
    }

    /// 通过 TLS 向服务端发送一次独立 `CancelRequest`（宽容对端处理完取消后不发 `close_notify` 直接断连）。
    #[cfg(feature = "tls-custom")]
    pub async fn cancel_tls(&self, endpoint: SocketAddr, tls: &TlsConfig) -> Result<(), Error> {
        let transport = IoOwner::bind_io(async {
            let stream = TcpStream::connect(endpoint).await?;
            stream.set_nodelay(true)?;
            let raw = CompletionDriver::new(stream);
            let driver = UnbufferedTlsDriver::connect(raw, tls, 18 * 1024).await?;
            self.cancel_transport(driver)
        })
        .await?;
        self.send_cancel(transport).await
    }

    /// 通过 Unix 域套接字向服务端发送一次独立 `CancelRequest`。
    #[cfg(unix)]
    pub async fn cancel_unix(&self, path: &Path) -> Result<(), Error> {
        let transport = IoOwner::bind_io(async {
            let stream = compio::net::UnixStream::connect(path).await?;
            self.cancel_transport(CompletionDriver::new(stream))
        })
        .await?;
        self.send_cancel(transport).await
    }

    fn cancel_transport<D: ByteDriver>(&self, driver: D) -> Result<Transport<D>, Error> {
        let limits = WireLimits {
            receive_capacity: 64,
            max_request_len: 12 + self.secret_key.len(),
            ..WireLimits::standard()
        };
        Transport::new(driver, limits, SendPolicy::BeforeBufferedRead, true, None)
    }

    async fn send_cancel<D: ByteDriver>(&self, mut transport: Transport<D>) -> Result<(), Error> {
        let mut packet = Zeroizing::new(Vec::new());
        let send = match encode_cancel(&mut packet, self.process_id, &self.secret_key) {
            Ok(()) => transport.send_sensitive(packet).await,
            Err(err) => Err(err),
        };
        let response = match send {
            Ok(()) => transport.wait_cancel_eof().await,
            Err(err) => Err(err),
        };
        let close = if response.is_ok() {
            transport.close().await
        } else {
            transport.close_local().await
        };
        if response.is_ok()
            && close
                .as_ref()
                .is_err_and(crate::transport::peer_disconnected)
        {
            return Ok(());
        }
        crate::transport::finish_close(response, close)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_handle_exposes_length_and_redacts_secret_in_debug() {
        for key_len in [4_usize, 32, crate::wire::MAX_CANCEL_KEY_LEN] {
            let secret = vec![0xA5_u8; key_len];
            let handle = CancelHandle::new(4242, CancelSecret::from_slice(&secret));
            assert_eq!(handle.process_id(), 4242);
            assert_eq!(handle.secret_key_len(), key_len);
            let dbg = format!("{handle:?}");
            assert!(dbg.contains("4242"));
            assert!(dbg.contains(&key_len.to_string()));
            assert!(!dbg.contains("165"));
            assert!(!dbg.contains("a5"));
            assert!(!dbg.contains("A5"));
        }
    }
}
