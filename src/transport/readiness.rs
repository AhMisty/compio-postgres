//! 跨平台 Unix 非阻塞乐观就绪式驱动（覆盖 Linux、macOS 与 BSD，与完成式驱动共享全部帧状态机与无缓冲 TLS 状态机）。
//!
//! 读写路径先执行一次乐观非阻塞系统调用，遇到 `WouldBlock` 才经 Compio `PollFd` 登记就绪等待；
//! 任何非 `Interrupted` 的就绪结果（含错误）都会立即清除等待标志。

#![cfg(unix)]

use std::{
    fmt,
    io::{self, Read as _},
    task::{Context, Poll, ready},
};

use compio::runtime::fd::PollFd;
use socket2::Socket;

#[cfg(feature = "tls-custom")]
use crate::transport::RawStreamDriver;
use crate::{
    Error,
    transport::{
        ByteDriver,
        completion::{NativeStream, send_flags},
        rx_buffer::RxBuffer,
        tx_ring::TxRing,
    },
};

/// 跨 Unix 平台非阻塞就绪式套接字驱动。
///
/// `fd` 声明在 `stream` 之前，确保析构或取消时先释放 `PollFd` 的 `SharedFd` 引用并注销内核就绪监听，再释放底层流。
pub struct ReadinessDriver<S: NativeStream> {
    fd: Option<PollFd<Socket>>,
    read_waiting: bool,
    write_waiting: bool,
    stream: S,
}

impl<S: NativeStream> fmt::Debug for ReadinessDriver<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadinessDriver")
            .field("read_waiting", &self.read_waiting)
            .field("write_waiting", &self.write_waiting)
            .finish_non_exhaustive()
    }
}

impl<S: NativeStream> ReadinessDriver<S> {
    /// 将已连接的原生流设为非阻塞模式并绑定 `PollFd`。
    pub(crate) fn new(stream: S) -> io::Result<Self> {
        let shared = stream.to_shared_fd();
        #[cfg(target_vendor = "apple")]
        shared.set_nosigpipe(true)?;
        shared.set_nonblocking(true)?;
        Ok(Self {
            fd: Some(PollFd::from_shared_fd(shared)?),
            read_waiting: false,
            write_waiting: false,
            stream,
        })
    }
}

/// 统一就绪等待与非阻塞操作循环；任何非 `Interrupted` 的 `poll_ready` 完成均立刻清除 `waiting`。
#[inline]
fn poll_with<R>(
    fd: &PollFd<Socket>,
    waiting: &mut bool,
    cx: &mut Context<'_>,
    mut poll_ready: impl FnMut(&PollFd<Socket>, &mut Context<'_>) -> Poll<io::Result<()>>,
    mut operate: impl FnMut(&Socket) -> io::Result<R>,
    on_would_block: impl Fn(),
) -> Poll<io::Result<R>> {
    loop {
        if *waiting {
            match ready!(poll_ready(fd, cx)) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => {
                    // 无论成功或错误，本次就绪注册已被消费，必须先清零再上抛。
                    *waiting = false;
                    result?;
                }
            }
        }
        match operate(fd) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                on_would_block();
                *waiting = true;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return Poll::Ready(result),
        }
    }
}

#[cfg(feature = "tls-custom")]
impl<S: NativeStream> RawStreamDriver for ReadinessDriver<S> {
    #[inline]
    fn poll_write_raw_vec(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Vec<u8>>,
        offset: &mut usize,
        end: usize,
    ) -> Poll<Result<(), Error>> {
        let Some(fd) = self.fd.as_ref() else {
            return Poll::Ready(Err(Error::Broken));
        };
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
        let flags = send_flags().bits().cast_signed();
        match poll_with(
            fd,
            &mut self.write_waiting,
            cx,
            PollFd::poll_write_ready,
            |socket| {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::readiness_send_attempt();
                socket.send_with_flags(slice, flags)
            },
            || {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::readiness_send_would_block();
            },
        ) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => Poll::Ready(Err(Error::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "socket closed during write",
            )))),
            Poll::Ready(Ok(n)) => {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::readiness_sent(n);
                *offset = offset.saturating_add(n);
                if *offset < clamped_end {
                    // 部分写出表明内核发送缓冲已满，直接等待写就绪，避免下轮必返 EAGAIN 的冗余系统调用。
                    self.write_waiting = true;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(Error::Io(err))),
        }
    }

    #[inline]
    fn has_pending_rx(&self) -> bool {
        false
    }

    #[inline]
    fn poll_rx_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if !self.read_waiting {
            return Poll::Ready(Ok(()));
        }
        let Some(fd) = self.fd.as_ref() else {
            return Poll::Ready(Err(Error::Broken));
        };
        loop {
            match ready!(fd.poll_read_ready(cx)) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => {
                    self.read_waiting = false;
                    return Poll::Ready(result.map_err(Error::Io));
                }
            }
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
        let Some(fd) = self.fd.as_ref() else {
            return Poll::Ready(Err(Error::Broken));
        };
        let Some(vec) = buf.as_deref_mut() else {
            return Poll::Ready(Err(Error::InvalidInput("missing read buffer")));
        };
        let Some(dst) = vec.get_mut(start..end) else {
            return Poll::Ready(Err(Error::InvalidInput("invalid read slice bounds")));
        };
        if <[u8]>::is_empty(dst) {
            return Poll::Ready(Ok(0));
        }
        match poll_with(
            fd,
            &mut self.read_waiting,
            cx,
            PollFd::poll_read_ready,
            |mut socket| {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::readiness_receive_attempt();
                socket.read(dst)
            },
            || {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::readiness_receive_would_block();
            },
        ) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => {
                #[cfg(feature = "diagnostics")]
                if n > 0 {
                    crate::diagnostics::readiness_received(n);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(Error::Io(err))),
        }
    }

    #[inline]
    fn cancel_raw(&mut self) {
        ByteDriver::cancel_in_flight(self);
    }

    fn close_raw(self) -> impl Future<Output = Result<(), Error>> {
        ByteDriver::close_driver(self)
    }
}

impl<S: NativeStream> ByteDriver for ReadinessDriver<S> {
    async fn send_sensitive(&mut self, packet: zeroize::Zeroizing<Vec<u8>>) -> Result<(), Error> {
        super::send_borrowed_sensitive(self, packet).await
    }

    fn poll_send_ring(
        &mut self,
        cx: &mut Context<'_>,
        tx: &mut TxRing,
        promote_ready: bool,
    ) -> Poll<Result<(), Error>> {
        let Some(fd) = self.fd.as_ref() else {
            return Poll::Ready(Err(Error::Broken));
        };
        let flags = send_flags().bits().cast_signed();
        loop {
            if tx.has_multiple_send_slices(promote_ready) {
                let (iovs, count, total) = tx.peek_iovecs(promote_ready);
                let slices = iovs.get(..count).unwrap_or_default();
                let result = ready!(poll_with(
                    fd,
                    &mut self.write_waiting,
                    cx,
                    PollFd::poll_write_ready,
                    |socket| {
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::readiness_send_attempt();
                        socket.send_vectored_with_flags(slices, flags)
                    },
                    || {
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::readiness_send_would_block();
                    },
                ));
                match result {
                    Ok(0) => {
                        return Poll::Ready(Err(Error::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "socket closed while sending request",
                        ))));
                    }
                    Ok(n) => {
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::readiness_sent(n);
                        tx.advance_vectored(n);
                        if n < total {
                            self.write_waiting = true;
                        }
                        continue;
                    }
                    Err(err) => return Poll::Ready(Err(Error::Io(err))),
                }
            }
            let Some(slice) = tx.peek_for_send(promote_ready) else {
                return Poll::Ready(Ok(()));
            };
            let slice_len = slice.len();
            let result = ready!(poll_with(
                fd,
                &mut self.write_waiting,
                cx,
                PollFd::poll_write_ready,
                |socket| {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::readiness_send_attempt();
                    socket.send_with_flags(slice, flags)
                },
                || {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::readiness_send_would_block();
                },
            ));
            match result {
                Ok(0) => {
                    return Poll::Ready(Err(Error::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "socket closed while sending request",
                    ))));
                }
                Ok(n) => {
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::readiness_sent(n);
                    tx.advance_in_flight(n);
                    if n < slice_len {
                        self.write_waiting = true;
                    }
                }
                Err(err) => return Poll::Ready(Err(Error::Io(err))),
            }
        }
    }

    fn poll_recv_into(
        &mut self,
        cx: &mut Context<'_>,
        rx: &mut RxBuffer,
    ) -> Poll<Result<usize, Error>> {
        let Some(fd) = self.fd.as_ref() else {
            return Poll::Ready(Err(Error::Broken));
        };
        // 先确认读就绪再准备 RxBuffer 窗口，避免写完成或虚假唤醒期间重复执行 prepare_recv_window。
        if self.read_waiting {
            loop {
                match ready!(fd.poll_read_ready(cx)) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    result => {
                        self.read_waiting = false;
                        result.map_err(Error::Io)?;
                        break;
                    }
                }
            }
        }
        let dst = rx.prepare_recv_slice_mut()?;
        let result = ready!(poll_with(
            fd,
            &mut self.read_waiting,
            cx,
            PollFd::poll_read_ready,
            |mut socket| {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::readiness_receive_attempt();
                socket.read(dst)
            },
            || {
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::readiness_receive_would_block();
            },
        ));
        match result {
            Ok(n) => {
                rx.commit_recv_bytes(n);
                #[cfg(feature = "diagnostics")]
                if n > 0 {
                    crate::diagnostics::readiness_received(n);
                }
                Poll::Ready(Ok(n))
            }
            Err(err) => Poll::Ready(Err(Error::Io(err))),
        }
    }

    #[cold]
    fn cancel_in_flight(&mut self) {
        self.fd = None;
        self.read_waiting = false;
        self.write_waiting = false;
    }

    async fn close_driver(mut self) -> Result<(), Error> {
        self.cancel_in_flight();
        self.stream.close_native().await?;
        Ok(())
    }
}
