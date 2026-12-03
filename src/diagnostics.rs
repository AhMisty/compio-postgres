//! 当前线程的诊断计数，仅在启用 `diagnostics` 特性时记录。
//!
//! 计数不参与协议、限额或复用决策，专用于排障与基准归因。

use std::cell::Cell;

macro_rules! counters {
    ($($(#[$doc:meta])* $field:ident,)*) => {
        /// 当前线程累计的诊断计数快照，可通过 [`Self::delta`] 计算区间增量。
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct Counters {
            $($(#[$doc])* pub $field: u64,)*
            /// 任一计数发生 `u64` 饱和溢出时置 `true`。
            pub overflowed: bool,
        }

        struct CounterCells {
            $($field: Cell<u64>,)*
            overflowed: Cell<bool>,
        }

        impl CounterCells {
            const fn new() -> Self {
                Self {
                    $($field: Cell::new(0),)*
                    overflowed: Cell::new(false),
                }
            }

            #[inline]
            fn snapshot(&self) -> Counters {
                Counters {
                    $($field: self.$field.get(),)*
                    overflowed: self.overflowed.get(),
                }
            }
        }

        impl Counters {
            /// 计算同一线程前后两次快照的差值；任一快照溢出或逆序时返回 `None`。
            pub fn delta(self, before: Self) -> Option<Self> {
                if self.overflowed || before.overflowed {
                    return None;
                }
                Some(Self {
                    $($field: self.$field.checked_sub(before.$field)?,)*
                    overflowed: false,
                })
            }
        }
    };
}

counters! {
    /// 接收帧轮询次数，含缓冲区已有完整帧时的快速命中。
    frame_polls,
    /// 完成式驱动发送尝试次数（含 Unix 乐观非阻塞直写与异步提交）。
    completion_send_attempts,
    /// 完成式发送成功次数（含部分写）。
    completion_send_successes,
    /// 完成式发送成功字节数。
    completion_bytes_sent,
    /// 完成式接收提交尝试次数（含多发射接收）。
    completion_receive_attempts,
    /// 完成式接收成功次数。
    completion_receive_successes,
    /// 完成式接收成功字节数。
    completion_bytes_received,
    /// Unix 就绪式非阻塞发送系统调用次数。
    readiness_send_attempts,
    /// Unix 就绪式非阻塞发送遇到 `WouldBlock` 登记等待的次数。
    readiness_send_would_block,
    /// Unix 就绪式发送成功字节数。
    readiness_bytes_sent,
    /// Unix 就绪式非阻塞接收系统调用次数。
    readiness_receive_attempts,
    /// Unix 就绪式非阻塞接收遇到 `WouldBlock` 登记等待的次数。
    readiness_receive_would_block,
    /// Unix 就绪式接收成功字节数。
    readiness_bytes_received,
    /// TLS 明文写入字节数。
    tls_plaintext_written,
    /// TLS 解密得到的明文字节数。
    tls_plaintext_received,
    /// 协作调度额度耗尽后主动让出 worker 的次数。
    cooperative_yields,
    /// 已解析并交付给协议层的服务端帧数。
    backend_frames,
    /// 接收缓冲压缩时搬移的未读尾部字节数。
    rx_bytes_compacted,
    /// 发送环向底层驱动提交发送槽位的次数。
    tx_ring_submissions,
    /// 复制到拥有型结果批次的字段字节数。
    owned_field_bytes_copied,
    /// 编码前端请求时写入的参数字节数。
    frontend_parameter_bytes_copied,
    /// 写入 `COPY IN` 载荷的字节数。
    copy_in_payload_bytes,
    /// 交付给调用方的 `COPY OUT` 数据块数。
    copy_out_chunks_delivered,
    /// 交付给调用方的 `COPY OUT` 载荷字节数。
    copy_out_payload_bytes_delivered,
    /// 批式派发器唤醒 worker 的次数。
    dispatcher_worker_wakes,
    /// 批式派发器唤醒调用方回复等待者的次数。
    dispatcher_reply_wakes,
}

thread_local! {
    static COUNTERS: CounterCells = const { CounterCells::new() };
}

/// 读取当前线程的诊断计数快照。
pub fn snapshot() -> Counters {
    COUNTERS.with(CounterCells::snapshot)
}

#[cold]
#[inline(never)]
fn saturate_overflow(cell: &Cell<u64>, overflow: &Cell<bool>) {
    cell.set(u64::MAX);
    overflow.set(true);
}

#[inline]
fn add(cell: &Cell<u64>, amount: usize, overflow: &Cell<bool>) {
    if let Some(next) = u64::try_from(amount)
        .ok()
        .and_then(|n| cell.get().checked_add(n))
    {
        cell.set(next);
    } else {
        saturate_overflow(cell, overflow);
    }
}

#[inline]
pub(crate) fn frame_poll() {
    COUNTERS.with(|c| add(&c.frame_polls, 1, &c.overflowed));
}

#[inline]
pub(crate) fn completion_send_attempt() {
    COUNTERS.with(|c| add(&c.completion_send_attempts, 1, &c.overflowed));
}

#[inline]
pub(crate) fn completion_sent(n: usize) {
    COUNTERS.with(|c| {
        add(&c.completion_send_successes, 1, &c.overflowed);
        add(&c.completion_bytes_sent, n, &c.overflowed);
    });
}

#[inline]
pub(crate) fn completion_receive_attempt() {
    COUNTERS.with(|c| add(&c.completion_receive_attempts, 1, &c.overflowed));
}

#[inline]
pub(crate) fn completion_received(n: usize) {
    COUNTERS.with(|c| {
        add(&c.completion_receive_successes, 1, &c.overflowed);
        add(&c.completion_bytes_received, n, &c.overflowed);
    });
}

#[cfg(unix)]
#[inline]
pub(crate) fn readiness_send_attempt() {
    COUNTERS.with(|c| add(&c.readiness_send_attempts, 1, &c.overflowed));
}

#[cfg(unix)]
#[inline]
pub(crate) fn readiness_send_would_block() {
    COUNTERS.with(|c| add(&c.readiness_send_would_block, 1, &c.overflowed));
}

#[cfg(unix)]
#[inline]
pub(crate) fn readiness_sent(n: usize) {
    COUNTERS.with(|c| add(&c.readiness_bytes_sent, n, &c.overflowed));
}

#[cfg(unix)]
#[inline]
pub(crate) fn readiness_receive_attempt() {
    COUNTERS.with(|c| add(&c.readiness_receive_attempts, 1, &c.overflowed));
}

#[cfg(unix)]
#[inline]
pub(crate) fn readiness_receive_would_block() {
    COUNTERS.with(|c| add(&c.readiness_receive_would_block, 1, &c.overflowed));
}

#[cfg(unix)]
#[inline]
pub(crate) fn readiness_received(n: usize) {
    COUNTERS.with(|c| add(&c.readiness_bytes_received, n, &c.overflowed));
}

#[cfg(feature = "tls-custom")]
#[inline]
pub(crate) fn tls_written(n: usize) {
    COUNTERS.with(|c| add(&c.tls_plaintext_written, n, &c.overflowed));
}

#[cfg(feature = "tls-custom")]
#[inline]
pub(crate) fn tls_received(n: usize) {
    COUNTERS.with(|c| add(&c.tls_plaintext_received, n, &c.overflowed));
}

#[inline]
pub(crate) fn cooperative_yield() {
    COUNTERS.with(|c| add(&c.cooperative_yields, 1, &c.overflowed));
}

#[inline]
pub(crate) fn frame() {
    COUNTERS.with(|c| add(&c.backend_frames, 1, &c.overflowed));
}

#[inline]
pub(crate) fn compact(n: usize) {
    COUNTERS.with(|c| add(&c.rx_bytes_compacted, n, &c.overflowed));
}

#[inline]
pub(crate) fn tx_ring_submission() {
    COUNTERS.with(|c| add(&c.tx_ring_submissions, 1, &c.overflowed));
}

#[inline]
pub(crate) fn owned_copy(n: usize) {
    COUNTERS.with(|c| add(&c.owned_field_bytes_copied, n, &c.overflowed));
}

#[inline]
pub(crate) fn parameter_copy(n: usize) {
    COUNTERS.with(|c| add(&c.frontend_parameter_bytes_copied, n, &c.overflowed));
}

#[inline]
pub(crate) fn copy_in(n: usize) {
    COUNTERS.with(|c| add(&c.copy_in_payload_bytes, n, &c.overflowed));
}

#[inline]
pub(crate) fn copy_out_chunk(n: usize) {
    COUNTERS.with(|c| {
        add(&c.copy_out_chunks_delivered, 1, &c.overflowed);
        add(&c.copy_out_payload_bytes_delivered, n, &c.overflowed);
    });
}

#[cfg(feature = "service")]
#[inline]
pub(crate) fn dispatcher_worker_wake() {
    COUNTERS.with(|c| add(&c.dispatcher_worker_wakes, 1, &c.overflowed));
}

#[cfg(feature = "service")]
#[inline]
pub(crate) fn dispatcher_reply_wake() {
    COUNTERS.with(|c| add(&c.dispatcher_reply_wakes, 1, &c.overflowed));
}
