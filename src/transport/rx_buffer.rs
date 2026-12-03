//! 线性紧凑接收缓冲与帧头缓存。
//!
//! 设计不变量：
//! - 逻辑未读区间由 `start..end` 界定，底层 `buf.len()` 表示已初始化容量长度；
//!   消费完整帧或紧凑搬移时不把 `buf.len()` 清零，避免每次接收重复零填充整个接收窗口。
//! - 当存在已消费前缀且尾部剩余可用空间不足半窗或不足目标读取量时，执行 `copy_within`
//!   紧凑压缩，保证每次 `Recv` 维持大块连续接收窗口。
//! - 接收窗口严格按实际所需帧长与 `receive_capacity` 增长，避免单次大帧后持续零填充历史高水位。

use zeroize::Zeroize;

use crate::{
    Error,
    wire::{Frame, ProtocolError, frame_header},
};

/// 已校验的当前帧头坐标。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FrameExtent {
    tag: u8,
    end: usize,
}

impl FrameExtent {
    #[inline]
    pub(crate) const fn new(tag: u8, end: usize) -> Self {
        Self { tag, end }
    }

    #[inline]
    pub(crate) const fn tag(self) -> u8 {
        self.tag
    }

    #[inline]
    pub(crate) const fn end(self) -> usize {
        self.end
    }

    #[inline]
    pub(crate) const fn payload_len(self, start: usize) -> usize {
        self.end.saturating_sub(start.saturating_add(5))
    }
}

/// 缓存当前接收区头部的帧边界，避免重复解析 5 字节帧头。
#[derive(Debug, Default)]
struct FrameCache {
    extent: FrameExtent,
}

impl FrameCache {
    #[inline]
    fn clear(&mut self) {
        self.extent.end = 0;
    }

    #[inline]
    fn take(&mut self) -> Option<FrameExtent> {
        if self.extent.end == 0 {
            None
        } else {
            let ext = self.extent;
            self.extent.end = 0;
            Some(ext)
        }
    }

    #[inline]
    fn set(&mut self, extent: Option<FrameExtent>) {
        self.extent = extent.unwrap_or_default();
    }

    #[inline]
    fn shift_left(&mut self, delta: usize) {
        if self.extent.end != 0 {
            self.extent.end = self.extent.end.saturating_sub(delta);
        }
    }

    /// 若缓存中已有合法帧头则直接复用，否则解析 5 字节帧头；返回当前帧预期总结束偏移（可能大于 `end`）。
    #[inline]
    fn header(
        &mut self,
        buf: &[u8],
        start: usize,
        end: usize,
        max_frame_len: usize,
    ) -> Result<Option<FrameExtent>, ProtocolError> {
        if self.extent.end != 0 {
            return Ok(Some(self.extent));
        }
        let unread = buf.get(start..end).unwrap_or_default();
        let Some((tag, total)) = frame_header(unread, max_frame_len)? else {
            return Ok(None);
        };
        let frame_end = start
            .checked_add(total)
            .ok_or(ProtocolError::FrameTooLarge {
                actual: usize::MAX,
                max: max_frame_len,
            })?;
        self.extent = FrameExtent {
            tag,
            end: frame_end,
        };
        Ok(Some(self.extent))
    }
}

/// 单连接接收帧缓冲区（明文完成式、Unix 就绪式与 TLS 明文层共用）。
#[doc(hidden)]
#[derive(Debug)]
pub struct RxBuffer {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    receive_capacity: usize,
    max_frame_len: usize,
    frame_cache: FrameCache,
}

impl RxBuffer {
    /// 按建连配置的 `receive_capacity` 预分配线性接收缓冲（延迟分配模式传入 `lazy = true`）。
    pub(crate) fn new(
        receive_capacity: usize,
        max_frame_len: usize,
        lazy: bool,
    ) -> Result<Self, Error> {
        let mut buf = Vec::new();
        if !lazy {
            buf.try_reserve_exact(receive_capacity)?;
        }
        Ok(Self {
            buf,
            start: 0,
            end: 0,
            receive_capacity,
            max_frame_len,
            frame_cache: FrameCache::default(),
        })
    }

    /// 线性接收缓冲中是否存在尚未消费的字节。
    #[inline]
    pub(crate) fn has_unread(&self) -> bool {
        self.start < self.end
    }

    /// 返回当前逻辑读游标偏移。
    #[inline]
    pub(crate) fn start(&self) -> usize {
        self.start
    }

    #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
    #[inline]
    pub(crate) fn unread_len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    #[cfg(feature = "tls-custom")]
    #[inline]
    pub(crate) fn receive_capacity(&self) -> usize {
        self.receive_capacity
    }

    #[cfg(any(target_os = "linux", test))]
    #[inline]
    pub(crate) fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// 计算当前队首未完整帧还缺少多少字节才能完整（需先确保未读字节至少 5 字节）。
    #[cfg(any(target_os = "linux", test))]
    #[inline]
    pub(crate) fn partial_frame_needed_bytes(&mut self) -> Result<usize, Error> {
        let Some(ext) =
            self.frame_cache
                .header(&self.buf, self.start, self.end, self.max_frame_len)?
        else {
            return Ok(0);
        };
        Ok(ext.end.saturating_sub(self.end))
    }

    /// 当前接收缓冲中是否已经存在至少一条完整 PostgreSQL 协议帧。
    #[inline]
    pub(crate) fn has_complete_frame(&mut self) -> Result<bool, Error> {
        let Some(ext) =
            self.frame_cache
                .header(&self.buf, self.start, self.end, self.max_frame_len)?
        else {
            return Ok(false);
        };
        Ok(self.end >= ext.end)
    }

    /// 单次探测当前接收区队首是否已有完整帧并返回已校验坐标（避免二次查帧头且无借用冲突）。
    #[inline]
    pub(crate) fn peek_complete_frame_extent(&mut self) -> Result<Option<FrameExtent>, Error> {
        let Some(ext) =
            self.frame_cache
                .header(&self.buf, self.start, self.end, self.max_frame_len)?
        else {
            return Ok(None);
        };
        Ok((self.end >= ext.end).then_some(ext))
    }

    /// 校验 [`FrameExtent`] 对应切片范围是否完全落入当前已初始化缓冲区。
    #[inline]
    pub(crate) fn has_valid_frame_slice(&self, ext: FrameExtent) -> bool {
        self.start
            .checked_add(5)
            .is_some_and(|payload_start| payload_start <= ext.end && ext.end <= self.buf.len())
    }

    /// 按 [`Self::peek_complete_frame_extent`] 返回的坐标零复检借出完整帧。
    #[inline]
    pub(crate) fn slice_frame(&self, ext: FrameExtent) -> Result<Frame<'_>, Error> {
        let Some(payload_start) = self.start.checked_add(5) else {
            return Err(truncated_frame_header());
        };
        let Some(payload) = self.buf.get(payload_start..ext.end) else {
            return Err(truncated_frame_payload());
        };
        Ok(Frame {
            tag: ext.tag,
            payload,
        })
    }

    /// 借用当前就绪的完整帧（须在 [`Self::has_complete_frame`] 返回 `Ok(true)` 后调用，仅测试辅助）。
    #[cfg(test)]
    #[inline]
    pub(crate) fn current_frame(&mut self) -> Result<Option<Frame<'_>>, Error> {
        let Some(ext) = self.peek_complete_frame_extent()? else {
            return Ok(None);
        };
        self.slice_frame(ext).map(Some)
    }

    /// 基于已验证的 `frame_cache` 直接借出当前完整帧载荷后缀切片（跳过 `skip` 字节，零复检 `&self` 访问）。
    #[inline]
    pub(crate) fn current_frame_payload_cached(&self, skip: usize) -> Option<&[u8]> {
        let frame_end = self.frame_cache.extent.end;
        if frame_end == 0 || self.end < frame_end {
            return None;
        }
        let payload_start = self.start.checked_add(5)?.checked_add(skip)?;
        self.buf.get(payload_start..frame_end)
    }

    /// 消费当前完整帧，推进读游标并清空帧头缓存。
    #[inline]
    pub(crate) fn consume_frame(&mut self) -> Result<(), Error> {
        let end = self.frame_cache.extent.end;
        if end != 0 && self.end >= end {
            self.start = end;
            self.frame_cache.clear();
            if self.start == self.end {
                // 仅重置逻辑游标，保留底层已初始化容量，避免下一次接收重复零填充。
                self.start = 0;
                self.end = 0;
            }
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::frame();
            return Ok(());
        }
        self.consume_frame_slow()
    }

    /// 在单次原地借用中连续排空缓冲内全部就绪帧，返回是否由调用方主动停止（零 `Vec` 搬运、零额外 `DropGuard`）。
    ///
    /// 调用方须在外层安装 `DropGuard` 以在回调 panic 展开时毒化并重置接收缓冲。
    #[inline]
    pub(crate) fn drain_frames<F>(
        &mut self,
        max_diagnostic_bytes: usize,
        on_frame: &mut F,
    ) -> Result<bool, Error>
    where
        F: FnMut(Frame<'_>) -> super::DrainAction,
    {
        let start = self.start;
        let end = self.end;
        let max_frame_len = self.max_frame_len;
        let mut pending_ext = self.frame_cache.take();
        let mut stopped = false;
        let mut rx_err: Option<Error> = None;
        let mut pos = start;

        if let Some(slice) = self.buf.get(..end) {
            // 先在循环外剥离可能命中的首帧缓存，消除热循环每帧一次的 Option 分支。
            let mut enter_loop = true;
            if let Some(ext) = pending_ext.take() {
                if ext.end() > end {
                    pending_ext = Some(ext);
                    enter_loop = false;
                } else if let Some(payload) = slice.get(pos.saturating_add(5)..ext.end()) {
                    let tag = ext.tag();
                    if matches!(tag, b'E' | b'N') && payload.len() > max_diagnostic_bytes {
                        rx_err = Some(super::oversized_diagnostic(
                            Frame { tag, payload },
                            max_diagnostic_bytes,
                        ));
                        enter_loop = false;
                    } else {
                        match on_frame(Frame { tag, payload }) {
                            super::DrainAction::Continue => {
                                pos = ext.end();
                                #[cfg(feature = "diagnostics")]
                                crate::diagnostics::frame();
                            }
                            super::DrainAction::ConsumeAndStop => {
                                pos = ext.end();
                                #[cfg(feature = "diagnostics")]
                                crate::diagnostics::frame();
                                stopped = true;
                                enter_loop = false;
                            }
                            super::DrainAction::KeepAndStop => {
                                pending_ext = Some(ext);
                                stopped = true;
                                enter_loop = false;
                            }
                        }
                    }
                } else {
                    enter_loop = false;
                }
            }

            if enter_loop && let Some(mut unread) = slice.get(pos..) {
                let Some(max_payload_usize) = max_frame_len.checked_sub(5) else {
                    if let Err(err) = frame_header(unread, max_frame_len) {
                        rx_err = Some(Error::protocol(err));
                    }
                    unread = &[];
                    pos = end;
                    let _ = unread;
                    if pos >= end {
                        self.start = 0;
                        self.end = 0;
                        self.frame_cache.clear();
                    } else {
                        self.start = pos;
                        self.frame_cache.set(pending_ext);
                    }
                    if let Some(err) = rx_err {
                        return Err(err);
                    }
                    return Ok(stopped);
                };
                let max_payload_u32 = u32::try_from(max_payload_usize)
                    .unwrap_or(u32::MAX)
                    .min(0x7fff_fffb);
                let orig_unread_len = unread.len();

                while let Some((&[tag, b0, b1, b2, b3], after_hdr)) =
                    unread.split_first_chunk::<5>()
                {
                    let declared = u32::from_be_bytes([b0, b1, b2, b3]);
                    let payload_u32 = declared.wrapping_sub(4);
                    if payload_u32 > max_payload_u32 {
                        rx_err = Some(classify_bad_frame_len(declared, max_frame_len));
                        break;
                    }
                    let Ok(payload_len) = usize::try_from(payload_u32) else {
                        rx_err = Some(classify_bad_frame_len(declared, max_frame_len));
                        break;
                    };
                    let Some((payload, next_unread)) = after_hdr.split_at_checked(payload_len)
                    else {
                        let cur_pos = pos.saturating_add(orig_unread_len - unread.len());
                        let Some(fe) = cur_pos
                            .checked_add(5)
                            .and_then(|v| v.checked_add(payload_len))
                        else {
                            rx_err = Some(Error::protocol(ProtocolError::FrameTooLarge {
                                actual: usize::MAX,
                                max: max_frame_len,
                            }));
                            break;
                        };
                        pending_ext = Some(FrameExtent::new(tag, fe));
                        break;
                    };
                    if matches!(tag, b'E' | b'N') && payload.len() > max_diagnostic_bytes {
                        rx_err = Some(super::oversized_diagnostic(
                            Frame { tag, payload },
                            max_diagnostic_bytes,
                        ));
                        break;
                    }
                    match on_frame(Frame { tag, payload }) {
                        super::DrainAction::Continue => {
                            unread = next_unread;
                            #[cfg(feature = "diagnostics")]
                            crate::diagnostics::frame();
                        }
                        super::DrainAction::ConsumeAndStop => {
                            unread = next_unread;
                            #[cfg(feature = "diagnostics")]
                            crate::diagnostics::frame();
                            stopped = true;
                            break;
                        }
                        super::DrainAction::KeepAndStop => {
                            let cur_pos = pos.saturating_add(orig_unread_len - unread.len());
                            let fe = cur_pos.saturating_add(5).saturating_add(payload_len);
                            pending_ext = Some(FrameExtent::new(tag, fe));
                            stopped = true;
                            break;
                        }
                    }
                }
                pos = pos.saturating_add(orig_unread_len - unread.len());
            }
        }

        if pos >= end {
            self.start = 0;
            self.end = 0;
            self.frame_cache.clear();
        } else {
            self.start = pos;
            self.frame_cache.set(pending_ext);
        }
        if let Some(err) = rx_err {
            return Err(err);
        }
        Ok(stopped)
    }

    #[cold]
    #[inline(never)]
    fn consume_frame_slow(&mut self) -> Result<(), Error> {
        let Some(ext) =
            self.frame_cache
                .header(&self.buf, self.start, self.end, self.max_frame_len)?
        else {
            return Err(Error::InvalidInput("no complete frame to consume"));
        };
        if self.end < ext.end {
            return Err(Error::InvalidInput("cannot consume incomplete frame"));
        }
        self.start = ext.end;
        self.frame_cache.clear();
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::frame();
        Ok(())
    }

    /// 消费包含敏感载荷的完整帧（如 `BackendKeyData` 取消密钥），推进游标前原地清零该帧字节。
    #[cold]
    #[inline(never)]
    pub(crate) fn consume_sensitive_frame(&mut self) -> Result<(), Error> {
        let end = if self.frame_cache.extent.end != 0 && self.end >= self.frame_cache.extent.end {
            self.frame_cache.extent.end
        } else {
            let Some(ext) =
                self.frame_cache
                    .header(&self.buf, self.start, self.end, self.max_frame_len)?
            else {
                return Err(Error::InvalidInput("no complete frame to consume"));
            };
            if self.end < ext.end {
                return Err(Error::InvalidInput("cannot consume incomplete frame"));
            }
            ext.end
        };
        if let Some(frame_bytes) = self.buf.get_mut(self.start..end) {
            frame_bytes.zeroize();
        }
        self.start = end;
        self.frame_cache.clear();
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::frame();
        Ok(())
    }

    #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
    #[inline]
    fn append_max_total(&self) -> usize {
        // TLS 单条明文记录最大 16 KiB，Linux RecvMulti 块亦可能达到该量级，
        // 为 chunk_margin 设置 16 KiB 保底余量，避免合法小配置下误触发上限错误。
        let chunk_margin = self.receive_capacity.max(16 * 1024);
        self.max_frame_len
            .saturating_add(chunk_margin)
            .max(chunk_margin.saturating_mul(2))
    }

    /// 直接追加外部明文切片（供 TLS 解密输出与 Linux 多发射接收使用，按精确长度写入）。
    ///
    /// 尾窗已初始化且剩余空间充足，或空缓冲/尾端尚有足够已预留容量且未超出总预算上限时走内联快路径直接拷贝，
    /// 仅在需要压缩、扩容或触发上限校验时进入冷慢路径。
    #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
    #[inline]
    pub(crate) fn append_slice(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.frame_cache.clear();
        }
        let max_total = self.append_max_total();
        if let Some(next_end) = self.end.checked_add(bytes.len())
            && next_end <= max_total
        {
            if next_end <= self.buf.len() {
                if let Some(dst) = self.buf.get_mut(self.end..next_end) {
                    dst.copy_from_slice(bytes);
                }
                self.end = next_end;
                return Ok(());
            }
            if self.end == self.buf.len() && next_end <= self.buf.capacity() {
                // 延迟分配缓冲尾端已有预留容量且在总上限内：直接无重分配追加，免去落入冷路径重复扩容检查。
                self.buf.extend_from_slice(bytes);
                self.end = next_end;
                return Ok(());
            }
            if self.end == 0 && next_end <= self.buf.capacity() {
                self.buf.clear();
                self.buf.extend_from_slice(bytes);
                self.end = next_end;
                return Ok(());
            }
        }
        self.append_slice_slow(bytes)
    }

    #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
    #[cold]
    #[inline(never)]
    fn append_slice_slow(&mut self, bytes: &[u8]) -> Result<(), Error> {
        // 按实际 buf.capacity() 判定剩余尾部空间，避免延迟分配的 TLS/多发射缓冲在已消费前缀占比很高时跳过紧凑搬移而反复倍增扩容。
        let effective_cap = self.buf.capacity();
        self.compact_if_needed(bytes.len(), effective_cap);
        let max_total = self.append_max_total();
        let mut next_end = self
            .end
            .checked_add(bytes.len())
            .ok_or_else(|| Error::Limit("receive buffer length overflow"))?;
        if next_end > max_total {
            if self.unread_len().saturating_add(bytes.len()) > max_total {
                return Err(Error::Limit("receive buffer exceeded upper bound"));
            }
            if self.start > 0 {
                let unread = self.unread_len();
                let shifted = self.start;
                self.buf.copy_within(self.start..self.end, 0);
                self.start = 0;
                self.end = unread;
                self.frame_cache.shift_left(shifted);
                #[cfg(feature = "diagnostics")]
                crate::diagnostics::compact(unread);
                next_end = unread
                    .checked_add(bytes.len())
                    .ok_or_else(|| Error::Limit("receive buffer length overflow"))?;
            }
        }
        if next_end <= self.buf.len() {
            if let Some(dst) = self.buf.get_mut(self.end..next_end) {
                dst.copy_from_slice(bytes);
            }
        } else {
            self.buf.truncate(self.end);
            self.buf.try_reserve(bytes.len())?;
            self.buf.extend_from_slice(bytes);
        }
        self.end = next_end;
        Ok(())
    }

    /// 为下一次完成式接收准备有界可写尾部切片，返回 `(buf, write_start, write_end)`。
    ///
    /// 首次达到目标窗口时一次性初始化底层长度，之后消费与压缩均保留已初始化长度，稳态零 `memset`。
    #[inline]
    pub(crate) fn prepare_recv_buf(&mut self) -> Result<(Vec<u8>, usize, usize), Error> {
        let target_end = self.prepare_recv_window()?;
        let buf = std::mem::take(&mut self.buf);
        Ok((buf, self.end, target_end))
    }

    /// 为就绪式非阻塞读直接借出有界可写尾部切片（首次初始化后保留已初始化长度，稳态零 `memset`）。
    #[cfg(unix)]
    #[inline]
    pub(crate) fn prepare_recv_slice_mut(&mut self) -> Result<&mut [u8], Error> {
        let target_end = self.prepare_recv_window()?;
        self.buf
            .get_mut(self.end..target_end)
            .ok_or_else(|| Error::Limit("invalid receive slice bounds"))
    }

    #[inline]
    fn prepare_recv_window(&mut self) -> Result<usize, Error> {
        // 稳态空缓冲快路径：跳过帧头探测与压缩检查，直接复用已初始化容量。
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            let target_end = self.buf.len().max(self.receive_capacity);
            if self.buf.len() < target_end {
                self.grow_buf_to(target_end)?;
            }
            return Ok(target_end);
        }
        self.prepare_recv_window_nonempty()
    }

    #[cold]
    #[inline(never)]
    fn grow_buf_to(&mut self, target_end: usize) -> Result<(), Error> {
        if self.buf.capacity() < target_end {
            let add = target_end.saturating_sub(self.buf.len());
            self.buf.try_reserve(add)?;
        }
        if self.buf.len() < target_end {
            self.buf.resize(target_end, 0);
        }
        Ok(())
    }

    fn prepare_recv_window_nonempty(&mut self) -> Result<usize, Error> {
        let needed_for_frame =
            match self
                .frame_cache
                .header(&self.buf, self.start, self.end, self.max_frame_len)?
            {
                Some(ext) => ext.end.saturating_sub(self.end),
                None => 0,
            };
        let half_window = (self.receive_capacity / 2).max(1);
        // 存在已消费前缀时优先在现有缓冲内紧凑搬移，尽量腾出半窗或完整帧尾空间。
        let effective_cap = self.buf.len().max(self.receive_capacity);
        self.compact_if_needed(needed_for_frame.max(half_window), effective_cap);

        // 只要现有已初始化尾窗足以容纳剩余帧字节（或帧长未知时至少半窗），即直接复用，
        // 避免例如 64 KiB 窗遇到 40 KiB 跨包帧时无谓翻倍扩容与重复零填充。
        let min_grow_window = if needed_for_frame > 0 {
            needed_for_frame
        } else {
            half_window
        };
        let desired_cap = self.buf.len().max(self.receive_capacity);
        let target_end = if desired_cap.saturating_sub(self.end) >= min_grow_window {
            desired_cap
        } else {
            let chunk_target = needed_for_frame.max(half_window);
            self.end
                .checked_add(chunk_target)
                .ok_or_else(|| Error::Limit("receive window overflow"))?
        };
        if self.buf.len() < target_end {
            self.grow_buf_to(target_end)?;
        }
        Ok(target_end)
    }

    /// 提交就绪式读取新写入的字节数。
    #[cfg(unix)]
    #[inline]
    pub(crate) fn commit_recv_bytes(&mut self, read: usize) {
        self.end = self.end.saturating_add(read);
    }

    /// 归还由完成式 `Recv` 交还的所有权缓冲并推进 `end`。
    #[inline]
    pub(crate) fn return_recv_buf(&mut self, buf: Vec<u8>, read: usize) {
        self.buf = buf;
        self.end = self.end.saturating_add(read);
    }

    /// 协议空闲边界时裁剪超出建连配置的额外容量。
    pub(crate) fn trim_to_initial(&mut self) {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.frame_cache.clear();
            if self.buf.capacity() > self.receive_capacity.saturating_mul(2) {
                self.buf.truncate(self.receive_capacity);
                self.buf.shrink_to(self.receive_capacity);
            }
        }
    }

    /// 当存在已消费前缀且尾部剩余可用空间不足 `needed`，或不足半窗且可回收前缀具有实质收益时执行紧凑压缩。
    fn compact_if_needed(&mut self, needed: usize, effective_cap: usize) {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.frame_cache.clear();
            return;
        }
        if self.start == 0 {
            return;
        }
        let unread = self.end.saturating_sub(self.start);
        let trailing_free = effective_cap.saturating_sub(self.end);
        let half_window = effective_cap / 2;
        if trailing_free < needed
            || (trailing_free < half_window
                && (self.start >= half_window / 2 || self.start >= unread))
        {
            self.buf.copy_within(self.start..self.end, 0);
            self.frame_cache.shift_left(self.start);
            self.start = 0;
            self.end = unread;
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::compact(unread);
        }
    }
}

#[cold]
#[inline(never)]
fn classify_bad_frame_len(declared: u32, max_frame_len: usize) -> Error {
    if !(4..=0x7fff_ffff).contains(&declared) {
        return Error::protocol(ProtocolError::InvalidFrameLength(declared));
    }
    let actual = usize::try_from(declared)
        .ok()
        .and_then(|n| n.checked_add(1))
        .unwrap_or(usize::MAX);
    Error::protocol(ProtocolError::FrameTooLarge {
        actual,
        max: max_frame_len,
    })
}

#[cold]
#[inline(never)]
fn truncated_frame_header() -> Error {
    Error::protocol(ProtocolError::Truncated("frame header"))
}

#[cold]
#[inline(never)]
fn truncated_frame_payload() -> Error {
    Error::protocol(ProtocolError::Truncated("frame payload"))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;

    #[test]
    fn split_40k_frame_in_64k_window_does_not_double_capacity() {
        let mut rx = RxBuffer::new(64 * 1024, 1024 * 1024, false).unwrap();
        let total_frame_len = 40 * 1024;
        let payload_len = total_frame_len - 5;
        let wire_len = u32::try_from(payload_len + 4).unwrap();

        let (mut buf, start, end) = rx.prepare_recv_buf().unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, 64 * 1024);
        let first_part = 33 * 1024;
        if let Some(slot) = buf.get_mut(0) {
            *slot = b'D';
        }
        if let Some(hdr) = buf.get_mut(1..5) {
            hdr.copy_from_slice(&wire_len.to_be_bytes());
        }
        rx.return_recv_buf(buf, first_part);
        assert!(!rx.has_complete_frame().unwrap());

        // 剩余仅需 7 KiB，现有 64 KiB 窗尾仍有 31 KiB 余量，绝不应触发翻倍扩容。
        let (buf2, start2, end2) = rx.prepare_recv_buf().unwrap();
        assert_eq!(start2, first_part);
        assert_eq!(end2, 64 * 1024);
        assert_eq!(buf2.capacity(), 64 * 1024);
        let second_part = total_frame_len - first_part;
        rx.return_recv_buf(buf2, second_part);

        assert!(rx.has_complete_frame().unwrap());
        let frame = rx.current_frame().unwrap().unwrap();
        assert_eq!(frame.tag, b'D');
        assert_eq!(frame.payload.len(), payload_len);
        rx.consume_frame().unwrap();
        assert!(!rx.has_unread());
    }

    #[test]
    fn append_slice_allows_16k_record_under_small_limits() {
        // 小配置（receive_capacity=4096, max_frame_len=8192）下接收单条 16 KiB TLS 明文记录不得误报 Limit。
        let mut rx = RxBuffer::new(4096, 8192, false).unwrap();
        let record = vec![0x5A_u8; 16 * 1024];
        rx.append_slice(&record).unwrap();
        assert_eq!(rx.unread_len(), 16 * 1024);
    }

    #[test]
    fn compact_if_needed_skips_tiny_prefix_memmove_when_trailing_fits() {
        // 64 KiB 窗内已消费 5 字节前缀且留有 35 KiB 未读数据时，追加 4 KiB 不得搬移 35 KiB。
        let mut rx = RxBuffer::new(64 * 1024, 1024 * 1024, false).unwrap();
        let mut init = vec![0_u8; 5 + 35 * 1024];
        if let Some(tag) = init.first_mut() {
            *tag = b'2';
        }
        if let Some(len) = init.get_mut(1..5) {
            len.copy_from_slice(&4_u32.to_be_bytes());
        }
        rx.append_slice(&init).unwrap();
        assert!(rx.has_complete_frame().unwrap());
        rx.consume_frame().unwrap();
        assert_eq!(rx.start(), 5);

        rx.append_slice(&[0xAB_u8; 4 * 1024]).unwrap();
        // 尾部余量充足且前缀仅 5 字节，保持 start == 5 零搬移。
        assert_eq!(rx.start(), 5);
        assert_eq!(rx.unread_len(), 39 * 1024);
    }

    #[test]
    fn lazy_append_slice_compacts_before_growing_past_actual_capacity() {
        // 模拟 TLS 延迟分配（receive_capacity = 1 MiB, lazy = true）：
        // 写入 16 KiB 后消费掉 16284 字节仅留 100 字节残帧，再追加 16 KiB 时应原地紧凑至头部而非按 1 MiB 误判导致倍增扩容。
        let mut rx = RxBuffer::new(1024 * 1024, 16 * 1024 * 1024, true).unwrap();
        let mut first = vec![0xAA_u8; 16 * 1024];
        let frame_len = 16_284_usize;
        let wire_len = u32::try_from(frame_len - 1).unwrap();
        if let Some(tag) = first.first_mut() {
            *tag = b'D';
        }
        if let Some(hdr) = first.get_mut(1..5) {
            hdr.copy_from_slice(&wire_len.to_be_bytes());
        }
        rx.append_slice(&first).unwrap();
        let cap_after_first = rx.buf.capacity();
        assert!(rx.has_complete_frame().unwrap());
        rx.consume_frame().unwrap();
        assert_eq!(rx.start(), frame_len);
        assert_eq!(rx.unread_len(), 100);

        let second = vec![0xBB_u8; 16 * 1024];
        rx.append_slice(&second).unwrap();
        assert_eq!(rx.start(), 0);
        assert_eq!(rx.unread_len(), 100 + 16 * 1024);
        // 仅需容纳 100 + 16 KiB，绝不应膨胀至 1 MiB。
        assert!(rx.buf.capacity() <= cap_after_first.saturating_mul(2).max(32 * 1024));
    }

    #[test]
    fn consume_sensitive_frame_zeroizes_consumed_bytes_in_backing_buffer() {
        let mut rx = RxBuffer::new(1024, 4096, false).unwrap();
        let mut frame = vec![b'K', 0, 0, 0, 12];
        frame.extend_from_slice(&42_i32.to_be_bytes());
        frame.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let frame_len = frame.len();
        // 紧跟一条后续帧，验证原地清零严格限定在敏感帧区间且不破坏后续帧字节。
        frame.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
        rx.append_slice(&frame).unwrap();
        assert!(rx.has_complete_frame().unwrap());
        rx.consume_sensitive_frame().unwrap();
        assert_eq!(rx.start(), frame_len);
        assert!(rx.buf.get(..frame_len).unwrap().iter().all(|&b| b == 0));
        assert_eq!(rx.current_frame().unwrap().unwrap().tag, b'Z');
    }
}
