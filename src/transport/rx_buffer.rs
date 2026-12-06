//! 线性紧凑接收缓冲与帧头缓存。
//!
//! 设计不变量：
//! - 逻辑未读区间由 `start..end` 界定，且始终满足 `0 <= start <= end <= buf.len() <= buf.capacity()`；
//!   底层 `Vec` 仅在首次触及高水位容量时一次性初始化，稳态仅复位 `start`/`end` 游标而免除逐轮 `memset` 清零。
//! - 当存在已消费前缀且尾部剩余可用空间不足半窗或不足目标读取量时，执行 `copy_within`
//!   紧凑压缩，保证每次 `Recv` 维持大块连续接收窗口。
//! - 接收窗口严格按实际所需帧长与 `receive_capacity` 增长，空闲边界精确回收超限容量。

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

/// 明文接收缓冲建连初窗：单次足以容纳标量查询、事务往返及 `D=64` 短查询响应批（保持单核 L1/L2 缓存热度并降低多连接 RSS），
/// 读满初窗或遇到跨窗大帧时一步晋升至完整 `receive_capacity`。
const INITIAL_READ_WINDOW: usize = 8 * 1024;

/// 单连接接收帧缓冲区（明文完成式驱动与 TLS 明文层共用）。
#[doc(hidden)]
#[derive(Debug)]
pub struct RxBuffer {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    read_window: usize,
    receive_capacity: usize,
    max_frame_len: usize,
    #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
    lazy: bool,
    startup_zeroize: bool,
    frame_cache: FrameCache,
}

impl Drop for RxBuffer {
    fn drop(&mut self) {
        if self.startup_zeroize && self.buf.capacity() > 0 {
            self.buf.zeroize();
        }
    }
}

impl RxBuffer {
    /// 按自适应初窗（`receive_capacity.min(8 KiB)`）预分配线性接收缓冲（延迟分配模式传入 `lazy = true`）。
    pub(crate) fn new(
        receive_capacity: usize,
        max_frame_len: usize,
        lazy: bool,
    ) -> Result<Self, Error> {
        let read_window = receive_capacity.min(INITIAL_READ_WINDOW);
        let mut buf = Vec::new();
        if !lazy {
            buf.try_reserve_exact(read_window)?;
        }
        Ok(Self {
            buf,
            start: 0,
            end: 0,
            read_window,
            receive_capacity,
            max_frame_len,
            #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
            lazy,
            startup_zeroize: true,
            frame_cache: FrameCache::default(),
        })
    }

    /// 标记启动与认证阶段结束：保留未消费区间与稳态高水位长度，原地清零全部已消费前缀、已初始化尾段与备用容量后转入稳态。
    #[inline]
    pub(crate) fn finish_startup(&mut self) {
        if self.startup_zeroize {
            if let Some(prefix) = self.buf.get_mut(..self.start) {
                prefix.zeroize();
            }
            if let Some(suffix) = self.buf.get_mut(self.end..) {
                suffix.zeroize();
            }
            self.buf.spare_capacity_mut().zeroize();
            self.startup_zeroize = false;
        }
    }

    #[cold]
    #[inline(never)]
    fn realloc_startup_zeroizing(&mut self, desired_cap: usize) -> Result<(), Error> {
        let mut next = Vec::new();
        next.try_reserve_exact(desired_cap)?;
        if let Some(unread) = self.buf.get(self.start..self.end)
            && !unread.is_empty()
        {
            next.extend_from_slice(unread);
        }
        let shifted = self.start;
        self.start = 0;
        self.end = next.len();
        if shifted > 0 {
            self.frame_cache.shift_left(shifted);
        }
        self.buf.zeroize();
        self.buf = next;
        Ok(())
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

    #[cfg(any(target_os = "linux", feature = "tls-custom", test))]
    #[inline]
    pub(crate) fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// 计算当前队首未完整帧还缺少多少字节才能完整（需先确保未读字节至少 5 字节）。
    #[cfg(any(target_os = "linux", feature = "tls-custom", test))]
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

    /// 预检 [`FrameExtent`] 是否落在已初始化缓冲区间内（不延长不可变借用生命周期）。
    #[inline]
    pub(crate) fn check_extent(&self, ext: FrameExtent) -> Result<(), Error> {
        let Some(payload_start) = self.start.checked_add(5) else {
            return Err(truncated_frame_header());
        };
        if payload_start > ext.end || ext.end > self.buf.len() {
            return Err(truncated_frame_payload());
        }
        Ok(())
    }

    /// 按 [`Self::peek_complete_frame_extent`] 返回的坐标借出完整帧。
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

    /// 对当前连续未读字节切片执行多帧融合前缀消费（`consumed_bytes` 必须严格落在完整协议帧边界）。
    #[inline]
    pub(crate) fn drain_unread_prefix<F>(&mut self, consume_prefix: &mut F) -> bool
    where
        F: FnMut(&[u8], usize) -> (usize, bool),
    {
        let Some(unread) = self.buf.get(self.start..self.end) else {
            return false;
        };
        if unread.is_empty() {
            return false;
        }
        let (consumed, stopped) = consume_prefix(unread, self.max_frame_len);
        if consumed > 0 {
            let next_start = self.start.saturating_add(consumed).min(self.end);
            self.frame_cache.clear();
            if next_start >= self.end {
                self.start = 0;
                self.end = 0;
            } else {
                self.start = next_start;
            }
        }
        stopped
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
                if let Some(max_payload_usize) = max_frame_len.checked_sub(5) {
                    let max_payload_u32 = u32::try_from(max_payload_usize)
                        .unwrap_or(u32::MAX)
                        .min(0x7fff_fffb);
                    let orig_unread_len = unread.len();
                    #[cfg(feature = "diagnostics")]
                    let mut drained_frames = 0_usize;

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
                                {
                                    drained_frames = drained_frames.saturating_add(1);
                                }
                            }
                            super::DrainAction::ConsumeAndStop => {
                                unread = next_unread;
                                #[cfg(feature = "diagnostics")]
                                {
                                    drained_frames = drained_frames.saturating_add(1);
                                }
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
                    #[cfg(feature = "diagnostics")]
                    if drained_frames > 0 {
                        crate::diagnostics::frames(drained_frames);
                    }
                    pos = pos.saturating_add(orig_unread_len - unread.len());
                } else if let Err(err) = frame_header(unread, max_frame_len) {
                    rx_err = Some(Error::protocol(err));
                }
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
            if next_end <= self.buf.capacity() {
                // 尾部已预留容量充足且在总预算内：原地截断至有效末尾后直接追加，免去无谓压缩或重分配检查。
                self.buf.truncate(self.end);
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
        if !self.lazy
            && self.read_window < self.receive_capacity
            && self.end.saturating_add(bytes.len()) > self.read_window
        {
            self.read_window = self.receive_capacity;
        }
        // 按实际 buf.capacity() 判定剩余尾部空间，避免延迟分配的 TLS 缓冲在已消费前缀占比很高时跳过紧凑搬移而反复倍增扩容。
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
                let old_end = self.end;
                let shifted = self.start;
                self.buf.copy_within(self.start..old_end, 0);
                if self.startup_zeroize
                    && let Some(stale) = self.buf.get_mut(unread..old_end)
                {
                    stale.zeroize();
                }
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
        } else if next_end <= self.buf.capacity() {
            self.buf.truncate(self.end);
            self.buf.extend_from_slice(bytes);
        } else if self.startup_zeroize && self.buf.capacity() > 0 {
            let desired_cap = if !self.lazy && next_end <= self.read_window {
                self.read_window
            } else {
                self.buf
                    .capacity()
                    .saturating_mul(2)
                    .clamp(next_end, max_total.max(next_end))
            };
            self.realloc_startup_zeroizing(desired_cap)?;
            next_end = self
                .end
                .checked_add(bytes.len())
                .ok_or_else(|| Error::Limit("receive buffer length overflow"))?;
            self.buf.extend_from_slice(bytes);
        } else {
            self.buf.truncate(self.end);
            if !self.lazy && next_end <= self.read_window && self.buf.capacity() < self.read_window
            {
                self.buf
                    .try_reserve_exact(self.read_window.saturating_sub(self.end))?;
            } else if self.buf.capacity() == 0 {
                let min_init = bytes
                    .len()
                    .max(INITIAL_READ_WINDOW.min(self.receive_capacity));
                self.buf.try_reserve(min_init)?;
            } else {
                self.buf.try_reserve(bytes.len())?;
            }
            self.buf.extend_from_slice(bytes);
        }
        self.end = next_end;
        Ok(())
    }

    /// 为下一次完成式接收准备有界可写尾部切片区间，返回 `(buf, write_start, write_end)`。
    ///
    /// 底层缓冲在稳态保持已初始化高水位长度，避免重复零填充并满足 `#![forbid(unsafe_code)]` 下原始 `Recv` 切片不变量。
    #[inline]
    pub(crate) fn prepare_recv_buf(&mut self) -> Result<(Vec<u8>, usize, usize), Error> {
        let target_end = self.prepare_recv_window()?;
        let buf = std::mem::take(&mut self.buf);
        Ok((buf, self.end, target_end))
    }

    /// 为非阻塞乐观快路径读取直接借出有界可写尾部切片（仅在首次触及未初始化尾段时按需初始化，后续轮次复用已初始化长度）。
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
        // 稳态空缓冲快路径：跳过帧头探测与压缩检查，直接复用已分配容量。
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            let target_end = self.buf.capacity().max(self.read_window);
            if self.buf.capacity() < target_end {
                self.grow_buf_to(target_end)?;
            }
            if self.buf.len() < target_end {
                self.buf.resize(target_end, 0);
            }
            return Ok(target_end);
        }
        self.prepare_recv_window_nonempty()
    }

    #[cold]
    #[inline(never)]
    fn grow_buf_to(&mut self, target_end: usize) -> Result<(), Error> {
        if self.buf.capacity() < target_end {
            let desired = if target_end <= self.receive_capacity {
                target_end
            } else {
                let max_cap = self
                    .max_frame_len
                    .saturating_add(self.receive_capacity)
                    .max(target_end);
                self.buf
                    .capacity()
                    .saturating_mul(2)
                    .clamp(target_end, max_cap)
            };
            if self.startup_zeroize && self.buf.capacity() > 0 {
                self.realloc_startup_zeroizing(desired)?;
            } else {
                self.buf
                    .try_reserve_exact(desired.saturating_sub(self.buf.len()))?;
            }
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
        if self.read_window < self.receive_capacity {
            let initial_half = (self.read_window / 2).max(1);
            let frame_exceeds_initial = needed_for_frame > 0
                && self
                    .end
                    .saturating_sub(self.start)
                    .saturating_add(needed_for_frame)
                    > self.read_window;
            let trailing_tight = self.start > 0
                && self
                    .buf
                    .capacity()
                    .max(self.read_window)
                    .saturating_sub(self.end)
                    < needed_for_frame
                        .min(self.receive_capacity)
                        .max(initial_half);
            if frame_exceeds_initial || trailing_tight {
                self.read_window = self.receive_capacity;
            }
        }
        let half_window = (self.read_window / 2).max(1);
        // 单次接收增长步长受 `receive_capacity` 约束，避免 5 字节超大帧头在对端尚未发来载荷前一次性预留整个 `max_frame_len`。
        let step_needed = needed_for_frame.min(self.receive_capacity);
        // 存在已消费前缀时优先在现有缓冲内紧凑搬移，尽量腾出半窗或本步目标帧尾空间。
        let effective_cap = self.buf.capacity().max(self.read_window);
        self.compact_if_needed(step_needed.max(half_window), effective_cap);

        // 只要现有尾窗足以容纳本步剩余帧字节（或帧长未知时至少半窗），即直接复用，避免无谓翻倍扩容。
        let min_grow_window = if step_needed > 0 {
            step_needed
        } else {
            half_window
        };
        let desired_cap = self.buf.capacity().max(self.read_window);
        let target_end = if desired_cap.saturating_sub(self.end) >= min_grow_window {
            desired_cap
        } else {
            let chunk_target = step_needed.max(half_window);
            self.end
                .checked_add(chunk_target)
                .ok_or_else(|| Error::Limit("receive window overflow"))?
        };
        if self.buf.capacity() < target_end {
            self.grow_buf_to(target_end)?;
        }
        if self.buf.len() < target_end {
            self.buf.resize(target_end, 0);
        }
        Ok(target_end)
    }

    #[inline]
    fn observe_recv_progress(&mut self, read: usize) {
        if self.read_window < self.receive_capacity
            && (read >= self.read_window.saturating_sub(64) || self.end >= self.read_window)
        {
            self.read_window = self.receive_capacity;
        }
    }

    /// 提交非阻塞乐观读取新写入的字节数。
    #[cfg(unix)]
    #[inline]
    pub(crate) fn commit_recv_bytes(&mut self, read: usize) {
        self.end = self.end.saturating_add(read);
        self.observe_recv_progress(read);
    }

    /// 归还由完成式 `Recv` 交还的所有权缓冲并推进 `end`。
    #[inline]
    pub(crate) fn return_recv_buf(&mut self, buf: Vec<u8>, read: usize) {
        self.buf = buf;
        self.end = self.end.saturating_add(read);
        self.observe_recv_progress(read);
    }

    /// 为高深度流水线或流式 `COPY OUT` 直接开放完整 `receive_capacity` 接收窗口，免除首轮小窗截断与二次扩容。
    #[inline]
    pub(crate) fn promote_to_full_window(&mut self) {
        #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
        if self.lazy {
            return;
        }
        if self.read_window < self.receive_capacity {
            self.read_window = self.receive_capacity;
        }
    }

    /// 按当前驱动是否处于零拷贝直收模式在协议空闲边界精确裁剪额外容量并复位初窗。
    pub(crate) fn trim_with_mode(&mut self, direct_rx_mode: bool) {
        if self.start == self.end {
            if self.startup_zeroize && self.buf.capacity() > 0 {
                self.buf.zeroize();
            }
            self.start = 0;
            self.end = 0;
            self.frame_cache.clear();
            let initial_window = self.receive_capacity.min(INITIAL_READ_WINDOW);
            self.read_window = initial_window;
            if direct_rx_mode {
                if self.buf.capacity() > 0 {
                    self.buf = Vec::new();
                }
                return;
            }
            #[cfg(any(feature = "tls-custom", target_os = "linux", test))]
            let keep_cap = if self.lazy && self.buf.capacity() == 0 {
                0
            } else {
                initial_window
            };
            #[cfg(not(any(feature = "tls-custom", target_os = "linux", test)))]
            let keep_cap = initial_window;
            if keep_cap == 0 {
                if self.buf.capacity() > 0 {
                    self.buf = Vec::new();
                }
            } else if self.buf.capacity() > keep_cap {
                if self.buf.len() >= keep_cap {
                    self.buf.truncate(keep_cap);
                    self.buf.shrink_to_fit();
                } else {
                    self.buf.shrink_to(keep_cap);
                }
            }
        }
    }

    /// 断链或毒化时清空逻辑未读区间；启动阶段额外原地清零整块底层缓冲容量，防止残留敏感握手或密钥帧。
    #[cold]
    pub(crate) fn clear_on_break(&mut self) {
        if self.startup_zeroize && self.buf.capacity() > 0 {
            self.buf.zeroize();
        }
        self.start = 0;
        self.end = 0;
        self.frame_cache.clear();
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
        let fits_after_compact = unread.saturating_add(needed) <= effective_cap;
        let should_compact = if fits_after_compact {
            trailing_free < needed
                || (trailing_free < half_window
                    && (self.start >= half_window / 2 || self.start >= unread))
        } else {
            // 即使压缩仍需扩容时，仅在已消费前缀不小于未读字节时先行压缩，避免为极小前缀重复搬移大块未读载荷。
            self.start >= unread
        };
        if should_compact {
            let old_end = self.end;
            self.buf.copy_within(self.start..old_end, 0);
            if self.startup_zeroize
                && let Some(stale) = self.buf.get_mut(unread..old_end)
            {
                stale.zeroize();
            }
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

    /// 模拟完成式 `Recv` 向预初始化窗口 `buf[start..start + total_read]` 原地写入字节（保持高水位 `buf.len()` 不截断）。
    fn sim_recv_fill(buf: &mut Vec<u8>, start: usize, head: &[u8], total_read: usize) {
        let target_len = start + total_read;
        if buf.len() < target_len {
            buf.resize(target_len, 0);
        }
        buf.get_mut(start..start + head.len())
            .unwrap()
            .copy_from_slice(head);
        if total_read > head.len() {
            buf.get_mut(start + head.len()..target_len).unwrap().fill(0);
        }
    }

    #[test]
    fn adaptive_initial_window_stays_8k_for_short_queries_and_promotes_to_64k_on_burst() {
        let mut rx = RxBuffer::new(64 * 1024, 1024 * 1024, false).unwrap();
        assert_eq!(rx.buf.capacity(), INITIAL_READ_WINDOW);
        assert_eq!(rx.buf.len(), 0);

        // 短查询往返（如 35 字节标量响应）保持 8 KiB 初窗不膨胀，且稳态复用已初始化高水位长度。
        let (mut buf, start, end) = rx.prepare_recv_buf().unwrap();
        assert_eq!((start, end), (0, INITIAL_READ_WINDOW));
        assert_eq!(buf.capacity(), INITIAL_READ_WINDOW);
        assert_eq!(buf.len(), INITIAL_READ_WINDOW);
        let short_frame = [b'Z', 0, 0, 0, 5, b'I'];
        sim_recv_fill(&mut buf, start, &short_frame, short_frame.len());
        rx.return_recv_buf(buf, short_frame.len());
        assert!(rx.has_complete_frame().unwrap());
        rx.consume_frame().unwrap();
        assert!(!rx.has_unread());

        let (mut buf2, start2, end2) = rx.prepare_recv_buf().unwrap();
        assert_eq!((start2, end2), (0, INITIAL_READ_WINDOW));
        assert_eq!(buf2.capacity(), INITIAL_READ_WINDOW);

        // 读满初窗（8 KiB）并携带 40 KiB 大帧头时一步晋升至精确 64 KiB。
        let total_frame_len = 40 * 1024;
        let payload_len = total_frame_len - 5;
        let [b0, b1, b2, b3] = u32::try_from(payload_len + 4).unwrap().to_be_bytes();
        sim_recv_fill(
            &mut buf2,
            start2,
            &[b'D', b0, b1, b2, b3],
            INITIAL_READ_WINDOW,
        );
        rx.return_recv_buf(buf2, INITIAL_READ_WINDOW);
        assert!(!rx.has_complete_frame().unwrap());

        let (mut buf3, start3, end3) = rx.prepare_recv_buf().unwrap();
        assert_eq!(start3, INITIAL_READ_WINDOW);
        assert_eq!(end3, 64 * 1024);
        assert_eq!(buf3.capacity(), 64 * 1024);
        let rem_len = total_frame_len - INITIAL_READ_WINDOW;
        sim_recv_fill(&mut buf3, start3, &[], rem_len);
        rx.return_recv_buf(buf3, rem_len);
        assert!(rx.has_complete_frame().unwrap());
        rx.consume_frame().unwrap();

        // 空闲边界精确收缩回 8 KiB 初窗，并支持直收模式完整释放溢出缓冲。
        rx.trim_with_mode(false);
        assert_eq!(rx.buf.capacity(), INITIAL_READ_WINDOW);
        assert_eq!(rx.read_window, INITIAL_READ_WINDOW);
        rx.trim_with_mode(true);
        assert_eq!(rx.buf.capacity(), 0);
    }

    #[test]
    fn split_40k_frame_in_64k_window_does_not_double_capacity() {
        let mut rx = RxBuffer::new(64 * 1024, 1024 * 1024, false).unwrap();
        // 先完成初窗晋升进入稳态 64 KiB 窗口。
        let (mut warm_buf, warm_start, warm_end) = rx.prepare_recv_buf().unwrap();
        assert_eq!(warm_end, INITIAL_READ_WINDOW);
        sim_recv_fill(&mut warm_buf, warm_start, &[], INITIAL_READ_WINDOW);
        rx.return_recv_buf(warm_buf, INITIAL_READ_WINDOW);
        rx.start = INITIAL_READ_WINDOW;
        rx.consume_frame().unwrap_err();
        rx.start = 0;
        rx.end = 0;

        let total_frame_len = 40 * 1024;
        let payload_len = total_frame_len - 5;
        let [b0, b1, b2, b3] = u32::try_from(payload_len + 4).unwrap().to_be_bytes();

        let (mut buf, start, end) = rx.prepare_recv_buf().unwrap();
        assert_eq!(start, 0);
        assert_eq!(end, 64 * 1024);
        let first_part = 33 * 1024;
        sim_recv_fill(&mut buf, start, &[b'D', b0, b1, b2, b3], first_part);
        rx.return_recv_buf(buf, first_part);
        assert!(!rx.has_complete_frame().unwrap());

        // 剩余仅需 7 KiB，现有 64 KiB 窗尾仍有 31 KiB 余量，绝不应触发翻倍扩容。
        let (mut buf2, start2, end2) = rx.prepare_recv_buf().unwrap();
        assert_eq!(start2, first_part);
        assert_eq!(end2, 64 * 1024);
        assert_eq!(buf2.capacity(), 64 * 1024);
        let second_part = total_frame_len - first_part;
        sim_recv_fill(&mut buf2, start2, &[], second_part);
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

    #[test]
    fn prepare_recv_buf_caps_step_growth_on_multi_mib_declared_header() {
        // 仅收到声明 16 MiB 的 5 字节帧头时，单步扩容受 receive_capacity 步进上限保护，不得一次性分配 16 MiB。
        let mut rx = RxBuffer::new(64 * 1024, 32 * 1024 * 1024, false).unwrap();
        let (mut buf, start, _) = rx.prepare_recv_buf().unwrap();
        let declared_16m: u32 = 16 * 1024 * 1024;
        let [b0, b1, b2, b3] = declared_16m.to_be_bytes();
        sim_recv_fill(&mut buf, start, &[b'D', b0, b1, b2, b3], 5);
        rx.return_recv_buf(buf, 5);
        assert!(!rx.has_complete_frame().unwrap());

        let (buf2, start2, end2) = rx.prepare_recv_buf().unwrap();
        assert_eq!(start2, 5);
        assert!(end2 <= 128 * 1024);
        assert!(buf2.capacity() <= 128 * 1024);
        rx.return_recv_buf(buf2, 0);
    }

    #[test]
    fn startup_zeroize_scrubs_on_break_and_skips_after_finish_startup() {
        let mut rx = RxBuffer::new(1024, 4096, false).unwrap();
        assert!(rx.startup_zeroize);
        rx.append_slice(&[b'R', 0, 0, 0, 12, 0, 0, 0, 10, 0xDE, 0xAD, 0xBE, 0xEF])
            .unwrap();
        rx.clear_on_break();
        assert!(rx.buf.is_empty());
        assert_eq!(rx.unread_len(), 0);

        rx.append_slice(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
        rx.finish_startup();
        assert!(!rx.startup_zeroize);
        rx.clear_on_break();
        assert_eq!(rx.unread_len(), 0);
        // 稳态断链仅复位逻辑游标，不执行全缓冲清零或截断。
        assert_eq!(rx.buf.first().copied(), Some(b'Z'));
    }

    #[test]
    fn startup_zeroize_scrubs_compacted_tails_and_trim_paths() {
        let mut rx = RxBuffer::new(64, 256, false).unwrap();
        // 写入 48 字节帧 + 12 字节未读尾，消费首帧后追加触发紧凑搬移，残留尾部区间必须在启动阶段清零。
        let mut first = vec![b'R', 0, 0, 0, 47];
        first.resize(48, 0xAA);
        first.extend_from_slice(&[0xBB; 12]);
        rx.append_slice(&first).unwrap();
        assert!(rx.has_complete_frame().unwrap());
        rx.consume_frame().unwrap();
        assert_eq!(rx.start(), 48);
        assert_eq!(rx.unread_len(), 12);

        rx.append_slice(&[0xCC; 20]).unwrap();
        assert_eq!(rx.start(), 0);
        assert_eq!(rx.unread_len(), 32);
        // 原 12..60 中未被本次 20 字节覆盖的 32..60 残留区已被清零。
        assert!(rx.buf.get(32..60).unwrap().iter().all(|&b| b == 0));

        // 触发 append_slice_slow 中的 max_total 二次压缩分支同样清零残留尾部。
        let mut rx_max = RxBuffer::new(16, 32, true).unwrap();
        let max_total = rx_max.append_max_total();
        let prefix_len = max_total - 8;
        rx_max.buf = vec![0x55; max_total];
        rx_max.start = prefix_len;
        rx_max.end = max_total;
        rx_max.append_slice(&[0x66; 12]).unwrap();
        assert_eq!(rx_max.start(), 0);
        assert_eq!(rx_max.unread_len(), 20);
        assert!(
            rx_max
                .buf
                .get(20..max_total)
                .unwrap()
                .iter()
                .all(|&b| b == 0)
        );

        // 启动阶段空游标但保留容量时，trim_with_mode 与 clear_on_break 均清零缓冲后释放或收缩。
        rx_max.start = rx_max.end;
        rx_max.trim_with_mode(false);
        assert!(rx_max.buf.is_empty());
        assert!(rx_max.buf.capacity() <= 16);
        rx_max.trim_with_mode(true);
        assert_eq!(rx_max.buf.capacity(), 0);
    }

    #[test]
    fn drain_frames_under_sub_header_max_frame_len_retains_partial_header() {
        let mut rx = RxBuffer::new(64, 4, false).unwrap();
        rx.append_slice(&[b'Z', 0, 0]).unwrap();
        let stopped = rx
            .drain_frames(64, &mut |_| super::super::DrainAction::Continue)
            .unwrap();
        assert!(!stopped);
        assert_eq!(rx.unread_len(), 3);

        rx.append_slice(&[0, 5, b'I']).unwrap();
        let err = rx
            .drain_frames(64, &mut |_| super::super::DrainAction::Continue)
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Protocol(p) if matches!(*p, ProtocolError::FrameTooLarge { actual: 6, max: 4 })
        ));
    }
}
