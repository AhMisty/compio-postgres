//! 发送双游标零拷贝合并定长环形队列（双游标尾缓冲 `tail_buf` + 固定内联 4 槽已封存环 `ready`）。
//!
//! 编码与流水线未发布消息始终追加至 `tail_buf[tail_committed..]`，已提交前缀 `tail_buf[..tail_committed]` 不可被未发布操作触碰：
//! - 取消、中止接纳或回滚未发布请求只需 O(1) `truncate(tail_committed)`，保证已提交报文边界完整。
//! - 连续 `commit_staged()` 在不超过 `max_request_len` 时仅前移 `tail_committed` 游标，实现零拷贝报文合并。
//! - `ready` 与 `spare` 均采用固定 2 的幂内联数组，建连零额外队列堆分配，且空闲复用严格约束容量不超限。

#[cfg(any(unix, feature = "tls-custom", test))]
use std::io::IoSlice;

#[cfg(feature = "tls-custom")]
use zeroize::{Zeroize as _, Zeroizing};

use crate::Error;

/// 定长内联发送环槽位数（必须为 2 的幂）。
const READY_SLOTS: usize = 4;
const READY_SLOTS_U8: u8 = 4;
const READY_MASK: u8 = READY_SLOTS_U8 - 1;
/// 空闲复用槽上限：覆盖双缓冲异步在途与 1 个封存槽，同时减半大请求上限下的空闲驻留体积。
const SPARE_SLOTS: usize = 2;
const SPARE_SLOTS_U8: u8 = 2;
/// 发送缓冲稳态初始容量（单页 4 KiB，可容纳数十条流水线请求并消除小包逐步扩容抖动）。
const INITIAL_BUFFER_CAPACITY: usize = 4096;

/// 双游标尾缓冲 + 固定内联有界已封存待发环 + 在途发送缓冲。
#[doc(hidden)]
#[derive(Debug)]
pub struct TxRing {
    /// 尾缓冲：`[tail_read_offset..tail_committed)` 为已提交待发合并区，`[tail_committed..]` 为未发布私有暂存区。
    tail_buf: Vec<u8>,
    tail_read_offset: usize,
    tail_committed: usize,
    /// 固定 4 槽环形已封存待发队列（零堆槽位分配）。
    ready: [Option<Vec<u8>>; READY_SLOTS],
    /// 已归还的空闲复用缓冲槽（每个缓冲容量均满足 `<= max_request_len`）。
    spare: [Option<Vec<u8>>; SPARE_SLOTS],
    /// 当前正在由底层驱动发送的缓冲及已写出偏移。
    in_flight: Option<Vec<u8>>,
    in_flight_offset: usize,
    /// 单次提交允许的最大请求字节数。
    max_request_len: usize,
    ready_head: u8,
    ready_tail: u8,
    spare_len: u8,
    /// 尾缓冲已提交前缀是否已开始就地部分发送（与 `tail_read_offset` 解耦，允许持续背压下原地压缩而保持在途语义）。
    tail_in_flight: bool,
    /// 避免非阻塞乐观发送对同一尾缓冲 `WouldBlock` 重试时重复累加发送环提交诊断计数。
    #[cfg(feature = "diagnostics")]
    tail_submission_counted: bool,
}

impl TxRing {
    #[cfg(feature = "tls-custom")]
    pub(crate) fn from_sensitive(mut packet: Zeroizing<Vec<u8>>) -> Self {
        let mut ring = Self::new(0);
        ring.max_request_len = packet.capacity();
        ring.tail_committed = packet.len();
        ring.tail_buf = std::mem::take(&mut *packet);
        ring
    }

    pub(crate) fn new(max_request_len: usize) -> Self {
        Self {
            tail_buf: Vec::new(),
            tail_read_offset: 0,
            tail_committed: 0,
            ready: [const { None }; READY_SLOTS],
            ready_head: 0,
            ready_tail: 0,
            spare: [const { None }; SPARE_SLOTS],
            spare_len: 0,
            tail_in_flight: false,
            in_flight: None,
            in_flight_offset: 0,
            max_request_len,
            #[cfg(feature = "diagnostics")]
            tail_submission_counted: false,
        }
    }

    #[inline]
    fn initial_capacity(&self) -> usize {
        self.max_request_len.min(INITIAL_BUFFER_CAPACITY)
    }

    #[inline]
    fn ready_len(&self) -> usize {
        usize::from(self.ready_tail.wrapping_sub(self.ready_head))
    }

    #[inline]
    fn committed_slots(&self) -> usize {
        self.ready_len()
            .saturating_add(usize::from(self.has_committed_tail()))
    }

    #[inline]
    fn ready_push_back(&mut self, buf: Vec<u8>) {
        let idx = usize::from(self.ready_tail & READY_MASK);
        if let Some(slot) = self.ready.get_mut(idx) {
            *slot = Some(buf);
        }
        self.ready_tail = self.ready_tail.wrapping_add(1);
    }

    #[inline]
    fn ready_pop_front(&mut self) -> Option<Vec<u8>> {
        if self.ready_head == self.ready_tail {
            return None;
        }
        let idx = usize::from(self.ready_head & READY_MASK);
        let item = self.ready.get_mut(idx).and_then(Option::take);
        self.ready_head = self.ready_head.wrapping_add(1);
        item
    }

    /// 零拷贝移出 `tail_buf[tail_read_offset..tail_committed]`，返回 `(buf, start_offset)`；
    /// 仅当存在未发布尾随字节时拷贝极小暂存后缀；无暂存后缀且无空闲复用槽时以空 `Vec` 占位，
    /// 待发送归还后直接回填 `tail_buf`，使单在途 OLTP 仅分配单块 4 KiB 缓冲并消除双缓冲缓存乒乓。
    #[inline]
    fn take_committed_tail(&mut self) -> Result<(Vec<u8>, usize), Error> {
        let start_offset = self.tail_read_offset;
        let next_tail = if self.tail_buf.len() > self.tail_committed {
            let mut spare = self.try_take_spare()?;
            spare.clear();
            if let Some(staged_slice) = self.tail_buf.get(self.tail_committed..) {
                spare.try_reserve(staged_slice.len())?;
                spare.extend_from_slice(staged_slice);
            }
            self.tail_buf.truncate(self.tail_committed);
            spare
        } else {
            self.pop_spare().unwrap_or_default()
        };
        let committed = std::mem::replace(&mut self.tail_buf, next_tail);
        self.tail_read_offset = 0;
        self.tail_committed = 0;
        self.tail_in_flight = false;
        #[cfg(feature = "diagnostics")]
        {
            self.tail_submission_counted = false;
        }
        Ok((committed, start_offset))
    }

    /// 持续部分写背压下，当已发前缀占比过半或尾缓冲触及 `max_request_len` 时原地前移未发字节，
    /// 避免 `tail_buf` 无界扩容并保证仅按 `tail_buf.len()` 检查预算的编码器不会误报超限。
    #[inline]
    fn compact_tail_if_needed(&mut self, force_on_half: bool) {
        if self.tail_read_offset == 0 {
            return;
        }
        let half_threshold = if force_on_half {
            self.tail_buf.capacity() / 2
        } else {
            (self.tail_buf.capacity() / 2).max(INITIAL_BUFFER_CAPACITY / 2)
        };
        let tight_headroom = force_on_half
            && self.max_request_len.saturating_sub(self.tail_buf.len())
                < (INITIAL_BUFFER_CAPACITY / 4).max(64);
        if self.tail_read_offset >= half_threshold
            || self.tail_buf.len() >= self.max_request_len
            || tight_headroom
        {
            let remaining = self.tail_buf.len().saturating_sub(self.tail_read_offset);
            self.tail_buf.copy_within(self.tail_read_offset.., 0);
            self.tail_buf.truncate(remaining);
            self.tail_committed = self.tail_committed.saturating_sub(self.tail_read_offset);
            self.tail_read_offset = 0;
        }
    }

    #[inline]
    pub(crate) fn max_request_len(&self) -> usize {
        self.max_request_len
    }

    #[cold]
    #[inline(never)]
    fn prepare_stage_slow(&mut self) {
        if self.tail_buf.capacity() == 0 {
            if let Some(spare) = self.pop_spare() {
                self.tail_buf = spare;
            } else {
                // 可失败预留初始容量；若遇内存不足，后续编码器会通过 try_reserve 返回 Error::Allocation。
                let _ = self.tail_buf.try_reserve(self.initial_capacity());
            }
        } else {
            self.compact_tail_if_needed(true);
        }
    }

    #[inline(always)]
    fn needs_stage_slow(&self) -> bool {
        if self.tail_buf.capacity() == 0 {
            return true;
        }
        if self.tail_read_offset == 0 {
            return false;
        }
        let half_threshold = self.tail_buf.capacity() / 2;
        let tight_headroom = self.max_request_len.saturating_sub(self.tail_buf.len())
            < (INITIAL_BUFFER_CAPACITY / 4).max(64);
        self.tail_read_offset >= half_threshold
            || self.tail_buf.len() >= self.max_request_len
            || tight_headroom
    }

    /// 借用尾缓冲供协议编码追加写入，并返回压缩后的已发送前缀偏移；已提交前缀 `[tail_read_offset..tail_committed]` 受不变量保护不被回退。
    #[inline(always)]
    pub(crate) fn stage_with_read_offset(&mut self) -> (&mut Vec<u8>, usize) {
        if self.needs_stage_slow() {
            self.prepare_stage_slow();
        }
        (&mut self.tail_buf, self.tail_read_offset)
    }

    /// 借用尾缓冲供协议编码追加写入；已提交前缀 `[tail_read_offset..tail_committed]` 受不变量保护不被回退。
    #[inline]
    pub(crate) fn stage_mut(&mut self) -> &mut Vec<u8> {
        self.stage_with_read_offset().0
    }

    /// 当前尚未发布的私有暂存字节数。
    #[inline]
    pub(crate) fn staged_len(&self) -> usize {
        self.tail_buf.len().saturating_sub(self.tail_committed)
    }

    /// 尾缓冲中是否已有已提交但尚未封入 `ready` 环的合并前缀。
    #[inline]
    pub(crate) fn has_committed_tail(&self) -> bool {
        self.tail_committed > self.tail_read_offset
    }

    /// O(1) 丢弃尾缓冲中尚未提交的全部字节，绝不触碰已提交前缀或发送环。
    #[inline]
    pub(crate) fn discard_staged(&mut self) {
        self.tail_buf.truncate(self.tail_committed);
    }

    /// 是否存在尚未发完的已提交字节（含在途缓冲、已封存队列与尾缓冲已提交前缀）。
    #[inline]
    pub(crate) fn has_unsent(&self) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|b| self.in_flight_offset < b.len())
            || self.ready_len() > 0
            || self.tail_committed > self.tail_read_offset
    }

    /// 是否已有正在驱动中的在途缓冲或就地部分发送中的尾缓冲。
    #[inline]
    pub(crate) fn has_in_flight(&self) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|b| self.in_flight_offset < b.len())
            || self.tail_in_flight
    }

    /// 在给定 `promote_ready` 策略下是否存在立即可发送的字节（零副作用、不触发诊断计数）。
    #[cfg(any(unix, feature = "tls-custom"))]
    #[inline]
    pub(crate) fn has_sendable(&self, promote_ready: bool) -> bool {
        if promote_ready {
            self.has_unsent()
        } else {
            self.has_in_flight()
        }
    }

    /// 当前尾缓冲中已发送前缀的偏移量（部分写出尚未排空时非零）。
    #[cfg(test)]
    #[inline]
    pub(crate) fn tail_read_offset(&self) -> usize {
        self.tail_read_offset
    }

    /// 已提交队列是否还能再接纳一个独立封存槽位。
    #[inline]
    pub(crate) fn has_ready_slot(&self) -> bool {
        self.committed_slots() < READY_SLOTS
    }

    /// 在严格维持 FIFO 顺序的前提下封存当前尾缓冲已提交前缀；若尾缓冲正处于就地部分发送，则无拷贝升格至 `in_flight`。
    fn seal_tail_preserving_order(&mut self) -> Result<(), Error> {
        if self.tail_committed <= self.tail_read_offset {
            return Ok(());
        }
        if self.tail_in_flight && self.in_flight.is_none() {
            let (committed, off) = self.take_committed_tail()?;
            self.in_flight = Some(committed);
            self.in_flight_offset = off;
            return Ok(());
        }
        if self.ready_len() >= READY_SLOTS {
            return Err(Error::Busy);
        }
        let (mut committed, off) = self.take_committed_tail()?;
        if off > 0 {
            drop(committed.drain(..off));
        }
        self.ready_push_back(committed);
        Ok(())
    }

    /// 将尾缓冲中已提交前缀封入 `ready` 槽位，为后续大请求腾出完整 `max_request_len` 编码预算。
    pub(crate) fn seal_committed_tail(&mut self) -> Result<(), Error> {
        self.seal_tail_preserving_order()
    }

    /// 把私有暂存字节原子发布至有界发送环：
    ///
    /// 尾缓冲内连续发布仅推进 `tail_committed` 游标，实现零拷贝零分配合并；
    /// 已封存槽位已满且尚无活跃尾槽时返回 [`Error::Busy`] 触发自然背压。
    #[inline]
    pub(crate) fn commit_staged(&mut self) -> Result<usize, Error> {
        let len = self.staged_len();
        if len == 0 {
            return Ok(0);
        }
        if self.tail_buf.len().saturating_sub(self.tail_read_offset) > self.max_request_len {
            return Err(Error::Limit("staged request exceeds max_request_len"));
        }
        if !self.has_committed_tail() && self.ready_len() >= READY_SLOTS {
            return Err(Error::Busy);
        }
        self.tail_committed = self.tail_buf.len();
        Ok(len)
    }

    /// 提交 5 字节 `Terminate` 报文：若连接从未执行普通查询且无空闲复用槽，
    /// 仅精确预留 5 字节，避免短生命周期建连在关闭前白白分配 4 KiB 尾缓冲。
    pub(crate) fn commit_terminate(&mut self) -> Result<usize, Error> {
        self.discard_staged();
        let max_len = self.max_request_len;
        if max_len < 5 {
            return Err(Error::Limit("Terminate frame exceeds max_request_len"));
        }
        let committed_unread = self.tail_buf.len().saturating_sub(self.tail_read_offset);
        if committed_unread.saturating_add(5) > max_len {
            // 需封存当前尾缓冲后新建尾段：预检封存槽与新尾槽均可用，保证不足时零副作用返回 Busy。
            let promote_to_inflight = self.tail_in_flight && self.in_flight.is_none();
            if !promote_to_inflight && !self.has_ready_slot() {
                return Err(Error::Busy);
            }
            if !promote_to_inflight && self.ready_len().saturating_add(1) >= READY_SLOTS {
                return Err(Error::Busy);
            }
            self.seal_committed_tail()?;
        } else {
            if !self.has_committed_tail() && self.ready_len() >= READY_SLOTS {
                return Err(Error::Busy);
            }
            if self.tail_buf.len().saturating_add(5) > max_len && self.tail_read_offset > 0 {
                self.tail_buf.copy_within(self.tail_read_offset.., 0);
                self.tail_buf.truncate(committed_unread);
                self.tail_committed = self.tail_committed.saturating_sub(self.tail_read_offset);
                self.tail_read_offset = 0;
            }
        }
        if self.spare_len == 0 && self.tail_buf.capacity() == 0 && self.tail_buf.is_empty() {
            self.tail_buf.try_reserve_exact(5)?;
        }
        if let Err(err) = crate::wire::encode_terminate(self.stage_mut(), max_len) {
            self.discard_staged();
            return Err(err);
        }
        if let Err(err) = self.commit_staged() {
            self.discard_staged();
            return Err(err);
        }
        Ok(5)
    }

    /// 直接移交调用方拥有的完整请求缓冲（如 `COPY IN` 零拷贝包）进入发送环，严格保持 FIFO 顺序。
    pub(crate) fn commit_owned(&mut self, bytes: Vec<u8>) -> Result<(), Error> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > self.max_request_len {
            return Err(Error::Limit("request packet exceeds max_request_len"));
        }
        if !self.has_ready_slot() {
            return Err(Error::Busy);
        }
        self.seal_tail_preserving_order()?;
        self.ready_push_back(bytes);
        Ok(())
    }

    /// 推进并取出下一段待由底层驱动发送的 `(Vec<u8>, offset)`。
    ///
    /// `promote_ready` 为 `false` 时（例如 `SendPolicy::CoalesceBuffered` 下缓冲中已有完整帧），
    /// 仅推进当前已在途的缓冲，暂不从 `ready` 或尾缓冲提拔新槽。
    #[inline]
    pub(crate) fn take_for_send(
        &mut self,
        promote_ready: bool,
    ) -> Result<Option<(Vec<u8>, usize)>, Error> {
        if let Some(buf) = self.in_flight.take() {
            if self.in_flight_offset < buf.len() {
                return Ok(Some((buf, self.in_flight_offset)));
            }
            self.recycle(buf);
            self.in_flight_offset = 0;
        }
        if self.tail_in_flight && self.tail_read_offset < self.tail_committed {
            let (next, off) = self.take_committed_tail()?;
            self.in_flight_offset = off;
            return Ok(Some((next, off)));
        }
        if !promote_ready {
            return Ok(None);
        }
        #[cfg(feature = "diagnostics")]
        let tail_already_counted = self.tail_submission_counted;
        let (next, off, count_submission) = if let Some(buf) = self.ready_pop_front() {
            (buf, 0, true)
        } else if self.tail_committed > self.tail_read_offset {
            let (buf, off) = self.take_committed_tail()?;
            #[cfg(feature = "diagnostics")]
            let should_count = !tail_already_counted;
            #[cfg(not(feature = "diagnostics"))]
            let should_count = false;
            (buf, off, should_count)
        } else {
            return Ok(None);
        };
        self.in_flight_offset = off;
        #[cfg(feature = "diagnostics")]
        if count_submission {
            crate::diagnostics::tx_ring_submission();
        }
        #[cfg(not(feature = "diagnostics"))]
        let _ = count_submission;
        Ok(Some((next, off)))
    }

    /// 借用当前在途或队首待发送切片（用于非阻塞乐观写或 TLS 原地加密），返回剩余待写字节。
    ///
    /// 当无 `in_flight` 且无已封存 `ready` 槽位时，直接原地借用 `tail_buf[tail_read_offset..tail_committed]`，
    /// 避免换出 `tail_buf` 触发额外 `spare` 缓冲分配与双缓冲 L1d 缓存乒乓。
    #[cfg(any(feature = "tls-custom", unix))]
    #[inline]
    pub(crate) fn peek_for_send(&mut self, promote_ready: bool) -> Option<&[u8]> {
        let exhausted = self
            .in_flight
            .as_ref()
            .is_some_and(|b| self.in_flight_offset >= b.len());
        if exhausted {
            if let Some(done) = self.in_flight.take() {
                self.recycle(done);
            }
            self.in_flight_offset = 0;
        }
        if self.in_flight.is_some() {
            return self
                .in_flight
                .as_ref()
                .and_then(|b| b.get(self.in_flight_offset..));
        }
        if self.tail_in_flight && self.tail_read_offset < self.tail_committed {
            return self
                .tail_buf
                .get(self.tail_read_offset..self.tail_committed);
        }
        if !promote_ready {
            return None;
        }
        if let Some(next) = self.ready_pop_front() {
            self.in_flight = Some(next);
            self.in_flight_offset = 0;
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::tx_ring_submission();
            return self.in_flight.as_deref();
        }
        if self.tail_committed > self.tail_read_offset {
            return self
                .tail_buf
                .get(self.tail_read_offset..self.tail_committed);
        }
        None
    }

    /// 在 `promote_ready` 策略下是否存在 2 段及以上可合并的独立待发切片（用于决定是否走向量化发送或 TLS 单记录合包）。
    #[cfg(any(unix, feature = "tls-custom", test))]
    #[inline]
    pub(crate) fn has_multiple_send_slices(&self, promote_ready: bool) -> bool {
        if !promote_ready {
            return false;
        }
        let in_flight_count = usize::from(
            self.in_flight
                .as_ref()
                .is_some_and(|b| self.in_flight_offset < b.len()),
        );
        let ready_count = self.ready_len();
        let tail_count = usize::from(self.tail_committed > self.tail_read_offset);
        in_flight_count + ready_count + tail_count >= 2
    }

    /// 按严格 FIFO 顺序收集全部待发槽位切片（`in_flight` -> `ready[0..4]` -> `tail_buf`）供向量化写出或 TLS 单记录合包。
    ///
    /// 返回 `(iovs, slice_count, total_bytes)`。
    #[cfg(any(unix, feature = "tls-custom", test))]
    #[inline]
    pub(crate) fn peek_iovecs(&mut self, promote_ready: bool) -> ([IoSlice<'_>; 6], usize, usize) {
        if self
            .in_flight
            .as_ref()
            .is_some_and(|b| self.in_flight_offset >= b.len())
        {
            if let Some(done) = self.in_flight.take() {
                self.recycle(done);
            }
            self.in_flight_offset = 0;
        }
        let mut iovs = [IoSlice::new(&[]); 6];
        let mut count = 0_usize;
        let mut total = 0_usize;

        if let Some(buf) = self.in_flight.as_deref()
            && let Some(slice) = buf.get(self.in_flight_offset..)
            && !slice.is_empty()
            && let Some(slot) = iovs.get_mut(count)
        {
            *slot = IoSlice::new(slice);
            count += 1;
            total = total.saturating_add(slice.len());
        }

        if self.tail_in_flight
            && self.tail_read_offset < self.tail_committed
            && let Some(slice) = self
                .tail_buf
                .get(self.tail_read_offset..self.tail_committed)
            && !slice.is_empty()
            && let Some(slot) = iovs.get_mut(count)
        {
            *slot = IoSlice::new(slice);
            count += 1;
            total = total.saturating_add(slice.len());
        }

        if promote_ready {
            let ready_len = self.ready_len();
            for step in 0..ready_len {
                let idx = usize::from(
                    self.ready_head
                        .wrapping_add(u8::try_from(step).unwrap_or(0))
                        & READY_MASK,
                );
                if let Some(Some(buf)) = self.ready.get(idx)
                    && !buf.is_empty()
                    && let Some(slot) = iovs.get_mut(count)
                {
                    *slot = IoSlice::new(buf);
                    count += 1;
                    total = total.saturating_add(buf.len());
                }
            }
            if !self.tail_in_flight
                && self.tail_committed > self.tail_read_offset
                && let Some(slice) = self
                    .tail_buf
                    .get(self.tail_read_offset..self.tail_committed)
                && !slice.is_empty()
                && let Some(slot) = iovs.get_mut(count)
            {
                *slot = IoSlice::new(slice);
                count += 1;
                total = total.saturating_add(slice.len());
            }
        }
        (iovs, count, total)
    }

    /// 跨 `in_flight` -> `ready` -> `tail_buf` 推进向量化写出或 TLS 合包的已消费总字节数（严格维持 FIFO 顺序与暂存区不变量）。
    #[cfg(any(unix, feature = "tls-custom", test))]
    #[inline]
    pub(crate) fn advance_vectored(&mut self, mut written: usize) {
        if written == 0 {
            return;
        }
        if let Some(buf) = self.in_flight.as_ref() {
            let rem = buf.len().saturating_sub(self.in_flight_offset);
            if written < rem {
                self.in_flight_offset = self.in_flight_offset.saturating_add(written);
                return;
            }
            written = written.saturating_sub(rem);
            if let Some(done) = self.in_flight.take() {
                self.recycle(done);
            }
            self.in_flight_offset = 0;
        }
        if written == 0 {
            return;
        }
        if self.tail_in_flight && self.tail_read_offset < self.tail_committed {
            let rem = self.tail_committed.saturating_sub(self.tail_read_offset);
            let step = written.min(rem);
            written = written.saturating_sub(step);
            self.advance_tail_committed(step);
            if written == 0 {
                return;
            }
        }
        while written > 0 {
            let Some(front) = self.ready_pop_front() else {
                break;
            };
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::tx_ring_submission();
            if written < front.len() {
                self.in_flight = Some(front);
                self.in_flight_offset = written;
                return;
            }
            written = written.saturating_sub(front.len());
            self.recycle(front);
        }
        if written > 0 && self.tail_committed > self.tail_read_offset {
            self.advance_tail_committed(written);
        }
    }

    #[cfg(any(feature = "tls-custom", unix, test))]
    #[inline]
    fn advance_tail_committed(&mut self, written: usize) {
        if written == 0 {
            return;
        }
        #[cfg(feature = "diagnostics")]
        if !self.tail_submission_counted {
            crate::diagnostics::tx_ring_submission();
            self.tail_submission_counted = true;
        }
        self.tail_read_offset = self
            .tail_read_offset
            .saturating_add(written)
            .min(self.tail_committed);
        if self.tail_read_offset >= self.tail_committed {
            if self.tail_buf.len() > self.tail_committed {
                let staged = self.tail_buf.len().saturating_sub(self.tail_committed);
                self.tail_buf.copy_within(self.tail_committed.., 0);
                self.tail_buf.truncate(staged);
            } else {
                self.tail_buf.clear();
            }
            self.tail_read_offset = 0;
            self.tail_committed = 0;
            self.tail_in_flight = false;
            #[cfg(feature = "diagnostics")]
            {
                self.tail_submission_counted = false;
            }
        } else {
            self.tail_in_flight = true;
            self.compact_tail_if_needed(false);
        }
    }

    /// 标记通过 [`Self::peek_for_send`] 已成功写出的字节数。
    #[cfg(any(feature = "tls-custom", unix))]
    #[inline]
    pub(crate) fn advance_in_flight(&mut self, written: usize) {
        if self.in_flight.is_some() {
            self.in_flight_offset = self.in_flight_offset.saturating_add(written);
            if self
                .in_flight
                .as_ref()
                .is_some_and(|b| self.in_flight_offset >= b.len())
            {
                if let Some(done) = self.in_flight.take() {
                    self.recycle(done);
                }
                self.in_flight_offset = 0;
            }
            return;
        }
        self.advance_tail_committed(written);
    }

    /// 归还由完成式发送操作交还的所有权缓冲与最新已写偏移。
    #[inline]
    pub(crate) fn return_from_send(&mut self, buf: Vec<u8>, new_offset: usize) {
        if new_offset >= buf.len() {
            self.recycle(buf);
            self.in_flight_offset = 0;
        } else {
            self.in_flight = Some(buf);
            self.in_flight_offset = new_offset;
        }
    }

    /// 优先从空闲槽取出一块可复用缓冲；若无空闲槽且尾缓冲完全空闲已分配，则直接移交尾缓冲所有权。
    #[inline]
    pub(crate) fn reclaim_spare_or_idle_tail(&mut self) -> Option<Vec<u8>> {
        if let Some(mut buf) = self.pop_spare() {
            buf.clear();
            return Some(buf);
        }
        if self.tail_buf.is_empty()
            && self.tail_committed == 0
            && self.tail_read_offset == 0
            && !self.tail_in_flight
            && self.tail_buf.capacity() > 0
        {
            #[cfg(feature = "diagnostics")]
            {
                self.tail_submission_counted = false;
            }
            return Some(std::mem::take(&mut self.tail_buf));
        }
        None
    }

    /// 释放多余空闲缓冲容量，保留初始稳态容量以避免下条查询立即重新分配。
    pub(crate) fn trim(&mut self) {
        self.spare.fill(None);
        self.spare_len = 0;
        let initial = self.initial_capacity();
        if self.tail_buf.is_empty() && self.tail_buf.capacity() > initial {
            self.tail_buf.shrink_to(initial);
        }
    }

    /// 断连或毒化时清空所有尚未进入内核的队列字节。
    #[cold]
    pub(crate) fn clear_all(&mut self) {
        self.tail_buf.clear();
        self.tail_read_offset = 0;
        self.tail_committed = 0;
        self.tail_in_flight = false;
        #[cfg(feature = "diagnostics")]
        {
            self.tail_submission_counted = false;
        }
        self.ready.fill(None);
        self.ready_head = 0;
        self.ready_tail = 0;
        self.in_flight = None;
        self.in_flight_offset = 0;
    }

    /// 抗编译器优化清零并释放全部发送缓冲（供取消密钥与启动敏感明文写出后清理）。
    #[cfg(feature = "tls-custom")]
    pub(crate) fn zeroize_all(&mut self) {
        std::mem::take(&mut self.tail_buf).zeroize();
        self.tail_read_offset = 0;
        self.tail_committed = 0;
        self.tail_in_flight = false;
        #[cfg(feature = "diagnostics")]
        {
            self.tail_submission_counted = false;
        }
        for slot in &mut self.ready {
            if let Some(mut buf) = slot.take() {
                buf.zeroize();
            }
        }
        self.ready_head = 0;
        self.ready_tail = 0;
        for slot in &mut self.spare {
            if let Some(mut buf) = slot.take() {
                buf.zeroize();
            }
        }
        self.spare_len = 0;
        if let Some(mut buf) = self.in_flight.take() {
            buf.zeroize();
        }
        self.in_flight_offset = 0;
    }

    #[inline]
    fn pop_spare(&mut self) -> Option<Vec<u8>> {
        if self.spare_len == 0 {
            return None;
        }
        self.spare_len = self.spare_len.saturating_sub(1);
        self.spare
            .get_mut(usize::from(self.spare_len))
            .and_then(Option::take)
    }

    #[inline]
    fn try_take_spare(&mut self) -> Result<Vec<u8>, Error> {
        if let Some(buf) = self.pop_spare() {
            return Ok(buf);
        }
        let mut buf = Vec::new();
        buf.try_reserve(self.initial_capacity())?;
        Ok(buf)
    }

    #[inline]
    fn recycle(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        // 仅回收容量不超过上限的缓冲，防止单次大请求扩容后超出槽位预算。
        if buf.capacity() <= self.max_request_len {
            if self.tail_buf.capacity() == 0 && self.tail_buf.is_empty() {
                self.tail_buf = buf;
                return;
            }
            if self.spare_len < SPARE_SLOTS_U8
                && let Some(slot) = self.spare.get_mut(usize::from(self.spare_len))
            {
                *slot = Some(buf);
                self.spare_len = self.spare_len.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;

    #[test]
    fn dual_cursor_coalesces_zero_copy_and_preserves_committed_on_discard() {
        let mut ring = TxRing::new(1024);
        ring.stage_mut().extend_from_slice(b"req1");
        assert_eq!(ring.staged_len(), 4);
        assert_eq!(ring.commit_staged().unwrap(), 4);
        assert!(ring.has_committed_tail());
        assert_eq!(ring.staged_len(), 0);

        // 连续提交在尾缓冲原地合并，且丢弃未提交后缀不影响已提交前缀。
        ring.stage_mut().extend_from_slice(b"req2");
        assert_eq!(ring.commit_staged().unwrap(), 4);
        ring.stage_mut().extend_from_slice(b"aborted");
        assert_eq!(ring.staged_len(), 7);
        ring.discard_staged();
        assert_eq!(ring.staged_len(), 0);
        assert!(ring.has_committed_tail());

        // 存在未发布尾随字节时取出发送，仅交付已提交前缀并完整保留未发布后缀。
        ring.stage_mut().extend_from_slice(b"tail");
        let (buf, off) = ring.take_for_send(true).unwrap().unwrap();
        assert_eq!(off, 0);
        assert_eq!(&buf, b"req1req2");
        assert!(!ring.has_committed_tail());
        assert_eq!(ring.staged_len(), 4);
        ring.return_from_send(buf, 8);

        assert_eq!(ring.commit_staged().unwrap(), 4);
        let (buf2, _) = ring.take_for_send(true).unwrap().unwrap();
        assert_eq!(&buf2, b"tail");
        ring.return_from_send(buf2, 4);
        assert!(!ring.has_unsent());
    }

    #[test]
    fn seal_committed_tail_and_commit_owned_preserve_fifo_and_backpressure() {
        let mut ring = TxRing::new(16);
        ring.stage_mut().extend_from_slice(b"0123456789");
        assert_eq!(ring.commit_staged().unwrap(), 10);
        // 封入 ready 槽后应释放完整 max_request_len 预算。
        ring.seal_committed_tail().unwrap();
        assert!(!ring.has_committed_tail());

        ring.stage_mut().extend_from_slice(b"abcdefghij");
        assert_eq!(ring.commit_staged().unwrap(), 10);
        // commit_owned 在尾缓冲非空时自动先封存尾缓冲再入队，保持严格 FIFO。
        ring.commit_owned(b"OWNED".to_vec()).unwrap();

        let (b1, _) = ring.take_for_send(true).unwrap().unwrap();
        assert_eq!(&b1, b"0123456789");
        ring.return_from_send(b1, 10);

        let (b2, _) = ring.take_for_send(true).unwrap().unwrap();
        assert_eq!(&b2, b"abcdefghij");
        ring.return_from_send(b2, 10);

        let (b3, _) = ring.take_for_send(true).unwrap().unwrap();
        assert_eq!(&b3, b"OWNED");
        ring.return_from_send(b3, 5);
        assert!(!ring.has_unsent());

        // 装满 4 槽后继续 commit_owned 触发 Busy 背压。
        for i in 0_u8..4 {
            ring.commit_owned(vec![i]).unwrap();
        }
        assert!(!ring.has_ready_slot());
        assert!(matches!(ring.commit_owned(vec![9]), Err(Error::Busy)));
    }

    #[test]
    fn single_inflight_take_reuses_same_tail_buffer_without_second_alloc() {
        let mut ring = TxRing::new(4096);
        let initial_ptr = ring.stage_mut().as_ptr();
        ring.stage_mut().extend_from_slice(b"query1");
        assert_eq!(ring.commit_staged().unwrap(), 6);

        let (buf, off) = ring.take_for_send(true).unwrap().unwrap();
        assert_eq!(off, 0);
        assert_eq!(buf.as_ptr(), initial_ptr);
        // 无暂存后缀且无空闲槽时尾缓冲延迟占位，不分配第二块 4 KiB 缓冲。
        assert_eq!(ring.tail_buf.capacity(), 0);
        assert_eq!(ring.spare_len, 0);

        ring.return_from_send(buf, 6);
        // 归还后直接回填 tail_buf，复用同一块热缓存分配。
        assert_eq!(ring.spare_len, 0);
        assert_eq!(ring.stage_mut().as_ptr(), initial_ptr);
    }

    #[cfg(any(feature = "tls-custom", unix))]
    #[test]
    fn peek_for_send_borrows_tail_in_place_and_preserves_partial_fifo() {
        let mut ring = TxRing::new(1024);
        let initial_ptr = ring.stage_mut().as_ptr();
        ring.stage_mut().extend_from_slice(b"hello-world");
        assert_eq!(ring.commit_staged().unwrap(), 11);
        // 保留未提交暂存后缀。
        ring.stage_mut().extend_from_slice(b"STAGED");

        // 原地借用 tail_buf 切片，零缓冲换出、零 spare 分配。
        let slice1 = ring.peek_for_send(true).unwrap();
        assert_eq!(slice1, b"hello-world");
        assert_eq!(slice1.as_ptr(), initial_ptr);
        assert_eq!(ring.spare_len, 0);
        assert!(ring.in_flight.is_none());

        // 部分写出 5 字节后，即使 promote_ready=false 也必须续发剩余部分。
        ring.advance_in_flight(5);
        assert!(ring.has_unsent());
        let slice2 = ring.peek_for_send(false).unwrap();
        assert_eq!(slice2, b"-world");

        // 写完已提交前缀后原地紧凑保留暂存后缀。
        ring.advance_in_flight(6);
        assert!(!ring.has_unsent());
        assert_eq!(ring.staged_len(), 6);
        assert_eq!(ring.commit_staged().unwrap(), 6);

        // 部分发送期间插入 commit_owned 必须严格维持 FIFO 顺序。
        assert_eq!(ring.peek_for_send(true).unwrap(), b"STAGED");
        ring.advance_in_flight(2);
        ring.commit_owned(b"NEXT".to_vec()).unwrap();
        assert_eq!(ring.peek_for_send(false).unwrap(), b"AGED");
        ring.advance_in_flight(4);
        assert_eq!(ring.peek_for_send(true).unwrap(), b"NEXT");
        ring.advance_in_flight(4);
        assert!(!ring.has_unsent());
    }

    #[test]
    fn commit_terminate_reserves_exact_five_bytes_on_fresh_ring() {
        let mut ring = TxRing::new(4096);
        assert_eq!(ring.tail_buf.capacity(), 0);
        let committed = ring.commit_terminate().unwrap();
        assert_eq!(committed, 5);
        assert_eq!(ring.tail_buf.capacity(), 5);
        assert_eq!(
            ring.take_for_send(true).unwrap().unwrap(),
            (vec![b'X', 0, 0, 0, 4], 0)
        );
    }

    #[test]
    fn commit_terminate_reuses_recycled_spare_buffer() {
        let mut ring = TxRing::new(4096);
        let recycled = Vec::with_capacity(64);
        let recycled_ptr = recycled.as_ptr();
        if let Some(slot) = ring.spare.first_mut() {
            *slot = Some(recycled);
        }
        ring.spare_len = 1;
        assert_eq!(ring.tail_buf.capacity(), 0);
        assert_eq!(ring.commit_terminate().unwrap(), 5);
        assert_eq!(ring.spare_len, 0);
        assert_eq!(ring.tail_buf.as_ptr(), recycled_ptr);
        assert_eq!(ring.tail_buf.capacity(), 64);
    }

    #[test]
    fn vectored_gather_and_partial_advance_preserve_fifo_and_staged_tail() {
        let mut ring = TxRing::new(1024);
        ring.commit_owned(b"ONE-".to_vec()).unwrap();
        ring.commit_owned(b"TWO-".to_vec()).unwrap();
        ring.stage_mut().extend_from_slice(b"THREE");
        ring.commit_staged().unwrap();
        ring.stage_mut().extend_from_slice(b"STAGED");

        assert!(ring.has_multiple_send_slices(true));
        let (iovs, count, total) = ring.peek_iovecs(true);
        assert_eq!(count, 3);
        assert_eq!(total, 13);
        let gathered: Vec<u8> = iovs
            .get(..count)
            .unwrap()
            .iter()
            .flat_map(|s| s.iter().copied())
            .collect();
        assert_eq!(gathered, b"ONE-TWO-THREE");

        // 部分写出 6 字节（跨过 ONE- 且吃掉 TWO- 的前 2 字节）。
        ring.advance_vectored(6);
        assert!(ring.has_multiple_send_slices(true));
        let (iovs2, count2, total2) = ring.peek_iovecs(true);
        assert_eq!(count2, 2);
        assert_eq!(total2, 7);
        let gathered2: Vec<u8> = iovs2
            .get(..count2)
            .unwrap()
            .iter()
            .flat_map(|s| s.iter().copied())
            .collect();
        assert_eq!(gathered2, b"O-THREE");

        // 全部写完已提交前缀后，未提交暂存后缀仍完好保留。
        ring.advance_vectored(7);
        assert!(!ring.has_unsent());
        assert_eq!(ring.staged_len(), 6);
        ring.commit_staged().unwrap();
        let (buf, _) = ring.take_for_send(true).unwrap().unwrap();
        assert_eq!(&buf, b"STAGED");
        ring.return_from_send(buf, 6);
        assert!(!ring.has_unsent());
    }

    #[test]
    fn sustained_partial_tail_backpressure_compacts_and_preserves_in_flight() {
        let mut ring = TxRing::new(512);
        // 持续在未排空尾缓冲的前提下交替部分写出与追加新请求，验证 tail_buf 有界压缩且不破坏在途语义。
        let mut expected = Vec::new();
        let mut received = Vec::new();
        for round in 0_u32..40 {
            let chunk = format!("R{round:03}-PAYLOAD-DATA;");
            ring.stage_mut().extend_from_slice(chunk.as_bytes());
            ring.commit_staged().unwrap();
            expected.extend_from_slice(chunk.as_bytes());

            // 每次仅消费半块，使 tail_buf 始终保持部分已发未排空状态。
            let (iovs, count, _) = ring.peek_iovecs(true);
            assert!(count >= 1);
            let slice = &*iovs[0];
            let step = (slice.len() / 2).max(1);
            received.extend_from_slice(slice.get(..step).unwrap());
            ring.advance_vectored(step);
            assert!(ring.has_in_flight(), "部分写出后原地压缩不得清除在途标记");
            assert!(
                ring.tail_buf.len() <= 512,
                "持续背压下 tail_buf 长度必须保持在 max_request_len 内，实际 {}",
                ring.tail_buf.len()
            );
        }
        // 排空剩余字节并核对字节流严格保序无丢失。
        while ring.has_unsent() {
            let (iovs, count, _) = ring.peek_iovecs(false);
            assert_eq!(count, 1);
            let slice = &*iovs[0];
            received.extend_from_slice(slice);
            let len = slice.len();
            ring.advance_vectored(len);
        }
        assert!(!ring.has_in_flight());
        assert_eq!(received, expected);
    }

    #[test]
    fn reclaim_spare_or_idle_tail_prefers_spare_and_protects_active_tail() {
        let mut ring = TxRing::new(4096);
        assert!(ring.reclaim_spare_or_idle_tail().is_none());

        let tail_ptr = ring.stage_mut().as_ptr();
        assert!(ring.tail_buf.capacity() > 0);
        // 含未提交暂存字节时不得移交尾缓冲。
        ring.stage_mut().push(b'Q');
        assert!(ring.reclaim_spare_or_idle_tail().is_none());

        // 丢弃暂存使尾缓冲完全空闲后可直接移交。
        ring.discard_staged();
        let reclaimed_tail = ring.reclaim_spare_or_idle_tail().unwrap();
        assert_eq!(reclaimed_tail.as_ptr(), tail_ptr);
        assert!(reclaimed_tail.is_empty());
        assert_eq!(ring.tail_buf.capacity(), 0);

        // 同时存在 tail_buf 与 spare 时优先弹出 spare。
        let _ = ring.stage_mut();
        let spare_ptr = reclaimed_tail.as_ptr();
        ring.return_from_send(reclaimed_tail, 0);
        assert_eq!(ring.spare_len, 1);
        let from_spare = ring.reclaim_spare_or_idle_tail().unwrap();
        assert_eq!(from_spare.as_ptr(), spare_ptr);
        assert_eq!(ring.spare_len, 0);
        assert!(ring.tail_buf.capacity() > 0);
    }

    #[test]
    fn stage_with_read_offset_and_commit_terminate_handle_tight_tail_headroom() {
        // 1. 剩余可写空间紧迫时 stage_with_read_offset 立即前移压缩已发送前缀并返回 0 偏移。
        let mut ring = TxRing::new(4096);
        ring.stage_mut().extend_from_slice(&[b'A'; 3600]);
        ring.commit_staged().unwrap();
        let (_, count, _) = ring.peek_iovecs(true);
        assert_eq!(count, 1);
        ring.advance_vectored(400);
        assert_eq!(ring.tail_read_offset(), 400);

        let (buf, read_offset) = ring.stage_with_read_offset();
        assert_eq!(read_offset, 0);
        assert_eq!(buf.len(), 3200);

        // 2. commit_terminate 在尾缓冲存在部分已发前缀时先原地压缩，无需额外封存槽。
        let mut ring_compact = TxRing::new(16);
        ring_compact
            .stage_mut()
            .extend_from_slice(b"0123456789ABCD");
        ring_compact.commit_staged().unwrap();
        ring_compact.advance_vectored(6);
        ring_compact.stage_mut().extend_from_slice(b"XX");
        assert_eq!(ring_compact.commit_terminate().unwrap(), 5);
        assert_eq!(ring_compact.ready_len(), 0);
        let (out1, off1) = ring_compact.take_for_send(true).unwrap().unwrap();
        assert_eq!(out1.get(off1..), Some(b"6789ABCDX\0\0\0\x04".as_slice()));

        // 3. commit_terminate 在未发已提交前缀占满尾缓冲时自动封存前序请求再编码 Terminate，保持 FIFO 顺序。
        let mut ring_seal = TxRing::new(16);
        ring_seal.stage_mut().extend_from_slice(b"0123456789ABCD");
        ring_seal.commit_staged().unwrap();
        ring_seal.stage_mut().push(b'Z');
        assert_eq!(ring_seal.commit_terminate().unwrap(), 5);
        assert_eq!(ring_seal.ready_len(), 1);
        let (first_pkt, f_off) = ring_seal.take_for_send(true).unwrap().unwrap();
        assert_eq!(first_pkt.get(f_off..), Some(b"0123456789ABCD".as_slice()));
        ring_seal.return_from_send(first_pkt, 14);
        let (term_pkt, t_off) = ring_seal.take_for_send(true).unwrap().unwrap();
        assert_eq!(term_pkt.get(t_off..), Some(b"X\0\0\0\x04".as_slice()));
    }
}
