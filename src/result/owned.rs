//! 支持自定义 [`Allocator`] 的有界拥有型结果批次存储。
//!
//! 所有行载荷紧凑连续存储于单块缓冲区（arena）中，可跨多次查询或流水线批次重复复用，
//! 实现稳态零堆分配，并提供不可失败的 [`ExactSizeIterator`] [`OwnedRows`]。

use std::alloc::{Allocator, Global};

use crate::{
    Error,
    result::{RowLayout, RowView},
};

/// 拥有型批次存储的容量增长策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllocationPolicy {
    /// 按需在 `max_bytes` 上限内倍增扩容（首次最小预留 256 字节，避免小阶梯抖动）。
    Grow,
    /// 禁止隐式增长，仅使用当前已预留容量。
    Fixed,
}

/// 紧凑、有界、可复用的多行拥有型存储，支持自定义 [`Allocator`]。
///
/// 各行载荷连续存储，行索引只保存结束偏移，每行占用一个 `usize`。
pub struct OwnedBatch<A: Allocator = Global> {
    layout: RowLayout,
    policy: AllocationPolicy,
    max_bytes: usize,
    data: Vec<u8, A>,
    row_ends: Vec<usize, A>,
}

impl<A: Allocator> std::fmt::Debug for OwnedBatch<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedBatch")
            .field("rows", &self.row_ends.len())
            .field("columns", &self.layout.len())
            .field("payload_len", &self.data.len())
            .field("max_bytes", &self.max_bytes)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl OwnedBatch<Global> {
    /// 使用全局分配器构造有界结果批。
    #[must_use]
    pub fn new(max_bytes: usize, policy: AllocationPolicy) -> Self {
        Self::new_in(max_bytes, policy, Global)
    }

    /// 预分配指定容量（用于零分配稳态复用与 `AllocationPolicy::Fixed` 场景）。
    pub fn with_capacity(
        max_bytes: usize,
        initial_data_bytes: usize,
        initial_rows: usize,
        policy: AllocationPolicy,
    ) -> Result<Self, Error> {
        Self::with_capacity_in(max_bytes, initial_data_bytes, initial_rows, policy, Global)
    }
}

impl<A: Allocator + Clone> OwnedBatch<A> {
    /// 使用自定义分配器构造有界结果批（零 `unsafe` 接入 worker 本地 bump/slab arena）。
    #[must_use]
    pub fn new_in(max_bytes: usize, policy: AllocationPolicy, alloc: A) -> Self {
        Self {
            layout: RowLayout::empty(),
            policy,
            max_bytes,
            data: Vec::new_in(alloc.clone()),
            row_ends: Vec::new_in(alloc),
        }
    }

    /// 使用自定义分配器并按显式容量预分配存储。
    pub fn with_capacity_in(
        max_bytes: usize,
        initial_data_bytes: usize,
        initial_rows: usize,
        policy: AllocationPolicy,
        alloc: A,
    ) -> Result<Self, Error> {
        let meta_bytes = initial_rows
            .checked_mul(size_of::<usize>())
            .ok_or_else(|| Error::Limit("owned batch row capacity overflow"))?;
        let total = initial_data_bytes
            .checked_add(meta_bytes)
            .ok_or_else(|| Error::Limit("owned batch initial capacity overflow"))?;
        if total > max_bytes {
            return Err(Error::Limit(
                "owned batch initial capacity exceeds max_bytes",
            ));
        }
        let mut data = Vec::new_in(alloc.clone());
        data.try_reserve_exact(initial_data_bytes)?;
        let mut row_ends = Vec::new_in(alloc);
        row_ends.try_reserve_exact(initial_rows)?;
        let batch = Self {
            layout: RowLayout::empty(),
            policy,
            max_bytes,
            data,
            row_ends,
        };
        if batch.checked_reserved_bytes().is_none_or(|b| b > max_bytes) {
            return Err(Error::Limit(
                "owned batch allocator retained excess capacity",
            ));
        }
        Ok(batch)
    }
}

impl<A: Allocator> OwnedBatch<A> {
    /// 清空已保存的行数据与布局，但保留已分配底层容量供下一次查询复用。
    #[inline]
    pub fn clear_for_reuse(&mut self) {
        self.data.clear();
        self.row_ends.clear();
        self.layout = RowLayout::empty();
    }

    /// 仅清空行载荷与行索引（保留当前布局与底层容量，配合 [`Self::set_layout_if_changed`] 实现同语句复用零原子开销）。
    #[inline]
    pub(crate) fn clear_rows_only(&mut self) {
        self.data.clear();
        self.row_ends.clear();
    }

    #[inline]
    pub(crate) fn reconfigure_for_reuse(&mut self, max_bytes: usize) -> Result<(), Error> {
        self.clear_rows_only();
        if self.checked_reserved_bytes().is_none_or(|b| b > max_bytes) {
            match self.policy {
                AllocationPolicy::Fixed => {
                    self.clear_layout();
                    return Err(Error::Limit(
                        "owned batch reserved capacity exceeds max_bytes",
                    ));
                }
                AllocationPolicy::Grow => {
                    self.data.shrink_to_fit();
                    self.row_ends.shrink_to_fit();
                    if self.checked_reserved_bytes().is_none_or(|b| b > max_bytes) {
                        self.clear_layout();
                        return Err(Error::Limit(
                            "owned batch allocator retained excess capacity",
                        ));
                    }
                }
            }
        }
        self.max_bytes = max_bytes;
        Ok(())
    }

    /// 将布局复位为空布局（用于发包前置校验失败时保持与 `clear_for_reuse` 一致的空批语义）。
    #[inline]
    pub(crate) fn clear_layout(&mut self) {
        self.layout = RowLayout::empty();
    }

    /// 仅当目标布局与当前布局不共享同一底层 `Arc` 时才更新，同语句复用零原子引用计数增减。
    #[inline]
    pub(crate) fn set_layout_if_changed(&mut self, layout: &RowLayout) {
        if !self.layout.ptr_eq(layout) {
            self.layout = layout.clone();
        }
    }

    /// 清空行载荷并按 `ptr_eq` 按需更新布局（同语句/同游标分批复用零原子操作）。
    #[inline]
    pub(crate) fn clear_rows_for_layout(&mut self, layout: &RowLayout) {
        self.data.clear();
        self.row_ends.clear();
        self.set_layout_if_changed(layout);
    }

    /// 清空行载荷并直接移入新所有权布局（避免多余 `Arc` 引用计数增减）。
    #[inline]
    pub(crate) fn clear_rows_with_owned_layout(&mut self, layout: RowLayout) {
        self.data.clear();
        self.row_ends.clear();
        self.layout = layout;
    }

    /// 返回当前批次的列布局。
    #[must_use]
    #[inline]
    pub fn layout(&self) -> &RowLayout {
        &self.layout
    }

    /// 返回底层分配器引用。
    #[must_use]
    #[inline]
    pub fn allocator(&self) -> &A {
        self.data.allocator()
    }

    /// 已保存的行数。
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.row_ends.len()
    }

    /// 是否不含任何行。
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.row_ends.is_empty()
    }

    /// 当前已用字节数（载荷字节 + 行索引槽位字节）。
    #[must_use]
    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.data
            .len()
            .saturating_add(self.row_ends.len().saturating_mul(size_of::<usize>()))
    }

    /// 计算当前底层已预留总字节数（载荷容量 + 行索引槽位容量），算术溢出时返回 `None`。
    #[inline]
    fn checked_reserved_bytes(&self) -> Option<usize> {
        self.row_ends
            .capacity()
            .checked_mul(size_of::<usize>())
            .and_then(|rows_bytes| self.data.capacity().checked_add(rows_bytes))
    }

    /// 行载荷与行索引缓冲的总容量预算。分配器的对齐、元数据及扩缩容期间的临时内存另计。
    #[must_use]
    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// 当前分配策略。
    #[must_use]
    #[inline]
    pub fn policy(&self) -> AllocationPolicy {
        self.policy
    }

    /// 在首次写入空增长型批次前按已知行缓冲规模一步到位预留容量，消除几何倍增重分配；
    /// 超预算或自定义分配器过度保留时静默回退至按需扩容，绝不改变错误语义。
    #[inline]
    pub(crate) fn hint_initial_grow(&mut self, rows: usize, data_bytes: usize) {
        if self.policy != AllocationPolicy::Grow
            || self.data.capacity() != 0
            || self.row_ends.capacity() != 0
            || rows == 0
        {
            return;
        }
        let Some(rows_bytes) = rows.checked_mul(size_of::<usize>()) else {
            return;
        };
        let Some(total) = data_bytes.checked_add(rows_bytes) else {
            return;
        };
        if total > self.max_bytes {
            return;
        }
        if self.data.try_reserve_exact(data_bytes).is_err() {
            return;
        }
        if self.row_ends.try_reserve_exact(rows).is_err() {
            self.data.shrink_to_fit();
            return;
        }
        if self
            .checked_reserved_bytes()
            .is_none_or(|b| b > self.max_bytes)
        {
            self.data.shrink_to_fit();
            self.row_ends.shrink_to_fit();
        }
    }

    /// 追加一条已经过线协议校验且列数与当前 `layout` 一致的 `DataRow` 字段区（不含 2 字节列头，读取零二次扫描）。
    ///
    /// 依托底层预留容量不变量 `data.capacity() + row_ends.capacity() * size_of::<usize>() <= max_bytes`，
    /// 稳态快路径仅需两次无溢出容量比较即可直写，将算术校验与扩容逻辑彻底下沉至冷分支。
    #[inline(always)]
    pub(crate) fn push_validated_fields(&mut self, fields: &[u8]) -> Result<(), Error> {
        if fields.len() <= self.data.capacity().saturating_sub(self.data.len())
            && self.row_ends.len() < self.row_ends.capacity()
        {
            self.data.extend_from_slice(fields);
            self.row_ends.push(self.data.len());

            #[cfg(feature = "diagnostics")]
            crate::diagnostics::owned_copy(fields.len());

            return Ok(());
        }
        self.push_validated_fields_slow(fields)
    }

    #[cold]
    #[inline(never)]
    fn push_validated_fields_slow(&mut self, fields: &[u8]) -> Result<(), Error> {
        let next_rows_bytes = self
            .row_ends
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_mul(size_of::<usize>()))
            .ok_or_else(|| Error::Limit("owned batch row count overflow"))?;
        let next_data_bytes = self
            .data
            .len()
            .checked_add(fields.len())
            .ok_or_else(|| Error::Limit("owned batch data bytes overflow"))?;
        let total_needed = next_data_bytes
            .checked_add(next_rows_bytes)
            .ok_or_else(|| Error::Limit("owned batch total size overflow"))?;
        if total_needed > self.max_bytes {
            return Err(Error::Limit("owned batch exceeds max_bytes"));
        }

        if self.row_ends.len() == self.row_ends.capacity() {
            self.grow_rows(next_data_bytes, next_rows_bytes)?;
        }
        if next_data_bytes > self.data.capacity() {
            self.grow_data(next_data_bytes)?;
        }

        self.data.extend_from_slice(fields);
        self.row_ends.push(self.data.len());

        #[cfg(feature = "diagnostics")]
        crate::diagnostics::owned_copy(fields.len());

        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn grow_rows(&mut self, next_data_bytes: usize, next_rows_bytes: usize) -> Result<(), Error> {
        if self.policy == AllocationPolicy::Fixed {
            return Err(Error::Limit("owned batch row capacity exhausted"));
        }
        let slot_sz = size_of::<usize>();
        let next_rows = self.row_ends.len().saturating_add(1);
        let geom_rows = self
            .row_ends
            .capacity()
            .saturating_mul(2)
            .max(16)
            .max(next_rows);
        let max_rows_now = self
            .max_bytes
            .saturating_sub(self.data.capacity().max(next_data_bytes))
            / slot_sz;
        let target = if geom_rows <= max_rows_now {
            geom_rows
        } else {
            // 接近共享 max_bytes 上限时按实测平均行宽切分剩余空间，避免 data 与 row_ends 交替缩容至零富余引发 O(N^2) 乒乓拷贝。
            let slack = self
                .max_bytes
                .saturating_sub(next_data_bytes.saturating_add(next_rows_bytes));
            let per_row = (next_data_bytes / next_rows).saturating_add(slot_sz);
            let extra_rows = slack / per_row;
            let desired_rows = next_rows.saturating_add(extra_rows).min(geom_rows);
            let desired_data_cap = self
                .max_bytes
                .saturating_sub(desired_rows.saturating_mul(slot_sz));
            if self.data.capacity() > desired_data_cap {
                self.data.shrink_to(desired_data_cap);
            }
            let available = self
                .max_bytes
                .saturating_sub(self.data.capacity().max(next_data_bytes));
            if available < next_rows_bytes {
                return Err(Error::Limit(
                    "owned batch allocator retained excess data capacity",
                ));
            }
            desired_rows.min(available / slot_sz).max(next_rows)
        };
        self.row_ends
            .try_reserve_exact(target.saturating_sub(self.row_ends.len()))?;
        if self
            .checked_reserved_bytes()
            .is_none_or(|total| total > self.max_bytes)
        {
            // 自定义分配器过度保留时立即缩回实际已用长度，防止后续写入继续复用超预算容量。
            self.row_ends.shrink_to_fit();
            return Err(Error::Limit(
                "owned batch allocator retained excess row capacity",
            ));
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn grow_data(&mut self, next_data_bytes: usize) -> Result<(), Error> {
        if self.policy == AllocationPolicy::Fixed {
            return Err(Error::Limit("owned batch data capacity exhausted"));
        }
        let slot_sz = size_of::<usize>();
        let next_rows = self.row_ends.len().saturating_add(1);
        let next_rows_bytes = next_rows.saturating_mul(slot_sz);
        let geom_data = self
            .data
            .capacity()
            .saturating_mul(2)
            .max(256)
            .max(next_data_bytes);
        let max_data_now = self
            .max_bytes
            .saturating_sub(self.row_ends.capacity().saturating_mul(slot_sz));
        let target = if geom_data <= max_data_now {
            geom_data
        } else {
            // 接近共享 max_bytes 上限时按实测平均行宽为双方预留匹配余量，单次重平衡即覆盖剩余全部行。
            let slack = self
                .max_bytes
                .saturating_sub(next_data_bytes.saturating_add(next_rows_bytes));
            let per_row = (next_data_bytes / next_rows).saturating_add(slot_sz);
            let extra_rows = slack / per_row;
            let desired_rows = next_rows.saturating_add(extra_rows);
            if self.row_ends.capacity() > desired_rows {
                // 这条记录的行索引将在载荷追加后写入，缩容目标始终 >= next_rows。
                self.row_ends.shrink_to(desired_rows);
            }
            let max_data_bytes = self
                .max_bytes
                .saturating_sub(self.row_ends.capacity().saturating_mul(slot_sz));
            if max_data_bytes < next_data_bytes {
                return Err(Error::Limit(
                    "owned batch allocator retained excess row capacity",
                ));
            }
            let desired_data = self
                .max_bytes
                .saturating_sub(desired_rows.saturating_mul(slot_sz));
            geom_data
                .min(desired_data)
                .max(next_data_bytes)
                .min(max_data_bytes)
        };
        self.data
            .try_reserve_exact(target.saturating_sub(self.data.len()))?;
        if self
            .checked_reserved_bytes()
            .is_none_or(|total| total > self.max_bytes)
        {
            // 自定义分配器过度保留时立即缩回实际已用长度，防止后续写入继续复用超预算容量。
            self.data.shrink_to_fit();
            return Err(Error::Limit(
                "owned batch allocator retained excess data capacity",
            ));
        }
        Ok(())
    }

    /// 零中间分配地将已校验的 [`RowView`] 追加写入本批次。
    #[inline]
    pub(crate) fn push_row_view(&mut self, row: RowView<'_>) -> Result<(), Error> {
        self.push_validated_fields(row.fields_bytes())
    }

    /// 按下标获取只读 [`RowView`]（零二次线协议扫描）。
    #[must_use]
    #[inline]
    pub fn get(&self, index: usize) -> Option<RowView<'_>> {
        let &end = self.row_ends.get(index)?;
        let start = if index == 0 {
            0
        } else {
            *self.row_ends.get(index.saturating_sub(1))?
        };
        let fields = self.data.get(start..end)?;
        Some(RowView::from_validated_fields(&self.layout, fields))
    }

    /// 不可失败地按行序迭代所有已存储的 [`RowView`]。
    #[must_use]
    #[inline]
    pub fn rows(&self) -> OwnedRows<'_> {
        OwnedRows {
            layout: &self.layout,
            data: &self.data,
            ends: &self.row_ends,
            prev_end: 0,
        }
    }
}

impl<'a, A: Allocator> IntoIterator for &'a OwnedBatch<A> {
    type Item = RowView<'a>;
    type IntoIter = OwnedRows<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.rows()
    }
}

/// 借用 [`OwnedBatch`] 列布局、行数据和行尾偏移的精确长度迭代器，支持 O(1) `nth`。
#[derive(Clone)]
pub struct OwnedRows<'a> {
    layout: &'a RowLayout,
    data: &'a [u8],
    ends: &'a [usize],
    prev_end: usize,
}

impl std::fmt::Debug for OwnedRows<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedRows")
            .field("remaining", &self.ends.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for OwnedRows<'a> {
    type Item = RowView<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&end, rest) = self.ends.split_first()?;
        self.ends = rest;
        let row_len = end.saturating_sub(self.prev_end);
        self.prev_end = end;
        let (fields, next_data) = self.data.split_at_checked(row_len)?;
        self.data = next_data;
        Some(RowView::from_validated_fields(self.layout, fields))
    }

    #[inline]
    fn fold<B, F>(self, mut accum: B, mut f: F) -> B
    where
        Self: Sized,
        F: FnMut(B, Self::Item) -> B,
    {
        let mut prev_end = self.prev_end;
        let mut data = self.data;
        for &end in self.ends {
            let row_len = end.saturating_sub(prev_end);
            let Some((fields, next_data)) = data.split_at_checked(row_len) else {
                break;
            };
            data = next_data;
            prev_end = end;
            accum = f(accum, RowView::from_validated_fields(self.layout, fields));
        }
        accum
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some((skipped, rest)) = self.ends.split_at_checked(n) else {
            self.ends = &[];
            self.data = &[];
            return None;
        };
        if let Some(&last_skipped) = skipped.last() {
            let skip_bytes = last_skipped.saturating_sub(self.prev_end);
            self.data = self.data.get(skip_bytes..).unwrap_or(&[]);
            self.prev_end = last_skipped;
        }
        self.ends = rest;
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.ends.len(), Some(self.ends.len()))
    }
}

impl DoubleEndedIterator for OwnedRows<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let (_, rest) = self.ends.split_last()?;
        let row_start = rest.last().copied().unwrap_or(self.prev_end);
        let rel_start = row_start.saturating_sub(self.prev_end);
        let (before, fields) = self.data.split_at_checked(rel_start)?;
        self.ends = rest;
        self.data = before;
        Some(RowView::from_validated_fields(self.layout, fields))
    }

    #[inline]
    fn rfold<B, F>(self, mut accum: B, mut f: F) -> B
    where
        Self: Sized,
        F: FnMut(B, Self::Item) -> B,
    {
        let mut rest_ends = self.ends;
        let mut data = self.data;
        while let Some((_, before_ends)) = rest_ends.split_last() {
            let row_start = before_ends.last().copied().unwrap_or(self.prev_end);
            let rel_start = row_start.saturating_sub(self.prev_end);
            let Some((before_data, fields)) = data.split_at_checked(rel_start) else {
                break;
            };
            rest_ends = before_ends;
            data = before_data;
            accum = f(accum, RowView::from_validated_fields(self.layout, fields));
        }
        accum
    }

    #[inline]
    fn nth_back(&mut self, n: usize) -> Option<Self::Item> {
        let keep_len = match self.ends.len().checked_sub(n) {
            Some(keep) if keep > 0 => keep,
            _ => {
                self.ends = &[];
                self.data = &[];
                return None;
            }
        };
        let kept = self.ends.get(..keep_len)?;
        let end = *kept.last()?;
        let rel_end = end.saturating_sub(self.prev_end);
        self.data = self.data.get(..rel_end)?;
        self.ends = kept;
        self.next_back()
    }
}

impl ExactSizeIterator for OwnedRows<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.ends.len()
    }
}

impl std::iter::FusedIterator for OwnedRows<'_> {}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;
    use crate::result::Column;
    use crate::types::{Format, Oid};

    #[test]
    fn grow_shares_capacity_across_changing_row_widths() {
        let budget = 128;
        let slot_bytes = size_of::<usize>();
        let mut batch = OwnedBatch::new(budget, AllocationPolicy::Grow);
        let reserved = |b: &OwnedBatch| b.data.capacity() + b.row_ends.capacity() * slot_bytes;
        for _ in 0..3 {
            let small_row = [0; 4];
            while batch.used_bytes() + small_row.len() + slot_bytes <= budget {
                batch.push_validated_fields(&small_row).unwrap();
                assert!(reserved(&batch) <= budget);
            }
            let rows = batch.len();
            assert!(batch.push_validated_fields(&small_row).is_err());
            assert_eq!(batch.len(), rows);

            batch.clear_for_reuse();
            let mut wide = vec![0; budget - slot_bytes];
            let field_len = i32::try_from(wide.len() - 4).unwrap();
            wide.first_chunk_mut::<4>()
                .unwrap()
                .copy_from_slice(&field_len.to_be_bytes());
            batch.push_validated_fields(&wide).unwrap();
            assert_eq!(batch.used_bytes(), budget);
            assert_eq!(reserved(&batch), budget);
            batch.clear_for_reuse();
        }
    }

    #[test]
    fn fixed_capacity_does_not_rebalance_preallocated_buffers() {
        let mut batch = OwnedBatch::with_capacity(128, 8, 2, AllocationPolicy::Fixed).unwrap();
        let row = [0; 4];
        for _ in 0..2 {
            batch.push_validated_fields(&row).unwrap();
            batch.push_validated_fields(&row).unwrap();
            assert!(batch.push_validated_fields(&row).is_err());
            batch.clear_for_reuse();
            assert!(batch.push_validated_fields(&[0; 9]).is_err());
            assert!(batch.is_empty());
            assert_eq!(batch.data.capacity(), 8);
            assert_eq!(batch.row_ends.capacity(), 2);
        }
    }

    #[test]
    fn row_layout_empty_is_canonical_and_row_index_compact() {
        assert_eq!(size_of::<RowLayout>(), size_of::<usize>());
        assert!(RowLayout::empty().ptr_eq(&RowLayout::from_columns(Vec::new())));
        assert_eq!(RowLayout::empty(), RowLayout::from_columns(Vec::new()));

        let layout = RowLayout::from_columns(vec![Column {
            name: "v".into(),
            table_oid: 0,
            column_attr: 0,
            type_oid: Oid::INT4,
            type_size: 4,
            type_modifier: -1,
            format: Format::Binary,
        }]);
        let mut batch = OwnedBatch::new(4096, AllocationPolicy::Grow);
        batch.layout = layout;
        batch
            .push_validated_fields(&[0, 0, 0, 4, 0, 0, 0, 10])
            .unwrap();
        batch
            .push_validated_fields(&[0xFF, 0xFF, 0xFF, 0xFF])
            .unwrap();
        batch
            .push_validated_fields(&[0, 0, 0, 4, 0, 0, 0, 42])
            .unwrap();
        let row = batch.get(0).unwrap();
        let views: [&dyn std::fmt::Debug; 4] = [&batch, &batch.rows(), &row, &row.cursor()];
        for view in views {
            assert!(!format!("{view:?}").contains("0, 0, 0, 4"));
        }
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.used_bytes(), 20 + 3 * size_of::<usize>());
        assert_eq!(batch.get(0).unwrap().get::<i32>(0).unwrap(), 10);
        assert_eq!(batch.get(1).unwrap().get::<Option<i32>>(0).unwrap(), None);
        assert_eq!(batch.get(2).unwrap().get::<i32>(0).unwrap(), 42);
        let vals: Vec<Option<i32>> = batch
            .rows()
            .map(|r| r.get::<Option<i32>>(0).unwrap())
            .collect();
        assert_eq!(vals, vec![Some(10), None, Some(42)]);

        let folded: Vec<Option<i32>> = batch.rows().fold(Vec::new(), |mut acc, r| {
            acc.push(r.get::<Option<i32>>(0).unwrap());
            acc
        });
        assert_eq!(folded, vec![Some(10), None, Some(42)]);

        let mut partial = batch.rows();
        assert_eq!(
            partial.next().unwrap().get::<Option<i32>>(0).unwrap(),
            Some(10)
        );
        let rest_folded: Vec<Option<i32>> = partial.fold(Vec::new(), |mut acc, r| {
            acc.push(r.get::<Option<i32>>(0).unwrap());
            acc
        });
        assert_eq!(rest_folded, vec![None, Some(42)]);

        let rfolded: Vec<Option<i32>> = batch.rows().rfold(Vec::new(), |mut acc, r| {
            acc.push(r.get::<Option<i32>>(0).unwrap());
            acc
        });
        assert_eq!(rfolded, vec![Some(42), None, Some(10)]);

        let mut partial_rev = batch.rows();
        assert_eq!(partial_rev.next(), batch.get(0));
        let rest_rfolded: Vec<Option<i32>> = partial_rev.rfold(Vec::new(), |mut acc, r| {
            acc.push(r.get::<Option<i32>>(0).unwrap());
            acc
        });
        assert_eq!(rest_rfolded, vec![Some(42), None]);

        let mut cursor = row.cursor();
        assert!(!cursor.is_empty());
        assert_eq!(cursor.decode_next::<i32>().unwrap(), 10);
        assert!(cursor.is_empty());
        assert_eq!(row.into_iter().count(), 1);
        assert_eq!(IntoIterator::into_iter(&row).count(), 1);

        batch.clear_rows_only();
        batch
            .push_validated_fields(&[0, 0, 0, 4, 0, 0, 0, 99])
            .unwrap();
        let mut single = batch.rows();
        assert_eq!(single.len(), 1);
        assert_eq!(single.next().unwrap().get::<i32>(0).unwrap(), 99);
        assert!(single.next().is_none());
    }

    #[test]
    fn grow_near_max_bytes_avoids_ping_pong_reallocation() {
        let budget = 65_536_usize;
        let mut batch = OwnedBatch::new(budget, AllocationPolicy::Grow);
        let row = [0_u8; 12];
        let mut inserted = 0_usize;
        let mut prev_data_cap = 0_usize;
        let mut prev_rows_cap = 0_usize;
        let mut cap_changes = 0_usize;
        while batch.push_validated_fields(&row).is_ok() {
            inserted += 1;
            let data_cap = batch.data.capacity();
            let rows_cap = batch.row_ends.capacity();
            if data_cap != prev_data_cap {
                cap_changes += 1;
                prev_data_cap = data_cap;
            }
            if rows_cap != prev_rows_cap {
                cap_changes += 1;
                prev_rows_cap = rows_cap;
            }
            let reserved = data_cap + rows_cap * size_of::<usize>();
            assert!(reserved <= budget);
        }
        assert_eq!(inserted, budget / (row.len() + size_of::<usize>()));
        // 按实测平均行宽切分剩余空间后，满载 64 KiB 仅需 O(log N) 次扩容/单次重平衡（远低于逐行乒乓的 ~1090 次）。
        assert!(
            cap_changes <= 24,
            "接近 max_bytes 时发生过多容量抖动：{cap_changes}"
        );
    }

    #[test]
    fn reconfigure_for_reuse_and_checked_reserved_bytes_enforce_bounds() {
        assert!(matches!(
            OwnedBatch::with_capacity(usize::MAX, 0, usize::MAX, AllocationPolicy::Fixed),
            Err(Error::Limit("owned batch row capacity overflow"))
        ));
        assert!(matches!(
            OwnedBatch::with_capacity(usize::MAX, usize::MAX, 1, AllocationPolicy::Fixed),
            Err(Error::Limit("owned batch initial capacity overflow"))
        ));

        let non_empty_layout = RowLayout::from_columns(vec![Column {
            name: "id".into(),
            table_oid: 0,
            column_attr: 0,
            type_oid: Oid::INT4,
            type_size: 4,
            type_modifier: -1,
            format: Format::Binary,
        }]);
        let mut grow_batch =
            OwnedBatch::with_capacity(512, 256, 8, AllocationPolicy::Grow).unwrap();
        grow_batch.layout = non_empty_layout.clone();
        grow_batch
            .push_validated_fields(&[0, 0, 0, 4, 0, 0, 0, 1])
            .unwrap();
        assert!(grow_batch.checked_reserved_bytes().unwrap() >= 256 + size_of::<[usize; 8]>());
        grow_batch.reconfigure_for_reuse(32).unwrap();
        assert!(grow_batch.is_empty());
        assert!(!grow_batch.layout().is_empty());
        assert!(grow_batch.layout().ptr_eq(&non_empty_layout));
        assert_eq!(grow_batch.max_bytes(), 32);
        assert!(grow_batch.checked_reserved_bytes().unwrap() <= 32);
        assert_eq!(
            grow_batch.checked_reserved_bytes(),
            Some(grow_batch.data.capacity() + grow_batch.row_ends.capacity() * size_of::<usize>())
        );

        let mut fixed_batch =
            OwnedBatch::with_capacity(128, 32, 4, AllocationPolicy::Fixed).unwrap();
        fixed_batch.layout = non_empty_layout;
        fixed_batch
            .push_validated_fields(&[0, 0, 0, 4, 0, 0, 0, 7])
            .unwrap();
        assert!(!fixed_batch.layout().is_empty());
        assert!(matches!(
            fixed_batch.reconfigure_for_reuse(16),
            Err(Error::Limit(
                "owned batch reserved capacity exceeds max_bytes"
            ))
        ));
        assert!(fixed_batch.is_empty());
        assert!(fixed_batch.layout().is_empty());
        assert_eq!(fixed_batch.max_bytes(), 128);
        fixed_batch.reconfigure_for_reuse(96).unwrap();
        assert_eq!(fixed_batch.max_bytes(), 96);
    }
}
