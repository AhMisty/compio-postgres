//! 统一零拷贝数据行视图与单遍顺序光标。
//!
//! 任何列解码失败（如 `UnexpectedNull` 或 `WrongType`）都仅返回 [`CodecError`]，绝不毒化行视图或底层连接。

use crate::{
    result::{RowLayout, WireColumnSpec},
    types::{CodecError, Decode, RawValue, err_invalid},
    wire::DataRow,
};

/// 解析一条 4 字节大端长度前缀字段并推进剩余切片（`-1` 及以下视为 SQL `NULL`）。
#[inline(always)]
fn split_wire_field(bytes: &[u8]) -> Result<(Option<&[u8]>, &[u8]), CodecError> {
    let Some((&len_bytes, after_len)) = bytes.split_first_chunk::<4>() else {
        return Err(err_invalid("truncated row field length"));
    };
    let len = i32::from_be_bytes(len_bytes);
    if len < 0 {
        return Ok((None, after_len));
    }
    let Ok(len) = usize::try_from(len.cast_unsigned()) else {
        return Err(err_invalid(
            "row field length exceeds platform address space",
        ));
    };
    let Some((field, next)) = after_len.split_at_checked(len) else {
        return Err(err_invalid("truncated row field payload"));
    };
    Ok((Some(field), next))
}

#[inline(never)]
fn skip_wire_fields(mut rest: &[u8], count: usize) -> Result<&[u8], CodecError> {
    for _ in 0..count {
        let (_, next) = split_wire_field(rest)?;
        rest = next;
    }
    Ok(rest)
}

/// 借用列布局以及协议帧或拥有型批次内字段字节的零拷贝数据行视图。
#[derive(Clone, Copy)]
pub struct RowView<'a> {
    layout: &'a RowLayout,
    fields_bytes: &'a [u8],
}

impl std::fmt::Debug for RowView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowView")
            .field("columns", &self.layout.len())
            .field("payload_len", &self.fields_bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> RowView<'a> {
    /// 构造已校验列数一致的数据行视图。
    #[inline]
    pub(crate) const fn new(layout: &'a RowLayout, row: DataRow<'a>) -> Self {
        Self {
            layout,
            fields_bytes: row.fields_bytes(),
        }
    }

    /// 直接由已校验列数的字段字节切片构造数据行视图。
    #[inline]
    pub(crate) const fn from_validated_fields(
        layout: &'a RowLayout,
        fields_bytes: &'a [u8],
    ) -> Self {
        Self {
            layout,
            fields_bytes,
        }
    }

    /// 借用底层已校验的 `DataRow` 字段字节切片（供零中间分配拷贝入 `OwnedBatch` 使用）。
    #[inline]
    pub(crate) const fn fields_bytes(&self) -> &'a [u8] {
        self.fields_bytes
    }

    /// 行所属列布局。
    #[must_use]
    #[inline]
    pub const fn layout(&self) -> &'a RowLayout {
        self.layout
    }

    /// 列数。
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.layout.len()
    }

    /// 是否零列。
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.layout.is_empty()
    }

    /// 构造单遍零拷贝顺序解码光标（适合高频按列顺序读取全部列的热路径）。
    #[must_use]
    #[inline]
    pub fn cursor(&self) -> RowCursor<'a> {
        RowCursor {
            specs: self.layout.wire_specs(),
            bytes: self.fields_bytes,
        }
    }

    /// 按列下标借用原始值（不产生堆分配；首列零循环直解，多列外置跳过循环保持热路径可内联）。
    #[inline(always)]
    pub fn raw(&self, index: usize) -> Result<RawValue<'a>, CodecError> {
        let Some(&spec) = self.layout.wire_specs().get(index) else {
            return Err(err_invalid("column index out of bounds"));
        };
        let rest = if index == 0 {
            self.fields_bytes
        } else {
            skip_wire_fields(self.fields_bytes, index)?
        };
        let (raw_bytes, _) = split_wire_field(rest)?;
        Ok(RawValue {
            oid: spec.oid,
            format: spec.format,
            bytes: raw_bytes,
        })
    }

    /// 按列下标解码目标类型。
    #[inline(always)]
    pub fn get<T: Decode<'a>>(&self, index: usize) -> Result<T, CodecError> {
        self.raw(index)?.decode()
    }

    /// 按列名查找并解码目标类型。
    #[inline]
    pub fn get_by_name<T: Decode<'a>>(&self, name: &str) -> Result<T, CodecError> {
        let Some(idx) = self.layout.column_index(name) else {
            return Err(err_invalid("column name not found in RowLayout"));
        };
        self.get(idx)
    }

    /// 按列序迭代全部 [`RawValue`]（单迭代器直读，免去 `zip` 双游标冗余边界检查）。
    #[inline]
    pub fn iter_raw(
        &self,
    ) -> impl ExactSizeIterator<Item = RawValue<'a>> + std::iter::FusedIterator + Clone + 'a {
        RowRawIter {
            specs: self.layout.wire_specs(),
            bytes: self.fields_bytes,
        }
    }
}

#[derive(Clone)]
struct RowRawIter<'a> {
    specs: &'a [WireColumnSpec],
    bytes: &'a [u8],
}

impl<'a> Iterator for RowRawIter<'a> {
    type Item = RawValue<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&spec, rest_specs) = self.specs.split_first()?;
        let (value_bytes, next) = split_wire_field(self.bytes).ok()?;
        self.bytes = next;
        self.specs = rest_specs;
        Some(RawValue {
            oid: spec.oid,
            format: spec.format,
            bytes: value_bytes,
        })
    }

    #[inline]
    fn fold<B, F>(mut self, mut accum: B, mut f: F) -> B
    where
        Self: Sized,
        F: FnMut(B, Self::Item) -> B,
    {
        let mut bytes = self.bytes;
        for &spec in self.specs {
            let Ok((value_bytes, next)) = split_wire_field(bytes) else {
                break;
            };
            bytes = next;
            accum = f(
                accum,
                RawValue {
                    oid: spec.oid,
                    format: spec.format,
                    bytes: value_bytes,
                },
            );
        }
        self.specs = &[];
        self.bytes = &[];
        accum
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some(rest_specs) = self.specs.get(n..) else {
            self.specs = &[];
            self.bytes = &[];
            return None;
        };
        let mut cursor = self.bytes;
        for _ in 0..n {
            let (_, next) = split_wire_field(cursor).ok()?;
            cursor = next;
        }
        self.specs = rest_specs;
        self.bytes = cursor;
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.specs.len(), Some(self.specs.len()))
    }
}

impl ExactSizeIterator for RowRawIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.specs.len()
    }
}

impl std::iter::FusedIterator for RowRawIter<'_> {}

/// 零拷贝单遍顺序行解码光标。
///
/// 每次调用 [`Self::decode_next`] 推进一列；类型或空值错误仅返回 [`CodecError`]，不破坏协议状态或连接复用性。
#[derive(Clone)]
pub struct RowCursor<'a> {
    specs: &'a [WireColumnSpec],
    bytes: &'a [u8],
}

impl std::fmt::Debug for RowCursor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowCursor")
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

impl<'a> RowCursor<'a> {
    /// 尚未读取的剩余列数。
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.specs.len()
    }

    /// 读取并借出下一列原始值。
    #[inline]
    pub fn next_raw(&mut self) -> Result<RawValue<'a>, CodecError> {
        let Some((&spec, rest_specs)) = self.specs.split_first() else {
            return Err(err_invalid("no remaining columns in row"));
        };
        let (value_bytes, next) = split_wire_field(self.bytes)?;
        self.bytes = next;
        self.specs = rest_specs;
        Ok(RawValue {
            oid: spec.oid,
            format: spec.format,
            bytes: value_bytes,
        })
    }

    /// 顺序读取并解码下一列。
    #[inline]
    pub fn decode_next<T: Decode<'a>>(&mut self) -> Result<T, CodecError> {
        self.next_raw()?.decode()
    }

    /// 跳过下一列而不解码。
    #[inline]
    pub fn skip(&mut self) -> Result<(), CodecError> {
        let _ = self.next_raw()?;
        Ok(())
    }

    /// 严格确认本行全部列均已被读取完毕；若仍有未读列则返回 [`CodecError::Invalid`]。
    #[inline]
    pub fn finish_strict(self) -> Result<(), CodecError> {
        if self.specs.is_empty() {
            Ok(())
        } else {
            Err(err_invalid("unread columns remain in row"))
        }
    }
}
