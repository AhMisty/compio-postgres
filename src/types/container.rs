//! PostgreSQL 二进制容器（数组、命名复合类型、匿名 `record`、区间与多区间）的零拷贝视图与编码器。
//!
//! 所有视图均在 `parse` 时一次性完成结构与边界校验，校验通过后的迭代器均为不可失败的 [`ExactSizeIterator`]。

use std::{fmt, ops::Bound};

use super::{
    CodecError, EncodedValue, Format, Oid, Parameter, RawValue, add_length, value_storage,
};

/// 数组类型与其元素 OID 的绑定布局。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArrayLayout {
    /// 数组类型自身 OID。
    pub oid: Oid,
    /// 元素类型 OID。
    pub element_oid: Oid,
}

/// 单维数组的尺寸与下界。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArrayDimension {
    /// 本维元素长度（规范化非空数组中须大于 0）。
    pub len: i32,
    /// 本维下界（PostgreSQL 默认 1）。
    pub lower_bound: i32,
}

// PostgreSQL 的 MAXDIM 为 6，ArrayCheckBounds 要求每维的下界加长度仍可用 i32 表示。
const MAX_ARRAY_DIMENSIONS: usize = 6;

impl ArrayDimension {
    fn element_count(self) -> Result<usize, CodecError> {
        if self.len <= 0 {
            return Err(CodecError::Invalid(
                "non-empty array dimension must be positive",
            ));
        }
        if self.lower_bound.checked_add(self.len).is_none() {
            return Err(CodecError::Invalid(
                "array upper bound exceeds PostgreSQL subscript range",
            ));
        }
        usize::try_from(self.len).map_err(|_| CodecError::Limit("array dimension exceeds usize"))
    }
}

/// 已整帧校验的二进制 PostgreSQL 数组视图，借用维度与元素字节切片。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArrayView<'a> {
    element_oid: Oid,
    has_null: bool,
    dims_bytes: &'a [u8],
    element_count: usize,
    elements_bytes: &'a [u8],
}

impl fmt::Debug for ArrayView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArrayView")
            .field("element_oid", &self.element_oid)
            .field("has_null", &self.has_null)
            .field("ndim", &self.ndim())
            .field("len", &self.element_count)
            .field("byte_len", &self.elements_bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> ArrayView<'a> {
    /// 校验并解析二进制数组载荷（严格拒绝 `ndim > 0` 且任一维度长度为 0 的非规范输入）。
    pub fn parse(layout: ArrayLayout, value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[layout.oid], true)?;
        let (&[n0, n1, n2, n3, f0, f1, f2, f3, o0, o1, o2, o3], rest) = bytes
            .split_first_chunk::<12>()
            .ok_or_else(|| CodecError::Invalid("truncated array header"))?;
        let ndim_raw = i32::from_be_bytes([n0, n1, n2, n3]);
        let ndim =
            usize::try_from(ndim_raw).map_err(|_| CodecError::Invalid("negative array ndim"))?;
        if ndim > MAX_ARRAY_DIMENSIONS {
            return Err(CodecError::Invalid(
                "array exceeds PostgreSQL dimension limit",
            ));
        }
        let flags = i32::from_be_bytes([f0, f1, f2, f3]);
        let has_null = match flags {
            0 => false,
            1 => true,
            _ => return Err(CodecError::Invalid("invalid array has_null flag")),
        };
        let elem_oid = Oid(u32::from_be_bytes([o0, o1, o2, o3]));
        if elem_oid != layout.element_oid {
            return Err(CodecError::WrongType {
                oid: elem_oid,
                format: Format::Binary,
            });
        }
        let dims_len = ndim
            .checked_mul(8)
            .ok_or_else(|| CodecError::Invalid("array dimension header overflow"))?;
        let (dims_bytes, elements_bytes) = rest
            .split_at_checked(dims_len)
            .ok_or_else(|| CodecError::Invalid("truncated array dimensions"))?;

        let mut element_count = if ndim == 0 { 0_usize } else { 1_usize };
        for chunk in dims_bytes.as_chunks::<8>().0 {
            let dimension = ArrayDimension {
                len: i32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                lower_bound: i32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            };
            let dim_usize = dimension.element_count()?;
            element_count = element_count
                .checked_mul(dim_usize)
                .ok_or_else(|| CodecError::Invalid("array element count overflow"))?;
        }

        // 预先完成整块元素扫描校验，保证迭代阶段零错且满足 ExactSizeIterator。
        let mut cursor = elements_bytes;
        for _ in 0..element_count {
            let (&len_bytes, after_len) = cursor
                .split_first_chunk::<4>()
                .ok_or_else(|| CodecError::Invalid("truncated array element length"))?;
            let len = i32::from_be_bytes(len_bytes);
            if len < 0 {
                if len == -1 {
                    if !has_null {
                        return Err(CodecError::Invalid(
                            "NULL element present when array has_null flag is 0",
                        ));
                    }
                    cursor = after_len;
                    continue;
                }
                return Err(CodecError::Invalid("invalid negative array element length"));
            }
            let len = usize::try_from(len)
                .map_err(|_| CodecError::Invalid("invalid negative array element length"))?;
            cursor = after_len
                .get(len..)
                .ok_or_else(|| CodecError::Invalid("truncated array element payload"))?;
        }
        if !cursor.is_empty() {
            return Err(CodecError::Invalid("trailing bytes in array payload"));
        }

        Ok(Self {
            element_oid: elem_oid,
            has_null,
            dims_bytes,
            element_count,
            elements_bytes,
        })
    }

    /// 元素类型 OID。
    #[must_use]
    #[inline]
    pub const fn element_oid(&self) -> Oid {
        self.element_oid
    }

    /// 头部声明是否允许含 NULL 元素。
    #[must_use]
    #[inline]
    pub const fn has_null(&self) -> bool {
        self.has_null
    }

    /// 维度数。
    #[must_use]
    #[inline]
    pub const fn ndim(&self) -> usize {
        self.dims_bytes.len() / 8
    }

    /// 元素总个数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.element_count
    }

    /// 是否为空数组。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.element_count == 0
    }

    /// 不可失败地迭代各维度定义。
    #[must_use]
    #[inline]
    pub const fn dimensions(&self) -> ArrayDimensions<'a> {
        ArrayDimensions {
            dims_bytes: self.dims_bytes,
        }
    }

    /// 不可失败地迭代全部元素。
    #[must_use]
    #[inline]
    pub const fn values(&self) -> ArrayValues<'a> {
        ArrayValues {
            element_oid: self.element_oid,
            bytes: self.elements_bytes,
            remaining: self.element_count,
        }
    }
}

/// [`ArrayView`] 各维度定义的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct ArrayDimensions<'a> {
    dims_bytes: &'a [u8],
}

impl fmt::Debug for ArrayDimensions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArrayDimensions")
            .field("remaining", &self.len())
            .finish_non_exhaustive()
    }
}

impl Iterator for ArrayDimensions<'_> {
    type Item = ArrayDimension;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&[b0, b1, b2, b3, b4, b5, b6, b7], rest) = self.dims_bytes.split_first_chunk::<8>()?;
        self.dims_bytes = rest;
        Some(ArrayDimension {
            len: i32::from_be_bytes([b0, b1, b2, b3]),
            lower_bound: i32::from_be_bytes([b4, b5, b6, b7]),
        })
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(8) else {
            self.dims_bytes = &[];
            return None;
        };
        let Some(rest) = self.dims_bytes.get(skip_bytes..) else {
            self.dims_bytes = &[];
            return None;
        };
        self.dims_bytes = rest;
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.dims_bytes.len() / 8;
        (len, Some(len))
    }
}

impl DoubleEndedIterator for ArrayDimensions<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let (rest, &[b0, b1, b2, b3, b4, b5, b6, b7]) = self.dims_bytes.split_last_chunk::<8>()?;
        self.dims_bytes = rest;
        Some(ArrayDimension {
            len: i32::from_be_bytes([b0, b1, b2, b3]),
            lower_bound: i32::from_be_bytes([b4, b5, b6, b7]),
        })
    }

    #[inline]
    fn nth_back(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(8) else {
            self.dims_bytes = &[];
            return None;
        };
        let Some(keep_len) = self.dims_bytes.len().checked_sub(skip_bytes) else {
            self.dims_bytes = &[];
            return None;
        };
        let Some(rest) = self.dims_bytes.get(..keep_len) else {
            self.dims_bytes = &[];
            return None;
        };
        self.dims_bytes = rest;
        self.next_back()
    }
}

impl ExactSizeIterator for ArrayDimensions<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.dims_bytes.len() / 8
    }
}

impl std::iter::FusedIterator for ArrayDimensions<'_> {}

impl<'a> IntoIterator for ArrayView<'a> {
    type Item = RawValue<'a>;
    type IntoIter = ArrayValues<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.values()
    }
}

impl<'a> IntoIterator for &ArrayView<'a> {
    type Item = RawValue<'a>;
    type IntoIter = ArrayValues<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.values()
    }
}

/// [`ArrayView`] 的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct ArrayValues<'a> {
    element_oid: Oid,
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for ArrayValues<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArrayValues")
            .field("element_oid", &self.element_oid)
            .field("remaining", &self.remaining)
            .field("byte_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for ArrayValues<'a> {
    type Item = RawValue<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (&len_bytes, rest) = self.bytes.split_first_chunk::<4>()?;
        let len = i32::from_be_bytes(len_bytes);
        self.remaining = self.remaining.saturating_sub(1);
        if len < 0 {
            self.bytes = rest;
            return Some(RawValue {
                oid: self.element_oid,
                format: Format::Binary,
                bytes: None,
            });
        }
        let len = usize::try_from(len).ok()?;
        let (elem, next) = rest.split_at_checked(len)?;
        self.bytes = next;
        Some(RawValue {
            oid: self.element_oid,
            format: Format::Binary,
            bytes: Some(elem),
        })
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        if n >= self.remaining {
            self.remaining = 0;
            self.bytes = &[];
            return None;
        }
        let mut cursor = self.bytes;
        for _ in 0..n {
            let (&len_bytes, rest) = cursor.split_first_chunk::<4>()?;
            let len = i32::from_be_bytes(len_bytes);
            if len < 0 {
                cursor = rest;
            } else {
                let len = usize::try_from(len).ok()?;
                cursor = rest.get(len..)?;
            }
        }
        self.bytes = cursor;
        self.remaining = self.remaining.saturating_sub(n);
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for ArrayValues<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for ArrayValues<'_> {}

#[inline]
fn binary_member_len(param: &Parameter<'_>) -> Result<(Format, Option<usize>), CodecError> {
    if let Some((len, _)) = param.fast_inline_binary() {
        return Ok((Format::Binary, Some(len)));
    }
    if let Some((fmt, maybe_bytes)) = param.fast_wire_slice() {
        return Ok((fmt, maybe_bytes.map(<[u8]>::len)));
    }
    if let Some(v1_bytes) = param.fast_version1_slice() {
        let len = v1_bytes
            .len()
            .checked_add(1)
            .ok_or_else(|| CodecError::Limit("encoded value length overflow"))?;
        return Ok((Format::Binary, Some(len)));
    }
    let fmt = param.format();
    let len = param
        .encoded_len()
        .map_err(|_| CodecError::Limit("container element length overflow"))?;
    Ok((fmt, len))
}

/// 编码一维或多维二进制数组（支持任意 [`Parameter`] 成员及 NULL 元素）。
pub fn encode_array(
    layout: ArrayLayout,
    dimensions: &[ArrayDimension],
    elements: &[Parameter<'_>],
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    if dimensions.is_empty() {
        if !elements.is_empty() {
            return Err(CodecError::Invalid(
                "empty array dimensions require zero elements",
            ));
        }
        let mut out = super::EncodedBuf::with_capacity(12, max_bytes)?;
        let [o0, o1, o2, o3] = layout.element_oid.0.to_be_bytes();
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, o0, o1, o2, o3]);
        return out.into_encoded(layout.oid, Format::Binary, max_bytes);
    }

    if dimensions.len() > MAX_ARRAY_DIMENSIONS {
        return Err(CodecError::Invalid(
            "array exceeds PostgreSQL dimension limit",
        ));
    }
    let ndim = i32::try_from(dimensions.len())
        .map_err(|_| CodecError::Limit("array ndim exceeds i32::MAX"))?;
    let mut expected_count = 1_usize;
    for dim in dimensions {
        let d = dim.element_count()?;
        expected_count = expected_count
            .checked_mul(d)
            .ok_or_else(|| CodecError::Limit("array element count overflow"))?;
    }
    if expected_count != elements.len() {
        return Err(CodecError::Invalid(
            "array element count does not match dimensions",
        ));
    }

    let dims_bytes = dimensions
        .len()
        .checked_mul(8)
        .ok_or_else(|| CodecError::Limit("array header overflow"))?;
    let mut total = add_length(12, dims_bytes)?;
    let mut has_null = false;
    for elem in elements {
        let elem_oid = elem.oid();
        let (elem_fmt, enc_len) = binary_member_len(elem)?;
        if elem_oid != layout.element_oid || (enc_len.is_some() && elem_fmt != Format::Binary) {
            return Err(CodecError::WrongType {
                oid: elem_oid,
                format: elem_fmt,
            });
        }
        total = add_length(total, 4)?;
        if let Some(len) = enc_len {
            let _ = i32::try_from(len)
                .map_err(|_| CodecError::Limit("array element exceeds i32::MAX"))?;
            total = add_length(total, len)?;
        } else {
            has_null = true;
        }
    }

    let mut out = value_storage(total, max_bytes)?;
    let [n0, n1, n2, n3] = ndim.to_be_bytes();
    let [o0, o1, o2, o3] = layout.element_oid.0.to_be_bytes();
    out.extend_from_slice(&[n0, n1, n2, n3, 0, 0, 0, u8::from(has_null), o0, o1, o2, o3]);
    for dim in dimensions {
        let [l0, l1, l2, l3] = dim.len.to_be_bytes();
        let [lb0, lb1, lb2, lb3] = dim.lower_bound.to_be_bytes();
        out.extend_from_slice(&[l0, l1, l2, l3, lb0, lb1, lb2, lb3]);
    }
    for elem in elements {
        elem.write_wire_value(&mut out)
            .map_err(|_| CodecError::Limit("failed to encode array element"))?;
    }
    EncodedValue::from_raw(layout.oid, Format::Binary, Some(out), max_bytes)
}

/// 命名复合类型布局（已知固定字段 OID 列表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompositeLayout<'a> {
    /// 复合类型 OID。
    pub oid: Oid,
    /// 各字段的类型 OID 序列。
    pub field_oids: &'a [Oid],
}

/// 已整帧校验的命名复合类型借用视图。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompositeView<'a> {
    field_count: usize,
    fields_bytes: &'a [u8],
}

impl fmt::Debug for CompositeView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeView")
            .field("len", &self.field_count)
            .field("byte_len", &self.fields_bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> CompositeView<'a> {
    /// 单遍校验并解析二进制命名复合类型载荷（同步验证字段数、嵌入 OID 与载荷边界）。
    pub fn parse(layout: CompositeLayout<'_>, value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[layout.oid], true)?;
        let (&count_bytes, fields_bytes) = bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| CodecError::Invalid("truncated record header"))?;
        let count_raw = i32::from_be_bytes(count_bytes);
        let field_count = usize::try_from(count_raw)
            .map_err(|_| CodecError::Invalid("negative record field count"))?;
        if field_count != layout.field_oids.len() {
            return Err(CodecError::Invalid(
                "composite field count does not match layout",
            ));
        }
        let mut cursor = fields_bytes;
        for &expected_oid in layout.field_oids {
            let (&[o0, o1, o2, o3, l0, l1, l2, l3], rest) = cursor
                .split_first_chunk::<8>()
                .ok_or_else(|| CodecError::Invalid("truncated record field header"))?;
            let actual_oid = Oid(u32::from_be_bytes([o0, o1, o2, o3]));
            if actual_oid != expected_oid {
                return Err(CodecError::WrongType {
                    oid: actual_oid,
                    format: Format::Binary,
                });
            }
            let len = i32::from_be_bytes([l0, l1, l2, l3]);
            if len < 0 {
                if len == -1 {
                    cursor = rest;
                    continue;
                }
                return Err(CodecError::Invalid("negative record field length"));
            }
            let len = usize::try_from(len)
                .map_err(|_| CodecError::Invalid("negative record field length"))?;
            cursor = rest
                .get(len..)
                .ok_or_else(|| CodecError::Invalid("truncated record field payload"))?;
        }
        if !cursor.is_empty() {
            return Err(CodecError::Invalid("trailing bytes in record payload"));
        }
        Ok(Self {
            field_count,
            fields_bytes,
        })
    }

    /// 字段数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.field_count
    }

    /// 是否不含字段。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.field_count == 0
    }

    /// 不可失败地按字段序迭代。
    #[must_use]
    #[inline]
    pub const fn fields(&self) -> CompositeFields<'a> {
        CompositeFields(RecordFields {
            bytes: self.fields_bytes,
            remaining: self.field_count,
        })
    }
}

impl<'a> IntoIterator for CompositeView<'a> {
    type Item = RawValue<'a>;
    type IntoIter = CompositeFields<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.fields()
    }
}

impl<'a> IntoIterator for &CompositeView<'a> {
    type Item = RawValue<'a>;
    type IntoIter = CompositeFields<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.fields()
    }
}

/// [`CompositeView`] 的不可失败精确长度字段迭代器。
#[derive(Clone)]
pub struct CompositeFields<'a>(RecordFields<'a>);

impl fmt::Debug for CompositeFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeFields")
            .field("remaining", &self.0.remaining)
            .field("byte_len", &self.0.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for CompositeFields<'a> {
    type Item = RawValue<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        self.0.nth(n)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for CompositeFields<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl std::iter::FusedIterator for CompositeFields<'_> {}

/// PostgreSQL 匿名 `record`（`Oid::RECORD = 2249`）借用视图，各字段自携带嵌入类型 OID。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordView<'a> {
    field_count: usize,
    fields_bytes: &'a [u8],
}

impl fmt::Debug for RecordView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordView")
            .field("len", &self.field_count)
            .field("byte_len", &self.fields_bytes.len())
            .finish_non_exhaustive()
    }
}

fn parse_record_body<'a>(bytes: &'a [u8]) -> Result<RecordView<'a>, CodecError> {
    let (&count_bytes, fields_bytes) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| CodecError::Invalid("truncated record header"))?;
    let count_raw = i32::from_be_bytes(count_bytes);
    let field_count = usize::try_from(count_raw)
        .map_err(|_| CodecError::Invalid("negative record field count"))?;
    let mut cursor = fields_bytes;
    for _ in 0..field_count {
        let (&[_, _, _, _, l0, l1, l2, l3], rest) = cursor
            .split_first_chunk::<8>()
            .ok_or_else(|| CodecError::Invalid("truncated record field header"))?;
        let len = i32::from_be_bytes([l0, l1, l2, l3]);
        if len < 0 {
            if len == -1 {
                cursor = rest;
                continue;
            }
            return Err(CodecError::Invalid("negative record field length"));
        }
        let len = usize::try_from(len)
            .map_err(|_| CodecError::Invalid("negative record field length"))?;
        cursor = rest
            .get(len..)
            .ok_or_else(|| CodecError::Invalid("truncated record field payload"))?;
    }
    if !cursor.is_empty() {
        return Err(CodecError::Invalid("trailing bytes in record payload"));
    }
    Ok(RecordView {
        field_count,
        fields_bytes,
    })
}

impl<'a> RecordView<'a> {
    /// 解析匿名 `Oid::RECORD`（2249）二进制载荷。
    pub fn parse(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::RECORD], true)?;
        parse_record_body(bytes)
    }

    /// 字段数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.field_count
    }

    /// 是否不含字段。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.field_count == 0
    }

    /// 不可失败地按序迭代所有匿名记录字段（每个 [`RawValue`] 带实际嵌入 OID）。
    #[must_use]
    #[inline]
    pub const fn fields(&self) -> RecordFields<'a> {
        RecordFields {
            bytes: self.fields_bytes,
            remaining: self.field_count,
        }
    }
}

impl<'a> IntoIterator for RecordView<'a> {
    type Item = RawValue<'a>;
    type IntoIter = RecordFields<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.fields()
    }
}

impl<'a> IntoIterator for &RecordView<'a> {
    type Item = RawValue<'a>;
    type IntoIter = RecordFields<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.fields()
    }
}

/// [`RecordView`] 的不可失败精确长度字段迭代器。
#[derive(Clone)]
pub struct RecordFields<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for RecordFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordFields")
            .field("remaining", &self.remaining)
            .field("byte_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for RecordFields<'a> {
    type Item = RawValue<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (&[o0, o1, o2, o3, l0, l1, l2, l3], rest) = self.bytes.split_first_chunk::<8>()?;
        let oid = Oid(u32::from_be_bytes([o0, o1, o2, o3]));
        let len = i32::from_be_bytes([l0, l1, l2, l3]);
        self.remaining = self.remaining.saturating_sub(1);
        if len < 0 {
            self.bytes = rest;
            return Some(RawValue {
                oid,
                format: Format::Binary,
                bytes: None,
            });
        }
        let len = usize::try_from(len).ok()?;
        let (field, next) = rest.split_at_checked(len)?;
        self.bytes = next;
        Some(RawValue {
            oid,
            format: Format::Binary,
            bytes: Some(field),
        })
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        if n >= self.remaining {
            self.remaining = 0;
            self.bytes = &[];
            return None;
        }
        let mut cursor = self.bytes;
        for _ in 0..n {
            let (&[_, _, _, _, l0, l1, l2, l3], rest) = cursor.split_first_chunk::<8>()?;
            let len = i32::from_be_bytes([l0, l1, l2, l3]);
            if len < 0 {
                cursor = rest;
            } else {
                let len = usize::try_from(len).ok()?;
                cursor = rest.get(len..)?;
            }
        }
        self.bytes = cursor;
        self.remaining = self.remaining.saturating_sub(n);
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for RecordFields<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for RecordFields<'_> {}

impl<'a> super::Decode<'a> for RecordView<'a> {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::RECORD && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        Self::parse(value)
    }
}

/// 编码二进制命名复合类型参数。
pub fn encode_composite(
    layout: CompositeLayout<'_>,
    fields: &[Parameter<'_>],
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    if fields.len() != layout.field_oids.len() {
        return Err(CodecError::Invalid(
            "composite field count does not match layout",
        ));
    }
    let count_i32 = i32::try_from(fields.len())
        .map_err(|_| CodecError::Limit("composite field count exceeds i32::MAX"))?;
    let mut total = 4_usize;
    for (field, &expected_oid) in fields.iter().zip(layout.field_oids.iter()) {
        let field_oid = field.oid();
        let (field_fmt, enc_len) = binary_member_len(field)?;
        if field_oid != expected_oid || (enc_len.is_some() && field_fmt != Format::Binary) {
            return Err(CodecError::WrongType {
                oid: field_oid,
                format: field_fmt,
            });
        }
        total = add_length(total, 8)?;
        if let Some(len) = enc_len {
            let _ = i32::try_from(len)
                .map_err(|_| CodecError::Limit("composite field exceeds i32::MAX"))?;
            total = add_length(total, len)?;
        }
    }
    let mut out = value_storage(total, max_bytes)?;
    out.extend_from_slice(&count_i32.to_be_bytes());
    for field in fields {
        let [o0, o1, o2, o3] = field.oid().0.to_be_bytes();
        if let Some((len, bytes16)) = field.fast_inline_binary() {
            let len_u32 = u32::try_from(len).unwrap_or(0);
            let [l0, l1, l2, l3] = len_u32.to_be_bytes();
            let [
                b0,
                b1,
                b2,
                b3,
                b4,
                b5,
                b6,
                b7,
                b8,
                b9,
                b10,
                b11,
                b12,
                b13,
                b14,
                b15,
            ] = *bytes16;
            let pkt = [
                o0, o1, o2, o3, l0, l1, l2, l3, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11,
                b12, b13, b14, b15,
            ];
            if let Some(slice) = pkt.get(..8 + len) {
                out.extend_from_slice(slice);
            }
        } else if let Some(v1_bytes) = field.fast_version1_slice() {
            let wire_len = v1_bytes
                .len()
                .checked_add(1)
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| CodecError::Limit("composite field exceeds i32::MAX"))?;
            let [l0, l1, l2, l3] = wire_len.to_be_bytes();
            out.extend_from_slice(&[o0, o1, o2, o3, l0, l1, l2, l3, 1]);
            out.extend_from_slice(v1_bytes);
        } else {
            out.extend_from_slice(&[o0, o1, o2, o3]);
            field
                .write_wire_value(&mut out)
                .map_err(|_| CodecError::Limit("failed to encode composite field"))?;
        }
    }
    EncodedValue::from_raw(layout.oid, Format::Binary, Some(out), max_bytes)
}

const RANGE_EMPTY: u8 = 0x01;
const RANGE_LB_INC: u8 = 0x02;
const RANGE_UB_INC: u8 = 0x04;
const RANGE_LB_INF: u8 = 0x08;
const RANGE_UB_INF: u8 = 0x10;
const RANGE_VALID_MASK: u8 =
    RANGE_EMPTY | RANGE_LB_INC | RANGE_UB_INC | RANGE_LB_INF | RANGE_UB_INF;

/// 区间类型与其子类型 OID 的布局。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RangeLayout {
    /// 区间类型 OID。
    pub oid: Oid,
    /// 子类型 OID。
    pub subtype_oid: Oid,
}

/// 区间编码输入（空区间或上下界 `Bound<T>`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RangeValue<T> {
    /// 空区间（`empty`）。
    Empty,
    /// 非空区间。
    Bounded {
        /// 下界。
        lower: Bound<T>,
        /// 上界。
        upper: Bound<T>,
    },
}

/// 已校验的二进制区间借用视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RangeView<'a> {
    value: RangeValue<RawValue<'a>>,
}

fn parse_range_bytes<'a>(subtype_oid: Oid, bytes: &'a [u8]) -> Result<RangeView<'a>, CodecError> {
    let (&flags, mut rest) = bytes
        .split_first()
        .ok_or_else(|| CodecError::Invalid("truncated range flags byte"))?;
    if (flags & !RANGE_VALID_MASK) != 0 {
        return Err(CodecError::Invalid("unknown range flags bit"));
    }
    if (flags & RANGE_EMPTY) != 0 {
        if flags != RANGE_EMPTY || !rest.is_empty() {
            return Err(CodecError::Invalid(
                "empty range must not have extra flags or bounds",
            ));
        }
        return Ok(RangeView {
            value: RangeValue::Empty,
        });
    }
    let lower = if (flags & RANGE_LB_INF) != 0 {
        if (flags & RANGE_LB_INC) != 0 {
            return Err(CodecError::Invalid(
                "unbounded lower range bound cannot be inclusive",
            ));
        }
        Bound::Unbounded
    } else {
        let (&len_bytes, after_len) = rest
            .split_first_chunk::<4>()
            .ok_or_else(|| CodecError::Invalid("truncated range lower bound length"))?;
        let len = usize::try_from(i32::from_be_bytes(len_bytes))
            .map_err(|_| CodecError::Invalid("negative range lower bound length"))?;
        let (val, next) = after_len
            .split_at_checked(len)
            .ok_or_else(|| CodecError::Invalid("truncated range lower bound payload"))?;
        rest = next;
        let raw = RawValue {
            oid: subtype_oid,
            format: Format::Binary,
            bytes: Some(val),
        };
        if (flags & RANGE_LB_INC) != 0 {
            Bound::Included(raw)
        } else {
            Bound::Excluded(raw)
        }
    };

    let upper = if (flags & RANGE_UB_INF) != 0 {
        if (flags & RANGE_UB_INC) != 0 {
            return Err(CodecError::Invalid(
                "unbounded upper range bound cannot be inclusive",
            ));
        }
        Bound::Unbounded
    } else {
        let (&len_bytes, after_len) = rest
            .split_first_chunk::<4>()
            .ok_or_else(|| CodecError::Invalid("truncated range upper bound length"))?;
        let len = usize::try_from(i32::from_be_bytes(len_bytes))
            .map_err(|_| CodecError::Invalid("negative range upper bound length"))?;
        let (val, next) = after_len
            .split_at_checked(len)
            .ok_or_else(|| CodecError::Invalid("truncated range upper bound payload"))?;
        rest = next;
        let raw = RawValue {
            oid: subtype_oid,
            format: Format::Binary,
            bytes: Some(val),
        };
        if (flags & RANGE_UB_INC) != 0 {
            Bound::Included(raw)
        } else {
            Bound::Excluded(raw)
        }
    };

    if !rest.is_empty() {
        return Err(CodecError::Invalid("trailing bytes in range payload"));
    }
    Ok(RangeView {
        value: RangeValue::Bounded { lower, upper },
    })
}

impl<'a> RangeView<'a> {
    /// 借用已校验的区间边界与子类型原始值。
    #[must_use]
    #[inline]
    pub const fn value(&self) -> &RangeValue<RawValue<'a>> {
        &self.value
    }

    /// 校验并解析二进制区间载荷。
    pub fn parse(layout: RangeLayout, value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[layout.oid], true)?;
        parse_range_bytes(layout.subtype_oid, bytes)
    }
}

fn range_encoded_len(
    subtype_oid: Oid,
    range: &RangeValue<Parameter<'_>>,
) -> Result<usize, CodecError> {
    match range {
        RangeValue::Empty => Ok(1),
        RangeValue::Bounded { lower, upper } => {
            let mut total = 1_usize;
            for bound in [lower, upper] {
                if let Bound::Included(p) | Bound::Excluded(p) = bound {
                    let bound_oid = p.oid();
                    let (bound_fmt, enc_len) = binary_member_len(p)?;
                    if bound_oid != subtype_oid {
                        return Err(CodecError::WrongType {
                            oid: bound_oid,
                            format: bound_fmt,
                        });
                    }
                    let Some(len) = enc_len else {
                        return Err(CodecError::UnexpectedNull);
                    };
                    if bound_fmt != Format::Binary {
                        return Err(CodecError::WrongType {
                            oid: bound_oid,
                            format: bound_fmt,
                        });
                    }
                    let _ = i32::try_from(len)
                        .map_err(|_| CodecError::Limit("range bound exceeds i32::MAX"))?;
                    total = add_length(total, add_length(4, len)?)?;
                }
            }
            let _ = i32::try_from(total)
                .map_err(|_| CodecError::Limit("range encoded length exceeds i32::MAX"))?;
            Ok(total)
        }
    }
}

fn write_range_bytes(
    out: &mut super::EncodedBuf,
    range: &RangeValue<Parameter<'_>>,
) -> Result<(), CodecError> {
    match range {
        RangeValue::Empty => {
            out.push(RANGE_EMPTY);
            Ok(())
        }
        RangeValue::Bounded { lower, upper } => {
            let mut flags = 0_u8;
            match lower {
                Bound::Included(_) => flags |= RANGE_LB_INC,
                Bound::Excluded(_) => {}
                Bound::Unbounded => flags |= RANGE_LB_INF,
            }
            match upper {
                Bound::Included(_) => flags |= RANGE_UB_INC,
                Bound::Excluded(_) => {}
                Bound::Unbounded => flags |= RANGE_UB_INF,
            }
            out.push(flags);
            let write_bound = |dst: &mut super::EncodedBuf,
                               p: &Parameter<'_>,
                               ctx: &'static str|
             -> Result<(), CodecError> {
                if let Some((len, bytes16)) = p.fast_inline_binary() {
                    let len_u32 = u32::try_from(len).unwrap_or(0);
                    dst.extend_from_slice(&len_u32.to_be_bytes());
                    if let Some(slice) = bytes16.get(..len) {
                        dst.extend_from_slice(slice);
                    }
                    return Ok(());
                }
                if let Some(vec_dst) = dst.as_mut_vec() {
                    p.write_wire_value(vec_dst)
                        .map_err(|_| CodecError::Limit(ctx))?;
                    return Ok(());
                }
                let mut tmp = Vec::new();
                p.write_wire_value(&mut tmp)
                    .map_err(|_| CodecError::Limit(ctx))?;
                dst.extend_from_slice(&tmp);
                Ok(())
            };
            if let Bound::Included(p) | Bound::Excluded(p) = lower {
                write_bound(out, p, "failed to encode range lower bound")?;
            }
            if let Bound::Included(p) | Bound::Excluded(p) = upper {
                write_bound(out, p, "failed to encode range upper bound")?;
            }
            Ok(())
        }
    }
}

/// 编码二进制区间参数（直接接受 `RangeValue<Parameter<'_>>`，`<= 25` 字节零堆分配，覆盖 `int4range`、`int8range`、`daterange`、`tsrange`、`tstzrange`）。
pub fn encode_range(
    layout: RangeLayout,
    range: &RangeValue<Parameter<'_>>,
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    let total = range_encoded_len(layout.subtype_oid, range)?;
    let mut out = super::EncodedBuf::with_capacity(total, max_bytes)?;
    write_range_bytes(&mut out, range)?;
    out.into_encoded(layout.oid, Format::Binary, max_bytes)
}

/// 多区间类型布局。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MultiRangeLayout {
    /// 多区间类型 OID。
    pub oid: Oid,
    /// 元素区间布局。
    pub range: RangeLayout,
}

/// 已整帧校验的二进制多区间借用视图。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MultiRangeView<'a> {
    subtype_oid: Oid,
    count: usize,
    ranges_bytes: &'a [u8],
}

impl fmt::Debug for MultiRangeView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiRangeView")
            .field("subtype_oid", &self.subtype_oid)
            .field("len", &self.count)
            .field("byte_len", &self.ranges_bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> MultiRangeView<'a> {
    /// 校验并解析二进制多区间载荷。
    pub fn parse(layout: MultiRangeLayout, value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[layout.oid], true)?;
        let (&count_bytes, ranges_bytes) = bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| CodecError::Invalid("truncated multirange header"))?;
        let count = usize::try_from(i32::from_be_bytes(count_bytes))
            .map_err(|_| CodecError::Invalid("invalid multirange count"))?;
        let mut cursor = ranges_bytes;
        for _ in 0..count {
            let (&len_bytes, after_len) = cursor
                .split_first_chunk::<4>()
                .ok_or_else(|| CodecError::Invalid("truncated multirange item length"))?;
            let len = usize::try_from(i32::from_be_bytes(len_bytes))
                .map_err(|_| CodecError::Invalid("negative multirange item length"))?;
            let (item_bytes, next) = after_len
                .split_at_checked(len)
                .ok_or_else(|| CodecError::Invalid("truncated multirange item payload"))?;
            let _ = parse_range_bytes(layout.range.subtype_oid, item_bytes)?;
            cursor = next;
        }
        if !cursor.is_empty() {
            return Err(CodecError::Invalid("trailing bytes in multirange payload"));
        }
        Ok(Self {
            subtype_oid: layout.range.subtype_oid,
            count,
            ranges_bytes,
        })
    }

    /// 包含的区间个数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// 是否为空多区间。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// 不可失败地迭代全部区间视图。
    #[must_use]
    #[inline]
    pub const fn values(&self) -> MultiRangeValues<'a> {
        MultiRangeValues {
            subtype_oid: self.subtype_oid,
            bytes: self.ranges_bytes,
            remaining: self.count,
        }
    }
}

impl<'a> IntoIterator for MultiRangeView<'a> {
    type Item = RangeView<'a>;
    type IntoIter = MultiRangeValues<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.values()
    }
}

impl<'a> IntoIterator for &MultiRangeView<'a> {
    type Item = RangeView<'a>;
    type IntoIter = MultiRangeValues<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.values()
    }
}

/// [`MultiRangeView`] 的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct MultiRangeValues<'a> {
    subtype_oid: Oid,
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for MultiRangeValues<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiRangeValues")
            .field("subtype_oid", &self.subtype_oid)
            .field("remaining", &self.remaining)
            .field("byte_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for MultiRangeValues<'a> {
    type Item = RangeView<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (&len_bytes, rest) = self.bytes.split_first_chunk::<4>()?;
        let len = usize::try_from(i32::from_be_bytes(len_bytes)).ok()?;
        let (item_bytes, next) = rest.split_at_checked(len)?;
        self.bytes = next;
        self.remaining = self.remaining.saturating_sub(1);
        parse_range_bytes(self.subtype_oid, item_bytes).ok()
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        if n >= self.remaining {
            self.remaining = 0;
            self.bytes = &[];
            return None;
        }
        let mut cursor = self.bytes;
        for _ in 0..n {
            let (&len_bytes, rest) = cursor.split_first_chunk::<4>()?;
            let len = usize::try_from(i32::from_be_bytes(len_bytes)).ok()?;
            cursor = rest.get(len..)?;
        }
        self.bytes = cursor;
        self.remaining = self.remaining.saturating_sub(n);
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for MultiRangeValues<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for MultiRangeValues<'_> {}

/// 编码二进制多区间参数。
pub fn encode_multirange(
    layout: MultiRangeLayout,
    ranges: &[RangeValue<Parameter<'_>>],
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    let count = i32::try_from(ranges.len())
        .map_err(|_| CodecError::Limit("multirange count exceeds i32::MAX"))?;
    let mut cached_lens = [0_i32; 16];
    let mut total = 4_usize;
    for (idx, r) in ranges.iter().enumerate() {
        let item_len = range_encoded_len(layout.range.subtype_oid, r)?;
        if let Some(slot) = cached_lens.get_mut(idx) {
            *slot = i32::try_from(item_len)
                .map_err(|_| CodecError::Limit("multirange item length overflow"))?;
        }
        total = add_length(total, add_length(4, item_len)?)?;
    }
    let mut out = super::EncodedBuf::with_capacity(total, max_bytes)?;
    out.extend_from_slice(&count.to_be_bytes());
    for (idx, r) in ranges.iter().enumerate() {
        let item_len_i32 = if let Some(&len_i32) = cached_lens.get(idx) {
            len_i32
        } else {
            let item_len = range_encoded_len(layout.range.subtype_oid, r)?;
            i32::try_from(item_len)
                .map_err(|_| CodecError::Limit("multirange item length overflow"))?
        };
        out.extend_from_slice(&item_len_i32.to_be_bytes());
        write_range_bytes(&mut out, r)?;
    }
    out.into_encoded(layout.oid, Format::Binary, max_bytes)
}
