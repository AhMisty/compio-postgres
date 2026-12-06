//! 查询结果元数据、零拷贝行视图与支持自定义分配器的拥有型结果批。

mod owned;
mod row;

pub use owned::{AllocationPolicy, OwnedBatch, OwnedRows};
pub use row::{RowCursor, RowRawIter, RowView};

use std::{ffi::CStr, sync::Arc};

use crate::{
    Error,
    types::{Format, Oid},
    wire::ProtocolError,
};

/// 期望从服务端请求的结果列传输格式。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResultFormats {
    /// 所有列统一使用同一格式（推荐 `Format::Binary`）。
    All(Format),
    /// 逐列指定格式（数量须与结果列数一致）。
    Columns(Box<[Format]>),
}

impl ResultFormats {
    /// 全列二进制格式预设。
    pub const BINARY: Self = Self::All(Format::Binary);
    /// 全列文本格式预设。
    pub const TEXT: Self = Self::All(Format::Text);

    /// 返回第 `index` 列请求的格式。统一格式适用于任意列，逐列配置在下标越界时返回 `None`。
    #[must_use]
    #[inline]
    pub fn format_for(&self, index: usize) -> Option<Format> {
        match self {
            Self::All(fmt) => Some(*fmt),
            Self::Columns(cols) => cols.get(index).copied(),
        }
    }
}

/// 单列拥有型元数据。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Column {
    /// 列名。
    pub name: Box<str>,
    /// 来源表 OID（非表列为 0）。
    pub table_oid: u32,
    /// 列属性号（非表列为 0）。
    pub column_attr: i16,
    /// 列类型 OID。
    pub type_oid: Oid,
    /// 列类型字节长度（变长为负）。
    pub type_size: i16,
    /// 类型修饰符 `atttypmod`。
    pub type_modifier: i32,
    /// 服务端实际返回的线传输格式。
    pub format: Format,
}

impl Column {
    #[inline]
    pub(crate) const fn metadata_bytes(&self) -> usize {
        let name: &str = &self.name;
        size_of::<Self>().saturating_add(name.len())
    }
}

/// 解码热路径紧凑列类型规格（8 字节/列，每条缓存行容纳 8 列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WireColumnSpec {
    pub(crate) oid: Oid,
    pub(crate) format: Format,
}

const INLINE_WIRE_SPECS: usize = 16;

#[inline(always)]
fn make_name_tag(name: &str) -> u32 {
    let b = name.as_bytes();
    let len_tag = u8::try_from(b.len().min(255)).unwrap_or(255);
    let (b0, b1, b2) = match b {
        [x0, x1, x2, ..] => (*x0, *x1, *x2),
        [x0, x1] => (*x0, *x1, 0),
        [x0] => (*x0, 0, 0),
        [] => (0, 0, 0),
    };
    u32::from_ne_bytes([len_tag, b0, b1, b2])
}

#[derive(Debug, PartialEq, Eq)]
enum WireSpecs {
    Inline {
        len: u8,
        specs: [WireColumnSpec; INLINE_WIRE_SPECS],
    },
    Heap(Box<[WireColumnSpec]>),
}

impl WireSpecs {
    #[inline(always)]
    fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => usize::from(*len),
            Self::Heap(boxed) => boxed.len(),
        }
    }

    #[inline(always)]
    fn get(&self, index: usize) -> Option<WireColumnSpec> {
        match self {
            Self::Inline { len, specs } => {
                if index < usize::from(*len) {
                    specs.get(index).copied()
                } else {
                    None
                }
            }
            Self::Heap(boxed) => boxed.get(index).copied(),
        }
    }

    #[inline(always)]
    fn as_slice(&self) -> &[WireColumnSpec] {
        match self {
            Self::Inline { len, specs } => specs.get(..usize::from(*len)).unwrap_or_default(),
            Self::Heap(boxed) => boxed,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RowLayoutInner {
    /// 置于结构体首偏移处，16 列以内直接内联于 `Arc` 载荷中。
    wire_specs: WireSpecs,
    /// 前 16 列的 4 字节紧凑名称指纹 `(len_u8, b0, b1, b2)`（单条缓存行），加速 `column_index` 过滤。
    name_tags: [u32; INLINE_WIRE_SPECS],
    columns: Box<[Column]>,
    metadata_bytes: usize,
}

/// 结果集的共享不可变列布局（空布局以 `None` 表示，零全局原子争用；非空共享单一 8 字节瘦指针 `Arc`）。
#[derive(Debug, Clone)]
pub struct RowLayout {
    inner: Option<Arc<RowLayoutInner>>,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<WireColumnSpec>() == 8);
    assert!(size_of::<RowLayout>() == size_of::<usize>());
};

impl PartialEq for RowLayout {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ptr_eq(other) || self.columns() == other.columns()
    }
}

impl Eq for RowLayout {}

impl std::hash::Hash for RowLayout {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.columns().hash(state);
    }
}

impl RowLayout {
    /// 指针级快速比较两个布局是否共享同一底层列元数据切片。
    #[inline]
    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        match (&self.inner, &other.inner) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// 空结果布局（零列、零原子操作、零堆分配）。
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self { inner: None }
    }

    /// 按显式列列表构造布局（主要用于离线测试与自定义结果组装）。
    #[must_use]
    pub fn from_columns(columns: Vec<Column>) -> Self {
        if columns.is_empty() {
            return Self::empty();
        }
        let metadata_bytes = columns
            .iter()
            .fold(0_usize, |acc, c| acc.saturating_add(c.metadata_bytes()));
        let mut name_tags = [0_u32; INLINE_WIRE_SPECS];
        for (dst, col) in name_tags.iter_mut().zip(columns.iter()) {
            *dst = make_name_tag(&col.name);
        }
        let wire_specs = if columns.len() <= INLINE_WIRE_SPECS {
            let mut specs = [WireColumnSpec {
                oid: Oid(0),
                format: Format::Text,
            }; INLINE_WIRE_SPECS];
            for (dst, col) in specs.iter_mut().zip(columns.iter()) {
                *dst = WireColumnSpec {
                    oid: col.type_oid,
                    format: col.format,
                };
            }
            WireSpecs::Inline {
                len: u8::try_from(columns.len()).unwrap_or(0),
                specs,
            }
        } else {
            WireSpecs::Heap(
                columns
                    .iter()
                    .map(|c| WireColumnSpec {
                        oid: c.type_oid,
                        format: c.format,
                    })
                    .collect(),
            )
        };
        Self {
            inner: Some(Arc::new(RowLayoutInner {
                wire_specs,
                name_tags,
                columns: columns.into_boxed_slice(),
                metadata_bytes,
            })),
        }
    }

    /// 直接从原始 `RowDescription` 帧载荷单遍校验并构造列布局。
    pub(crate) fn from_wire_payload(
        payload: &[u8],
        format_override: Option<&ResultFormats>,
        max_columns: usize,
        max_metadata_bytes: usize,
    ) -> Result<Self, Error> {
        let (&count_bytes, fields_bytes) = payload
            .split_first_chunk::<2>()
            .ok_or_else(|| Error::protocol(ProtocolError::Truncated("RowDescription.count")))?;
        let count = usize::from(u16::from_be_bytes(count_bytes));
        if count > max_columns {
            let _ = crate::wire::parse_row_description(payload)?;
            return Err(Error::Limit("row description exceeds max_columns"));
        }
        if let Some(ResultFormats::Columns(cols)) = format_override
            && cols.len() != count
        {
            let _ = crate::wire::parse_row_description(payload)?;
            return Err(Error::InvalidInput(
                "ResultFormats::Columns length does not match RowDescription columns",
            ));
        }
        if count == 0 {
            if !fields_bytes.is_empty() {
                return Err(Error::protocol(ProtocolError::TrailingBytes(
                    "RowDescription",
                )));
            }
            return Ok(Self::empty());
        }
        let Some(fixed_wire) = count.checked_mul(19) else {
            let _ = crate::wire::parse_row_description(payload)?;
            return Err(Error::Limit("row metadata size overflow"));
        };
        let Some(names_len) = fields_bytes.len().checked_sub(fixed_wire) else {
            return Err(Error::protocol(ProtocolError::Truncated(
                "RowDescription.field_meta",
            )));
        };
        let Some(metadata_bytes) = count
            .checked_mul(size_of::<Column>())
            .and_then(|n| n.checked_add(names_len))
        else {
            let _ = crate::wire::parse_row_description(payload)?;
            return Err(Error::Limit("row metadata size overflow"));
        };
        if metadata_bytes > max_metadata_bytes {
            let _ = crate::wire::parse_row_description(payload)?;
            return Err(Error::Limit("row metadata exceeds max_metadata_bytes"));
        }
        let mut columns = Vec::new();
        columns.try_reserve_exact(count)?;
        let mut inline_specs = [WireColumnSpec {
            oid: Oid(0),
            format: Format::Text,
        }; INLINE_WIRE_SPECS];
        let mut name_tags = [0_u32; INLINE_WIRE_SPECS];
        let mut heap_specs = Vec::new();
        if count > INLINE_WIRE_SPECS {
            heap_specs.try_reserve_exact(count)?;
        }
        let mut rest = fields_bytes;
        for idx in 0..count {
            let cstr = CStr::from_bytes_until_nul(rest).map_err(|_| {
                Error::protocol(ProtocolError::MissingNulTerminator("RowDescription.name"))
            })?;
            let name = cstr
                .to_str()
                .map_err(|_| Error::protocol(ProtocolError::InvalidUtf8("RowDescription.name")))?;
            let after_name = rest
                .get(cstr.to_bytes_with_nul().len()..)
                .ok_or_else(|| Error::protocol(ProtocolError::Truncated("RowDescription.name")))?;
            let (&meta, next) = after_name.split_first_chunk::<18>().ok_or_else(|| {
                Error::protocol(ProtocolError::Truncated("RowDescription.field_meta"))
            })?;
            let format_code = i16::from_be_bytes([meta[16], meta[17]]);
            let wire_format = match format_code {
                0 => Format::Text,
                1 => Format::Binary,
                _ => {
                    return Err(Error::protocol(ProtocolError::InvalidFormatCode(
                        format_code,
                    )));
                }
            };
            if let Some(tag_slot) = name_tags.get_mut(idx) {
                *tag_slot = make_name_tag(name);
            }
            let col_name = crate::error::try_clone_str(name)?.into_boxed_str();
            let type_oid = Oid(u32::from_be_bytes([meta[6], meta[7], meta[8], meta[9]]));
            let format = match format_override {
                Some(formats) => formats.format_for(idx).ok_or_else(|| {
                    Error::InvalidInput("missing requested format for result column")
                })?,
                None => wire_format,
            };
            let spec = WireColumnSpec {
                oid: type_oid,
                format,
            };
            if let Some(slot) = inline_specs.get_mut(idx)
                && count <= INLINE_WIRE_SPECS
            {
                *slot = spec;
            } else {
                heap_specs.push(spec);
            }
            columns.push(Column {
                name: col_name,
                table_oid: u32::from_be_bytes([meta[0], meta[1], meta[2], meta[3]]),
                column_attr: i16::from_be_bytes([meta[4], meta[5]]),
                type_oid,
                type_size: i16::from_be_bytes([meta[10], meta[11]]),
                type_modifier: i32::from_be_bytes([meta[12], meta[13], meta[14], meta[15]]),
                format,
            });
            rest = next;
        }
        if !rest.is_empty() {
            return Err(Error::protocol(ProtocolError::TrailingBytes(
                "RowDescription",
            )));
        }
        let wire_specs = if count <= INLINE_WIRE_SPECS {
            WireSpecs::Inline {
                len: u8::try_from(count).unwrap_or(0),
                specs: inline_specs,
            }
        } else {
            WireSpecs::Heap(heap_specs.into_boxed_slice())
        };
        Ok(Self {
            inner: Some(Arc::new(RowLayoutInner {
                wire_specs,
                name_tags,
                columns: columns.into_boxed_slice(),
                metadata_bytes,
            })),
        })
    }

    /// 按下标直取热路径 8 字节紧凑列类型规格。
    #[inline(always)]
    pub(crate) fn wire_spec(&self, index: usize) -> Option<WireColumnSpec> {
        self.inner.as_deref()?.wire_specs.get(index)
    }

    /// 借用热路径 8 字节/列紧凑类型规格切片。
    #[inline(always)]
    pub(crate) fn wire_specs(&self) -> &[WireColumnSpec] {
        self.inner
            .as_deref()
            .map_or(&[], |inner| inner.wire_specs.as_slice())
    }

    /// 列数。
    #[must_use]
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.inner
            .as_deref()
            .map_or(0, |inner| inner.wire_specs.len())
    }

    /// 是否零列。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_none()
    }

    /// 借用全部列元数据切片。
    #[must_use]
    #[inline]
    pub fn columns(&self) -> &[Column] {
        self.inner.as_deref().map_or(&[], |inner| &inner.columns)
    }

    /// 按下标读取单列元数据。
    #[must_use]
    #[inline]
    pub fn get(&self, index: usize) -> Option<&Column> {
        self.columns().get(index)
    }

    /// 按列名查找首个匹配列的下标。
    #[must_use]
    #[inline]
    pub fn column_index(&self, name: &str) -> Option<usize> {
        let inner = self.inner.as_deref()?;
        let cols = &inner.columns;
        if cols.len() <= INLINE_WIRE_SPECS {
            let target = make_name_tag(name);
            let tags = inner.name_tags.get(..cols.len()).unwrap_or_default();
            if name.len() <= 3 {
                return tags.iter().position(|&tag| tag == target);
            }
            for (idx, &tag) in tags.iter().enumerate() {
                if tag == target && cols.get(idx).is_some_and(|col| col.name.as_ref() == name) {
                    return Some(idx);
                }
            }
            None
        } else {
            cols.iter().position(|col| col.name.as_ref() == name)
        }
    }

    /// 返回本布局估算占用的元数据字节数。
    #[must_use]
    #[inline]
    pub fn metadata_bytes(&self) -> usize {
        self.inner
            .as_deref()
            .map_or(0, |inner| inner.metadata_bytes)
    }

    /// 按列序迭代全部列元数据。
    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, Column> {
        self.columns().iter()
    }
}

impl<'a> IntoIterator for &'a RowLayout {
    type Item = &'a Column;
    type IntoIter = std::slice::Iter<'a, Column>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
