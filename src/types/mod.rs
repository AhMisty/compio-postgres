//! PostgreSQL 19 值编解码器、零拷贝容器视图与无中间分配绑定参数。
//!
//! - 内置标量与 1D 基础切片参数直接内联或零拷贝借用写入 `Bind` 报文，不产生中间堆存储。
//! - 复杂结构（[`NumericView`]、[`ArrayView`]、[`CompositeView`]、[`RecordView`]、
//!   [`RangeView`]、[`MultiRangeView`]）在解析阶段一次性完成边界与格式校验，随后的迭代均不可失败。

use std::{error::Error as StdError, fmt};

use crate::Error;

mod container;
mod json;
mod numeric;
#[cfg(feature = "postgres-types")]
mod postgres_types;
mod scalar;
mod temporal;

pub use container::{
    ArrayDimension, ArrayDimensions, ArrayLayout, ArrayValues, ArrayView, CompositeFields,
    CompositeLayout, CompositeView, MultiRangeLayout, MultiRangeValues, MultiRangeView,
    RangeLayout, RangeValue, RangeView, RecordFields, RecordView, encode_array, encode_composite,
    encode_multirange, encode_range,
};
#[cfg(feature = "serde_json")]
pub use json::{Json, Jsonb, encode_json, encode_jsonb};
pub use json::{JsonPath, JsonText};
pub use numeric::{
    NumericDigits, NumericSign, NumericView, ScaledNumeric, encode_numeric, encode_numeric_str,
    encode_scaled_numeric,
};
#[cfg(feature = "postgres-types")]
pub use postgres_types::{decode_postgres, encode_postgres};
#[cfg(feature = "uuid")]
pub use scalar::encode_uuid_array;
pub use scalar::{
    BinaryTsQuery, BinaryTsVector, BitString, MacAddress, MacAddress8, Network, Oid8, PgLsn,
    PgMoney, RegClass, RegCollation, RegConfig, RegDatabase, RegDictionary, RegNamespace, RegOper,
    RegOperator, RegProc, RegProcedure, RegRole, RegType, Tid, TsLexeme, TsPositions, TsQuery,
    TsVector, TsVectorIter, Uuid, Xid8, encode_bits,
};
pub use temporal::{PgDate, PgInterval, PgTime, PgTimeTz, PgTimestamp, PgTimestampTz};

/// PostgreSQL 值的线传输格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// 文本格式（协议格式码 0）。
    Text,
    /// 二进制格式（协议格式码 1，大端网络字节序）。
    Binary,
}

impl Format {
    /// 返回 PostgreSQL 线协议格式码。
    #[must_use]
    #[inline]
    pub const fn code(self) -> i16 {
        match self {
            Self::Text => 0,
            Self::Binary => 1,
        }
    }
}

/// PostgreSQL 四字节类型对象标识（OID）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(pub u32);

macro_rules! builtin_arrays {
    ($(($name:ident, $oid:literal, $array:ident, $array_oid:literal)),+ $(,)?) => {
        impl Oid {
            $(
                /// PostgreSQL 19 内置类型 OID。
                pub const $name: Self = Self($oid);
                /// PostgreSQL 19 内置数组类型 OID。
                pub const $array: Self = Self($array_oid);
            )+
        }
        impl ArrayLayout {
            $(
                /// 对应内置类型的数组布局。
                pub const $name: Self = Self { oid: Oid::$array, element_oid: Oid::$name };
            )+
        }
    };
}

builtin_arrays! {
    (BOOL, 16, BOOL_ARRAY, 1000),
    (BYTEA, 17, BYTEA_ARRAY, 1001),
    (CHAR, 18, CHAR_ARRAY, 1002),
    (NAME, 19, NAME_ARRAY, 1003),
    (INT8, 20, INT8_ARRAY, 1016),
    (INT2, 21, INT2_ARRAY, 1005),
    (INT4, 23, INT4_ARRAY, 1007),
    (REGPROC, 24, REGPROC_ARRAY, 1008),
    (TEXT, 25, TEXT_ARRAY, 1009),
    (OID, 26, OID_ARRAY, 1028),
    (TID, 27, TID_ARRAY, 1010),
    (XID, 28, XID_ARRAY, 1011),
    (CID, 29, CID_ARRAY, 1012),
    (PG_TYPE, 71, PG_TYPE_ARRAY, 210),
    (PG_ATTRIBUTE, 75, PG_ATTRIBUTE_ARRAY, 270),
    (PG_PROC, 81, PG_PROC_ARRAY, 272),
    (PG_CLASS, 83, PG_CLASS_ARRAY, 273),
    (JSON, 114, JSON_ARRAY, 199),
    (XML, 142, XML_ARRAY, 143),
    (CIDR, 650, CIDR_ARRAY, 651),
    (FLOAT4, 700, FLOAT4_ARRAY, 1021),
    (FLOAT8, 701, FLOAT8_ARRAY, 1022),
    (MACADDR8, 774, MACADDR8_ARRAY, 775),
    (MONEY, 790, MONEY_ARRAY, 791),
    (MACADDR, 829, MACADDR_ARRAY, 1040),
    (INET, 869, INET_ARRAY, 1041),
    (BPCHAR, 1042, BPCHAR_ARRAY, 1014),
    (VARCHAR, 1043, VARCHAR_ARRAY, 1015),
    (DATE, 1082, DATE_ARRAY, 1182),
    (TIME, 1083, TIME_ARRAY, 1183),
    (TIMESTAMP, 1114, TIMESTAMP_ARRAY, 1115),
    (TIMESTAMPTZ, 1184, TIMESTAMPTZ_ARRAY, 1185),
    (INTERVAL, 1186, INTERVAL_ARRAY, 1187),
    (TIMETZ, 1266, TIMETZ_ARRAY, 1270),
    (BIT, 1560, BIT_ARRAY, 1561),
    (VARBIT, 1562, VARBIT_ARRAY, 1563),
    (NUMERIC, 1700, NUMERIC_ARRAY, 1231),
    (REGPROCEDURE, 2202, REGPROCEDURE_ARRAY, 2207),
    (REGOPER, 2203, REGOPER_ARRAY, 2208),
    (REGOPERATOR, 2204, REGOPERATOR_ARRAY, 2209),
    (REGCLASS, 2205, REGCLASS_ARRAY, 2210),
    (REGTYPE, 2206, REGTYPE_ARRAY, 2211),
    (RECORD, 2249, RECORD_ARRAY, 2287),
    (UUID, 2950, UUID_ARRAY, 2951),
    (PG_LSN, 3220, PG_LSN_ARRAY, 3221),
    (TSVECTOR, 3614, TSVECTOR_ARRAY, 3643),
    (TSQUERY, 3615, TSQUERY_ARRAY, 3645),
    (REGCONFIG, 3734, REGCONFIG_ARRAY, 3735),
    (REGDICTIONARY, 3769, REGDICTIONARY_ARRAY, 3770),
    (JSONB, 3802, JSONB_ARRAY, 3807),
    (JSONPATH, 4072, JSONPATH_ARRAY, 4073),
    (REGNAMESPACE, 4089, REGNAMESPACE_ARRAY, 4090),
    (REGROLE, 4096, REGROLE_ARRAY, 4097),
    (REGCOLLATION, 4191, REGCOLLATION_ARRAY, 4192),
    (XID8, 5069, XID8_ARRAY, 271),
    (OID8, 6437, OID8_ARRAY, 6442),
    (REGDATABASE, 6490, REGDATABASE_ARRAY, 6491),
}

macro_rules! builtin_ranges {
    ($(($subtype:ident, $range:ident, $range_oid:literal, $array:ident, $array_oid:literal,
        $multi:ident, $multi_oid:literal, $multi_array:ident, $multi_array_oid:literal)),+ $(,)?) => {
        builtin_arrays! {
            $(($range, $range_oid, $array, $array_oid),
              ($multi, $multi_oid, $multi_array, $multi_array_oid),)+
        }
        impl RangeLayout {
            $(
                /// 对应内置区间类型的布局。
                pub const $range: Self = Self { oid: Oid::$range, subtype_oid: Oid::$subtype };
            )+
        }
        impl MultiRangeLayout {
            $(
                /// 对应内置多区间类型的布局。
                pub const $multi: Self = Self { oid: Oid::$multi, range: RangeLayout::$range };
            )+
        }
    };
}

builtin_ranges! {
    (INT4, INT4RANGE, 3904, INT4RANGE_ARRAY, 3905, INT4MULTIRANGE, 4451, INT4MULTIRANGE_ARRAY, 6150),
    (NUMERIC, NUMRANGE, 3906, NUMRANGE_ARRAY, 3907, NUMMULTIRANGE, 4532, NUMMULTIRANGE_ARRAY, 6151),
    (TIMESTAMP, TSRANGE, 3908, TSRANGE_ARRAY, 3909, TSMULTIRANGE, 4533, TSMULTIRANGE_ARRAY, 6152),
    (TIMESTAMPTZ, TSTZRANGE, 3910, TSTZRANGE_ARRAY, 3911, TSTZMULTIRANGE, 4534, TSTZMULTIRANGE_ARRAY, 6153),
    (DATE, DATERANGE, 3912, DATERANGE_ARRAY, 3913, DATEMULTIRANGE, 4535, DATEMULTIRANGE_ARRAY, 6155),
    (INT8, INT8RANGE, 3926, INT8RANGE_ARRAY, 3927, INT8MULTIRANGE, 4536, INT8MULTIRANGE_ARRAY, 6157),
}

impl Oid {
    /// 若该内置 OID 对应固定长度的内联二进制标量类型，返回其线协议字节宽度（`1..=16`）。
    #[inline]
    pub(crate) const fn fixed_inline_wire_len(self) -> Option<u8> {
        match self {
            Self::BOOL | Self::CHAR => Some(1),
            Self::INT2 => Some(2),
            Self::INT4
            | Self::FLOAT4
            | Self::OID
            | Self::REGPROC
            | Self::REGPROCEDURE
            | Self::REGOPER
            | Self::REGOPERATOR
            | Self::REGCLASS
            | Self::REGTYPE
            | Self::REGCONFIG
            | Self::REGDICTIONARY
            | Self::REGNAMESPACE
            | Self::REGROLE
            | Self::REGCOLLATION
            | Self::REGDATABASE
            | Self::XID
            | Self::CID
            | Self::DATE => Some(4),
            Self::TID | Self::MACADDR => Some(6),
            Self::INT8
            | Self::FLOAT8
            | Self::MONEY
            | Self::TIME
            | Self::TIMESTAMP
            | Self::TIMESTAMPTZ
            | Self::PG_LSN
            | Self::MACADDR8
            | Self::XID8
            | Self::OID8 => Some(8),
            Self::TIMETZ => Some(12),
            Self::UUID | Self::INTERVAL => Some(16),
            _ => None,
        }
    }

    /// 离线查找内置 `postgres_types::Type` 元数据（含 PG 19 新增的 `oid8` 与 `regdatabase`）。
    #[cfg(feature = "postgres-types")]
    #[must_use]
    pub fn builtin_postgres_type(self) -> Option<::postgres_types::Type> {
        use std::sync::LazyLock;

        use ::postgres_types::{Kind, Type};

        fn catalog_type(name: &str, oid: Oid, kind: Kind) -> Type {
            Type::new(name.to_owned(), oid.0, kind, "pg_catalog".to_owned())
        }

        static OID8: LazyLock<Type> =
            LazyLock::new(|| catalog_type("oid8", Oid::OID8, Kind::Simple));
        static OID8_ARRAY: LazyLock<Type> =
            LazyLock::new(|| catalog_type("_oid8", Oid::OID8_ARRAY, Kind::Array(OID8.clone())));
        static REGDATABASE: LazyLock<Type> =
            LazyLock::new(|| catalog_type("regdatabase", Oid::REGDATABASE, Kind::Simple));
        static REGDATABASE_ARRAY: LazyLock<Type> = LazyLock::new(|| {
            catalog_type(
                "_regdatabase",
                Oid::REGDATABASE_ARRAY,
                Kind::Array(REGDATABASE.clone()),
            )
        });

        // 生态编解码器可能直接比较内置 Type 的身份。优先返回依赖自身认识的类型，
        // 仅为其目录尚未收录的 PostgreSQL 类型补全元数据。
        if let Some(ty) = Type::from_oid(self.0) {
            return Some(ty);
        }
        Some(match self {
            Self::OID8 => OID8.clone(),
            Self::OID8_ARRAY => OID8_ARRAY.clone(),
            Self::REGDATABASE => REGDATABASE.clone(),
            Self::REGDATABASE_ARRAY => REGDATABASE_ARRAY.clone(),
            _ => return None,
        })
    }
}

/// 值编解码错误。
pub enum CodecError {
    /// 目标 Rust 类型不接受该列 OID 或传输格式。
    WrongType {
        /// 列类型 OID。
        oid: Oid,
        /// 列传输格式。
        format: Format,
    },
    /// 在非可空目标类型上遇到 SQL NULL。
    UnexpectedNull,
    /// 字节内容违反该 PostgreSQL 类型的语义或格式规范。
    Invalid(&'static str),
    /// 编码或解码尺寸超过显式限额。
    Limit(&'static str),
    /// 编码缓冲分配失败。
    Allocation,
    /// 文本字段不是合法 UTF-8。
    InvalidUtf8,
    /// 下游外部类型转换失败。
    Conversion(Box<dyn StdError + Send + Sync>),
}

impl fmt::Debug for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongType { oid, format } => f
                .debug_struct("WrongType")
                .field("oid", oid)
                .field("format", format)
                .finish(),
            Self::Invalid(reason) => f.debug_tuple("Invalid").field(reason).finish(),
            Self::Limit(reason) => f.debug_tuple("Limit").field(reason).finish(),
            Self::Allocation => f.write_str("Allocation"),
            Self::InvalidUtf8 => f.write_str("InvalidUtf8"),
            Self::UnexpectedNull => f.write_str("UnexpectedNull"),
            Self::Conversion(_) => f.debug_struct("Conversion").finish_non_exhaustive(),
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongType { oid, format } => {
                write!(f, "unsupported value type {} in {format:?} format", oid.0)
            }
            Self::UnexpectedNull => f.write_str("SQL NULL requires a nullable target type"),
            Self::Invalid(msg) | Self::Limit(msg) => f.write_str(msg),
            Self::Allocation => f.write_str("value storage allocation failed"),
            Self::InvalidUtf8 => f.write_str("PostgreSQL string is not valid UTF-8"),
            Self::Conversion(error) => error.fmt(f),
        }
    }
}

impl StdError for CodecError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Conversion(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<!> for CodecError {
    #[inline]
    fn from(never: !) -> Self {
        match never {}
    }
}

/// 携带类型 OID 与传输格式的零拷贝借用原始值（`bytes == None` 表示 SQL NULL）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RawValue<'a> {
    /// 类型 OID。
    pub oid: Oid,
    /// 线传输格式。
    pub format: Format,
    /// 载荷字节切片，`None` 为 SQL NULL。
    pub bytes: Option<&'a [u8]>,
}

impl fmt::Debug for RawValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawValue")
            .field("oid", &self.oid)
            .field("format", &self.format)
            .field("length", &self.bytes.map(<[u8]>::len))
            .finish()
    }
}

#[cold]
#[inline(never)]
const fn err_wrong_type(oid: Oid, format: Format) -> CodecError {
    CodecError::WrongType { oid, format }
}

#[cold]
#[inline(never)]
const fn err_unexpected_null() -> CodecError {
    CodecError::UnexpectedNull
}

#[cold]
#[inline(never)]
const fn err_invalid_utf8() -> CodecError {
    CodecError::InvalidUtf8
}

#[cold]
#[inline(never)]
pub(crate) const fn err_invalid(msg: &'static str) -> CodecError {
    CodecError::Invalid(msg)
}

impl<'a> RawValue<'a> {
    /// 将该原始值解码为目标 Rust 类型。
    #[inline]
    pub fn decode<T: Decode<'a>>(self) -> Result<T, CodecError> {
        T::decode(self)
    }

    #[inline]
    pub(crate) fn non_null(
        self,
        accepted: &[Oid],
        binary_only: bool,
    ) -> Result<&'a [u8], CodecError> {
        let oid_ok = match accepted.split_first() {
            Some((&first, rest)) => self.oid == first || rest.contains(&self.oid),
            None => false,
        };
        if !oid_ok {
            return Err(err_wrong_type(self.oid, self.format));
        }
        let bytes = self.bytes.ok_or_else(err_unexpected_null)?;
        if binary_only && self.format != Format::Binary {
            return Err(err_wrong_type(self.oid, self.format));
        }
        Ok(bytes)
    }

    #[inline]
    pub(crate) fn utf8(self, accepted: &[Oid]) -> Result<&'a str, CodecError> {
        let bytes = self.non_null(accepted, false)?;
        std::str::from_utf8(bytes).map_err(|_| err_invalid_utf8())
    }
}

/// 同步结果值解码契约。
pub trait Decode<'a>: Sized {
    /// 判定目标类型是否支持按给定 OID 和格式解码非空值。
    fn accepts(oid: Oid, format: Format) -> bool;

    /// 从借用的原始值解码目标类型。
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError>;
}

impl<'a, T: Decode<'a>> Decode<'a> for Option<T> {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        T::accepts(oid, format)
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        if value.bytes.is_none() {
            // SQL NULL 没有载荷。类型匹配时可在任一结果格式中读取空值。
            if T::accepts(value.oid, Format::Binary) || T::accepts(value.oid, Format::Text) {
                return Ok(None);
            }
            return Err(err_wrong_type(value.oid, value.format));
        }
        T::decode(value).map(Some)
    }
}

impl<'a> Decode<'a> for RawValue<'a> {
    #[inline]
    fn accepts(_oid: Oid, _format: Format) -> bool {
        true
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        Ok(value)
    }
}

pub(crate) const INLINE_ENCODED_CAP: usize = 25;

enum EncodedRepr {
    Null {
        oid: Oid,
        format: Format,
    },
    Inline {
        oid: Oid,
        format: Format,
        len: u8,
        buf: [u8; INLINE_ENCODED_CAP],
    },
    Vec {
        oid: Oid,
        format: Format,
        buf: Vec<u8>,
    },
    #[cfg(feature = "postgres-types")]
    Bytes {
        oid: Oid,
        format: Format,
        buf: bytes::Bytes,
    },
}

/// 零堆分配小对象缓冲（`<= 25` 字节直接内联于栈槽，超长时按精确容量分配 `Vec<u8>`）。
pub(crate) enum EncodedBuf {
    Inline {
        len: u8,
        buf: [u8; INLINE_ENCODED_CAP],
    },
    Vec(Vec<u8>),
}

impl EncodedBuf {
    #[inline]
    pub(crate) fn with_capacity(len: usize, max_bytes: usize) -> Result<Self, CodecError> {
        check_storage_length(len, max_bytes)?;
        if len <= INLINE_ENCODED_CAP {
            Ok(Self::Inline {
                len: 0,
                buf: [0_u8; INLINE_ENCODED_CAP],
            })
        } else {
            value_storage(len, max_bytes).map(Self::Vec)
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, byte: u8) {
        match self {
            Self::Inline { len, buf } => {
                let pos = usize::from(*len);
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = byte;
                    *len += 1;
                }
            }
            Self::Vec(v) => v.push(byte),
        }
    }

    #[inline]
    pub(crate) fn extend_from_slice(&mut self, data: &[u8]) {
        match self {
            Self::Inline { len, buf } => {
                let start = usize::from(*len);
                let end = start.saturating_add(data.len());
                if let Some(dst) = buf.get_mut(start..end) {
                    dst.copy_from_slice(data);
                    *len = u8::try_from(end).unwrap_or(*len);
                }
            }
            Self::Vec(v) => v.extend_from_slice(data),
        }
    }

    #[inline]
    pub(crate) fn as_mut_vec(&mut self) -> Option<&mut Vec<u8>> {
        match self {
            Self::Inline { .. } => None,
            Self::Vec(v) => Some(v),
        }
    }

    #[inline]
    pub(crate) fn into_encoded(
        self,
        oid: Oid,
        format: Format,
        max_bytes: usize,
    ) -> Result<EncodedValue, CodecError> {
        match self {
            Self::Inline { len, buf } => {
                check_storage_length(usize::from(len), max_bytes)?;
                Ok(EncodedValue(EncodedRepr::Inline {
                    oid,
                    format,
                    len,
                    buf,
                }))
            }
            Self::Vec(v) => EncodedValue::from_raw(oid, format, Some(v), max_bytes),
        }
    }
}

/// 有界自有编码值，用于 `numeric`、位串、容器、JSON 序列化及 `postgres-types` 桥接结果。
///
/// 25 字节及以内的常见编码结果（如 32 位十进制以内的 `numeric`、`int8range`/`tstzrange`、短 `jsonb`）
/// 直接在 32 字节值栈内联保存，零堆分配。
pub struct EncodedValue(EncodedRepr);

#[cfg(all(target_pointer_width = "64", not(feature = "postgres-types")))]
const _: () = assert!(size_of::<EncodedValue>() == 32);
#[cfg(all(target_pointer_width = "64", feature = "postgres-types"))]
const _: () = assert!(size_of::<EncodedValue>() <= 40);

impl PartialEq for EncodedValue {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.oid() == other.oid()
            && self.format() == other.format()
            && self.as_bytes() == other.as_bytes()
    }
}

impl Eq for EncodedValue {}

impl std::hash::Hash for EncodedValue {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.oid().hash(state);
        self.format().hash(state);
        self.as_bytes().hash(state);
    }
}

impl fmt::Debug for EncodedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedValue")
            .field("oid", &self.oid())
            .field("format", &self.format())
            .field("length", &self.as_bytes().map(<[u8]>::len))
            .finish()
    }
}

impl EncodedValue {
    /// 从已编码字节构造有界自有值；若缓冲实际容量超过 `max_bytes` 将返回 [`CodecError::Limit`] 并丢弃该缓冲。
    pub fn from_raw(
        oid: Oid,
        format: Format,
        bytes: Option<Vec<u8>>,
        max_bytes: usize,
    ) -> Result<Self, CodecError> {
        let repr = match bytes {
            Some(buf) => {
                check_storage_length(buf.len(), max_bytes)?;
                check_storage_length(buf.capacity(), max_bytes)?;
                EncodedRepr::Vec { oid, format, buf }
            }
            None => EncodedRepr::Null { oid, format },
        };
        Ok(Self(repr))
    }

    #[cfg(feature = "serde_json")]
    #[inline]
    pub(crate) const fn from_inline(
        oid: Oid,
        format: Format,
        len: u8,
        buf: [u8; INLINE_ENCODED_CAP],
    ) -> Self {
        Self(EncodedRepr::Inline {
            oid,
            format,
            len,
            buf,
        })
    }

    /// 零拷贝封装已在 `max_bytes` 容量预算内的 `bytes::Bytes`（供 `postgres-types` 桥接免除二次拷贝）。
    #[cfg(feature = "postgres-types")]
    pub(crate) fn from_frozen_bytes(
        oid: Oid,
        format: Format,
        bytes: bytes::Bytes,
        max_bytes: usize,
    ) -> Result<Self, CodecError> {
        check_storage_length(bytes.len(), max_bytes)?;
        Ok(Self(EncodedRepr::Bytes {
            oid,
            format,
            buf: bytes,
        }))
    }

    /// 构造指定 OID 的有界 NULL 编码值。
    #[must_use]
    #[inline]
    pub const fn null(oid: Oid, format: Format) -> Self {
        Self(EncodedRepr::Null { oid, format })
    }

    /// 类型 OID。
    #[must_use]
    #[inline]
    pub const fn oid(&self) -> Oid {
        match &self.0 {
            EncodedRepr::Null { oid, .. }
            | EncodedRepr::Inline { oid, .. }
            | EncodedRepr::Vec { oid, .. } => *oid,
            #[cfg(feature = "postgres-types")]
            EncodedRepr::Bytes { oid, .. } => *oid,
        }
    }

    /// 传输格式。
    #[must_use]
    #[inline]
    pub const fn format(&self) -> Format {
        match &self.0 {
            EncodedRepr::Null { format, .. }
            | EncodedRepr::Inline { format, .. }
            | EncodedRepr::Vec { format, .. } => *format,
            #[cfg(feature = "postgres-types")]
            EncodedRepr::Bytes { format, .. } => *format,
        }
    }

    /// 借用编码字节切片（`None` 表示 SQL NULL）。
    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.0 {
            EncodedRepr::Null { .. } => None,
            EncodedRepr::Inline { len, buf, .. } => buf.get(..usize::from(*len)),
            EncodedRepr::Vec { buf, .. } => Some(buf.as_slice()),
            #[cfg(feature = "postgres-types")]
            EncodedRepr::Bytes { buf, .. } => Some(buf.as_ref()),
        }
    }

    /// 按精确容量可失败地克隆本编码值。
    pub fn try_clone(&self) -> Result<Self, CodecError> {
        match &self.0 {
            EncodedRepr::Null { oid, format } => Ok(Self::null(*oid, *format)),
            EncodedRepr::Inline {
                oid,
                format,
                len,
                buf,
            } => Ok(Self(EncodedRepr::Inline {
                oid: *oid,
                format: *format,
                len: *len,
                buf: *buf,
            })),
            EncodedRepr::Vec { oid, format, buf } => {
                let mut out = Vec::new();
                out.try_reserve_exact(buf.len())
                    .map_err(|_| CodecError::Allocation)?;
                out.extend_from_slice(buf);
                Ok(Self(EncodedRepr::Vec {
                    oid: *oid,
                    format: *format,
                    buf: out,
                }))
            }
            #[cfg(feature = "postgres-types")]
            EncodedRepr::Bytes { oid, format, buf } => {
                if let Some(len) = u8::try_from(buf.len())
                    .ok()
                    .filter(|_| buf.len() <= INLINE_ENCODED_CAP)
                {
                    let mut inline = [0_u8; INLINE_ENCODED_CAP];
                    if let Some(dst) = inline.get_mut(..buf.len()) {
                        dst.copy_from_slice(buf);
                    }
                    return Ok(Self(EncodedRepr::Inline {
                        oid: *oid,
                        format: *format,
                        len,
                        buf: inline,
                    }));
                }
                let mut out = Vec::new();
                out.try_reserve_exact(buf.len())
                    .map_err(|_| CodecError::Allocation)?;
                out.extend_from_slice(buf);
                Ok(Self(EncodedRepr::Vec {
                    oid: *oid,
                    format: *format,
                    buf: out,
                }))
            }
        }
    }

    /// 取出内部所有权字节向量。
    #[must_use]
    #[inline]
    pub fn into_bytes(self) -> Option<Vec<u8>> {
        match self.0 {
            EncodedRepr::Null { .. } => None,
            EncodedRepr::Inline { len, buf, .. } => buf.get(..usize::from(len)).map(<[u8]>::to_vec),
            EncodedRepr::Vec { buf, .. } => Some(buf),
            #[cfg(feature = "postgres-types")]
            // 唯一持有时由 bytes 直接复原底层 Vec，零二次拷贝。
            EncodedRepr::Bytes { buf, .. } => Some(Vec::from(buf)),
        }
    }

    /// 可失败地取出内部所有权字节向量（唯一持有时零拷贝转移，内联或共享时按精确容量可失败复制）。
    #[inline]
    pub fn try_into_bytes(self) -> Result<Option<Vec<u8>>, CodecError> {
        match self.0 {
            EncodedRepr::Null { .. } => Ok(None),
            EncodedRepr::Inline { len, buf, .. } => {
                let slice = buf.get(..usize::from(len)).unwrap_or_default();
                let mut out = Vec::new();
                out.try_reserve_exact(slice.len())
                    .map_err(|_| CodecError::Allocation)?;
                out.extend_from_slice(slice);
                Ok(Some(out))
            }
            EncodedRepr::Vec { buf, .. } => Ok(Some(buf)),
            #[cfg(feature = "postgres-types")]
            EncodedRepr::Bytes { buf, .. } => match b_into_vec(buf) {
                Ok(v) => Ok(Some(v)),
                Err(e) => Err(e),
            },
        }
    }

    /// 借用为 [`RawValue`]。
    #[must_use]
    #[inline]
    pub fn raw_value(&self) -> RawValue<'_> {
        RawValue {
            oid: self.oid(),
            format: self.format(),
            bytes: self.as_bytes(),
        }
    }

    /// 借用为 `Bind` 绑定 [`Parameter`]（16 字节以内的二进制值直接提升为寄存器内联标量）。
    #[must_use]
    #[inline]
    pub fn parameter(&self) -> Parameter<'_> {
        let oid = self.oid();
        let format = self.format();
        match self.as_bytes() {
            Some(bytes) if format == Format::Binary => Parameter::inline_slice_binary(oid, bytes),
            Some(bytes) => Parameter::from_raw_parts(oid, format, Some(bytes)),
            None => Parameter::null_with_format(oid, format),
        }
    }
}

#[cfg(feature = "postgres-types")]
#[inline]
fn b_into_vec(buf: bytes::Bytes) -> Result<Vec<u8>, CodecError> {
    match buf.try_into_mut() {
        Ok(bm) => Ok(Vec::from(bm)),
        Err(shared) => {
            let mut out = Vec::new();
            out.try_reserve_exact(shared.len())
                .map_err(|_| CodecError::Allocation)?;
            out.extend_from_slice(&shared);
            Ok(out)
        }
    }
}

impl<'a> From<&'a EncodedValue> for Parameter<'a> {
    #[inline]
    fn from(value: &'a EncodedValue) -> Self {
        value.parameter()
    }
}

/// 具有确定默认 OID 的强类型参数，用于为 `Option<T>` 自动推导 NULL 参数 OID。
pub trait TypedParameter<'a>: Sized {
    /// 当值为 `None` 时上报的默认 PostgreSQL 类型 OID。
    const DEFAULT_OID: Oid;
    /// 绑定 SQL NULL 时使用的参数格式。依赖服务端文本输入函数的类型应指定 [`Format::Text`]。
    const DEFAULT_FORMAT: Format = Format::Binary;
    /// 转为 [`Parameter`]。
    fn into_parameter(self) -> Parameter<'a>;
}

impl<'a, T: TypedParameter<'a>> From<Option<T>> for Parameter<'a> {
    #[inline]
    fn from(value: Option<T>) -> Self {
        match value {
            Some(v) => v.into_parameter(),
            None => Parameter::null_with_format(T::DEFAULT_OID, T::DEFAULT_FORMAT),
        }
    }
}

/// 严格界定在 `0..=16` 的内联参数字节长度枚举，使编译器在切片边界检查中静态消去越界分支。
#[derive(Clone, Copy)]
#[repr(u8)]
enum InlineLen {
    L0 = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
    L5 = 5,
    L6 = 6,
    L7 = 7,
    L8 = 8,
    L9 = 9,
    L10 = 10,
    L11 = 11,
    L12 = 12,
    L13 = 13,
    L14 = 14,
    L15 = 15,
    L16 = 16,
}

impl InlineLen {
    #[inline]
    const fn from_len(n: usize) -> Self {
        match n {
            0 => Self::L0,
            1 => Self::L1,
            2 => Self::L2,
            3 => Self::L3,
            4 => Self::L4,
            5 => Self::L5,
            6 => Self::L6,
            7 => Self::L7,
            8 => Self::L8,
            9 => Self::L9,
            10 => Self::L10,
            11 => Self::L11,
            12 => Self::L12,
            13 => Self::L13,
            14 => Self::L14,
            15 => Self::L15,
            _ => Self::L16,
        }
    }

    #[inline]
    const fn as_u8(self) -> u8 {
        match self {
            Self::L0 => 0,
            Self::L1 => 1,
            Self::L2 => 2,
            Self::L3 => 3,
            Self::L4 => 4,
            Self::L5 => 5,
            Self::L6 => 6,
            Self::L7 => 7,
            Self::L8 => 8,
            Self::L9 => 9,
            Self::L10 => 10,
            Self::L11 => 11,
            Self::L12 => 12,
            Self::L13 => 13,
            Self::L14 => 14,
            Self::L15 => 15,
            Self::L16 => 16,
        }
    }

    #[inline]
    const fn as_usize(self) -> usize {
        match self {
            Self::L0 => 0,
            Self::L1 => 1,
            Self::L2 => 2,
            Self::L3 => 3,
            Self::L4 => 4,
            Self::L5 => 5,
            Self::L6 => 6,
            Self::L7 => 7,
            Self::L8 => 8,
            Self::L9 => 9,
            Self::L10 => 10,
            Self::L11 => 11,
            Self::L12 => 12,
            Self::L13 => 13,
            Self::L14 => 14,
            Self::L15 => 15,
            Self::L16 => 16,
        }
    }
}

#[cfg(feature = "serde_json")]
pub(crate) trait JsonStreamPayload {
    fn stream_to_vec(
        &self,
        out: &mut Vec<u8>,
        max_payload_bytes: usize,
        is_jsonb: bool,
    ) -> Result<(), Error>;

    fn count_bytes(&self, max_payload_bytes: usize, is_jsonb: bool) -> Result<usize, Error>;
}

/// `Bind` 绑定参数（24 字节紧凑布局）：小标量内联保存，字节串、JSON 流与 1D 基础切片零拷贝直写线协议缓冲。
#[derive(Clone, Copy)]
pub struct Parameter<'a>(ParameterInner<'a>);

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Parameter<'_>>() == 24);
};

#[derive(Clone, Copy)]
enum ParameterInner<'a> {
    Null {
        oid: Oid,
        format: Format,
    },
    Inline {
        oid: Oid,
        len: InlineLen,
        bytes: [u8; 16],
    },
    /// 20 字节 IPv6 `inet` 二进制内联载荷（常量 OID `Oid::INET` 与二进制格式）。
    InlineInetV6([u8; 20]),
    /// 20 字节 IPv6 `cidr` 二进制内联载荷（常量 OID `Oid::CIDR` 与二进制格式）。
    InlineCidrV6([u8; 20]),
    Borrowed {
        oid: Oid,
        format: Format,
        bytes: &'a [u8],
    },
    /// JSONB 零拷贝编码：写 1 字节版本号 `0x01` + UTF-8 JSON 切片。
    JsonbSlice(&'a [u8]),
    /// JSONPATH 零拷贝二进制编码：写 1 字节版本号 `0x01` + UTF-8 `JSONPath` 切片。
    JsonpathSlice(&'a [u8]),
    /// `serde_json` 零中间分配流式 `json` 编码直写 `TxRing`。
    #[cfg(feature = "serde_json")]
    JsonStream(&'a dyn JsonStreamPayload),
    /// `serde_json` 零中间分配流式 `jsonb` 编码（前置 `0x01`）直写 `TxRing`。
    #[cfg(feature = "serde_json")]
    JsonbStream(&'a dyn JsonStreamPayload),
    /// 零中间分配 1D 数组直写切片。
    Int2Array(&'a [i16]),
    Int4Array(&'a [i32]),
    Int8Array(&'a [i64]),
    Float4Array(&'a [f32]),
    Float8Array(&'a [f64]),
    BoolArray(&'a [bool]),
    TextArray(&'a [&'a str]),
    UuidArray(&'a [[u8; 16]]),
    PgUuidArray(&'a [Uuid]),
    #[cfg(feature = "uuid")]
    ExternalUuidArray(&'a [::uuid::Uuid]),
}

impl fmt::Debug for Parameter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parameter")
            .field("oid", &self.oid())
            .field("format", &self.format())
            .field("is_null", &self.is_null())
            .finish()
    }
}

impl<'a> Parameter<'a> {
    /// 构造带类型的二进制 SQL NULL 参数。
    #[must_use]
    #[inline]
    pub const fn null(oid: Oid) -> Self {
        Self::null_with_format(oid, Format::Binary)
    }

    /// 构造指定 OID 与格式的 SQL NULL 参数。
    #[must_use]
    #[inline]
    pub const fn null_with_format(oid: Oid, format: Format) -> Self {
        Self(ParameterInner::Null { oid, format })
    }

    /// 构造借用二进制参数。
    #[must_use]
    #[inline]
    pub const fn binary(oid: Oid, bytes: &'a [u8]) -> Self {
        Self(ParameterInner::Borrowed {
            oid,
            format: Format::Binary,
            bytes,
        })
    }

    /// 构造借用文本参数。
    #[must_use]
    #[inline]
    pub const fn text_raw(oid: Oid, text: &'a str) -> Self {
        Self(ParameterInner::Borrowed {
            oid,
            format: Format::Text,
            bytes: text.as_bytes(),
        })
    }

    /// 从原始部件构造借用参数。
    #[must_use]
    #[inline]
    pub const fn from_raw_parts(oid: Oid, format: Format, bytes: Option<&'a [u8]>) -> Self {
        match bytes {
            Some(slice) => Self(ParameterInner::Borrowed {
                oid,
                format,
                bytes: slice,
            }),
            None => Self::null_with_format(oid, format),
        }
    }

    #[inline]
    pub(crate) fn inline_binary<const N: usize>(oid: Oid, src: &[u8; N]) -> Self {
        // 每个内建编码器的载荷长度编译期已知，超过内联容量的类型须选择其他表示。
        const { assert!(N <= 16) };
        let mut bytes = [0_u8; 16];
        if let Some(dst) = bytes.first_chunk_mut::<N>() {
            *dst = *src;
        }
        Self(ParameterInner::Inline {
            oid,
            len: InlineLen::from_len(N),
            bytes,
        })
    }

    #[inline]
    pub(crate) fn inline_slice_binary(oid: Oid, src: &'a [u8]) -> Self {
        if src.len() <= 16 {
            let mut bytes = [0_u8; 16];
            if let Some(dst) = bytes.get_mut(..src.len()) {
                dst.copy_from_slice(src);
            }
            Self(ParameterInner::Inline {
                oid,
                len: InlineLen::from_len(src.len()),
                bytes,
            })
        } else {
            Self::binary(oid, src)
        }
    }

    #[cfg(feature = "serde_json")]
    #[inline]
    pub(crate) const fn json_stream(payload: &'a dyn JsonStreamPayload) -> Self {
        Self(ParameterInner::JsonStream(payload))
    }

    #[cfg(feature = "serde_json")]
    #[inline]
    pub(crate) const fn jsonb_stream(payload: &'a dyn JsonStreamPayload) -> Self {
        Self(ParameterInner::JsonbStream(payload))
    }

    #[inline]
    pub(crate) const fn inline_net_v6(is_cidr: bool, bytes: [u8; 20]) -> Self {
        if is_cidr {
            Self(ParameterInner::InlineCidrV6(bytes))
        } else {
            Self(ParameterInner::InlineInetV6(bytes))
        }
    }

    /// 构造 `text` 参数（`Oid::TEXT`，二进制格式零拷贝借用 UTF-8）。
    #[must_use]
    #[inline]
    pub const fn text(value: &'a str) -> Self {
        Self::binary(Oid::TEXT, value.as_bytes())
    }

    /// 构造 `varchar` 参数（`Oid::VARCHAR`）。
    #[must_use]
    #[inline]
    pub const fn varchar(value: &'a str) -> Self {
        Self::binary(Oid::VARCHAR, value.as_bytes())
    }

    /// 构造 `bpchar` 参数（`Oid::BPCHAR`）。
    #[must_use]
    #[inline]
    pub const fn bpchar(value: &'a str) -> Self {
        Self::binary(Oid::BPCHAR, value.as_bytes())
    }

    /// 构造 `name` 参数（`Oid::NAME`）。
    #[must_use]
    #[inline]
    pub const fn name(value: &'a str) -> Self {
        Self::binary(Oid::NAME, value.as_bytes())
    }

    /// 用文本格式绑定 UTF-8 XML 字符串。文档中原有的编码声明不会改变 Rust 字符串的编码。
    #[must_use]
    #[inline]
    pub const fn xml(value: &'a str) -> Self {
        Self::text_raw(Oid::XML, value)
    }

    /// 构造 `bytea` 参数（`Oid::BYTEA`）。
    #[must_use]
    #[inline]
    pub const fn bytea(value: &'a [u8]) -> Self {
        Self::binary(Oid::BYTEA, value)
    }

    /// 构造零拷贝 `json` 参数（`Oid::JSON`）。
    #[must_use]
    #[inline]
    pub const fn json(value: &'a str) -> Self {
        Self::binary(Oid::JSON, value.as_bytes())
    }

    /// 构造零拷贝 `jsonb` 参数（`Oid::JSONB`，写出时自动前置 `0x01` 版本字节）。
    #[must_use]
    #[inline]
    pub const fn jsonb(value: &'a str) -> Self {
        Self(ParameterInner::JsonbSlice(value.as_bytes()))
    }

    /// 构造零拷贝 `jsonpath` 参数（`Oid::JSONPATH`，写出时自动前置 `0x01` 版本字节）。
    #[must_use]
    #[inline]
    pub const fn jsonpath(value: &'a str) -> Self {
        Self(ParameterInner::JsonpathSlice(value.as_bytes()))
    }

    /// 构造 `tsvector` 文本参数（`Oid::TSVECTOR`）。
    #[must_use]
    #[inline]
    pub const fn tsvector(value: &'a str) -> Self {
        Self::text_raw(Oid::TSVECTOR, value)
    }

    /// 构造 `tsquery` 文本参数（`Oid::TSQUERY`）。
    #[must_use]
    #[inline]
    pub const fn tsquery(value: &'a str) -> Self {
        Self::text_raw(Oid::TSQUERY, value)
    }

    /// 构造零中间分配的 1D `int2[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn int2_array(values: &'a [i16]) -> Self {
        Self(ParameterInner::Int2Array(values))
    }

    /// 构造零中间分配的 1D `int4[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn int4_array(values: &'a [i32]) -> Self {
        Self(ParameterInner::Int4Array(values))
    }

    /// 构造零中间分配的 1D `int8[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn int8_array(values: &'a [i64]) -> Self {
        Self(ParameterInner::Int8Array(values))
    }

    /// 构造零中间分配的 1D `float4[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn float4_array(values: &'a [f32]) -> Self {
        Self(ParameterInner::Float4Array(values))
    }

    /// 构造零中间分配的 1D `float8[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn float8_array(values: &'a [f64]) -> Self {
        Self(ParameterInner::Float8Array(values))
    }

    /// 构造零中间分配的 1D `bool[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn bool_array(values: &'a [bool]) -> Self {
        Self(ParameterInner::BoolArray(values))
    }

    /// 构造零中间分配的 1D `text[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn text_array(values: &'a [&'a str]) -> Self {
        Self(ParameterInner::TextArray(values))
    }

    /// 构造零中间分配的 1D `uuid[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn uuid_array(values: &'a [[u8; 16]]) -> Self {
        Self(ParameterInner::UuidArray(values))
    }

    /// 从 [`Uuid`] 切片构造零中间分配的 1D `uuid[]` 数组参数。
    #[must_use]
    #[inline]
    pub const fn from_uuid_slice(values: &'a [Uuid]) -> Self {
        Self(ParameterInner::PgUuidArray(values))
    }

    #[cfg(feature = "uuid")]
    #[inline]
    pub(crate) const fn external_uuid_array(values: &'a [::uuid::Uuid]) -> Self {
        Self(ParameterInner::ExternalUuidArray(values))
    }

    /// 参数声明的类型 OID。
    #[must_use]
    #[inline]
    pub const fn oid(&self) -> Oid {
        match self.0 {
            ParameterInner::Null { oid, .. }
            | ParameterInner::Inline { oid, .. }
            | ParameterInner::Borrowed { oid, .. } => oid,
            ParameterInner::InlineInetV6(_) => Oid::INET,
            ParameterInner::InlineCidrV6(_) => Oid::CIDR,
            ParameterInner::JsonbSlice(_) => Oid::JSONB,
            ParameterInner::JsonpathSlice(_) => Oid::JSONPATH,
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonStream(_) => Oid::JSON,
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonbStream(_) => Oid::JSONB,
            ParameterInner::Int2Array(_) => Oid::INT2_ARRAY,
            ParameterInner::Int4Array(_) => Oid::INT4_ARRAY,
            ParameterInner::Int8Array(_) => Oid::INT8_ARRAY,
            ParameterInner::Float4Array(_) => Oid::FLOAT4_ARRAY,
            ParameterInner::Float8Array(_) => Oid::FLOAT8_ARRAY,
            ParameterInner::BoolArray(_) => Oid::BOOL_ARRAY,
            ParameterInner::TextArray(_) => Oid::TEXT_ARRAY,
            ParameterInner::UuidArray(_) | ParameterInner::PgUuidArray(_) => Oid::UUID_ARRAY,
            #[cfg(feature = "uuid")]
            ParameterInner::ExternalUuidArray(_) => Oid::UUID_ARRAY,
        }
    }

    /// 参数声明的线传输格式。
    #[must_use]
    #[inline]
    pub const fn format(&self) -> Format {
        match self.0 {
            ParameterInner::Null { format, .. } | ParameterInner::Borrowed { format, .. } => format,
            ParameterInner::Inline { .. }
            | ParameterInner::InlineInetV6(_)
            | ParameterInner::InlineCidrV6(_)
            | ParameterInner::JsonbSlice(_)
            | ParameterInner::JsonpathSlice(_)
            | ParameterInner::Int2Array(_)
            | ParameterInner::Int4Array(_)
            | ParameterInner::Int8Array(_)
            | ParameterInner::Float4Array(_)
            | ParameterInner::Float8Array(_)
            | ParameterInner::BoolArray(_)
            | ParameterInner::TextArray(_)
            | ParameterInner::UuidArray(_)
            | ParameterInner::PgUuidArray(_) => Format::Binary,
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonStream(_) | ParameterInner::JsonbStream(_) => Format::Binary,
            #[cfg(feature = "uuid")]
            ParameterInner::ExternalUuidArray(_) => Format::Binary,
        }
    }

    /// 参数是否为 SQL NULL。
    #[must_use]
    #[inline]
    pub const fn is_null(&self) -> bool {
        matches!(self.0, ParameterInner::Null { .. })
    }

    /// 当参数由连续切片支持（非动态合成 1D 数组/JSONB 前缀）时返回其 [`RawValue`]。
    #[must_use]
    #[inline]
    pub fn try_raw_value(&self) -> Option<RawValue<'_>> {
        match &self.0 {
            ParameterInner::Null { oid, format } => Some(RawValue {
                oid: *oid,
                format: *format,
                bytes: None,
            }),
            ParameterInner::Inline { oid, len, bytes } => Some(RawValue {
                oid: *oid,
                format: Format::Binary,
                bytes: Some(bytes.get(..len.as_usize())?),
            }),
            ParameterInner::InlineInetV6(bytes) => Some(RawValue {
                oid: Oid::INET,
                format: Format::Binary,
                bytes: Some(bytes.as_slice()),
            }),
            ParameterInner::InlineCidrV6(bytes) => Some(RawValue {
                oid: Oid::CIDR,
                format: Format::Binary,
                bytes: Some(bytes.as_slice()),
            }),
            ParameterInner::Borrowed { oid, format, bytes } => Some(RawValue {
                oid: *oid,
                format: *format,
                bytes: Some(*bytes),
            }),
            ParameterInner::JsonbSlice(_)
            | ParameterInner::JsonpathSlice(_)
            | ParameterInner::Int2Array(_)
            | ParameterInner::Int4Array(_)
            | ParameterInner::Int8Array(_)
            | ParameterInner::Float4Array(_)
            | ParameterInner::Float8Array(_)
            | ParameterInner::BoolArray(_)
            | ParameterInner::TextArray(_)
            | ParameterInner::UuidArray(_)
            | ParameterInner::PgUuidArray(_) => None,
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonStream(_) | ParameterInner::JsonbStream(_) => None,
            #[cfg(feature = "uuid")]
            ParameterInner::ExternalUuidArray(_) => None,
        }
    }

    /// 计算写入线协议 `Bind` 值载荷所需的精确字节数（`None` 表示 SQL NULL）。
    #[inline]
    pub(crate) fn encoded_len(&self) -> Result<Option<usize>, Error> {
        let fixed_array_len = |count: usize, elem_size: usize| -> Result<Option<usize>, Error> {
            if count == 0 {
                return Ok(Some(12)); // 维数、空值标志与元素 OID 各占 4 字节
            }
            let _ = i32::try_from(count)
                .map_err(|_| Error::Limit("array element count exceeds i32::MAX"))?;
            let per_elem = 4_usize
                .checked_add(elem_size)
                .ok_or_else(|| Error::Limit("array element length overflow"))?;
            let body = count
                .checked_mul(per_elem)
                .and_then(|n| n.checked_add(20))
                .ok_or_else(|| Error::Limit("array encoded length overflow"))?;
            Ok(Some(body))
        };

        match &self.0 {
            ParameterInner::Null { .. } => Ok(None),
            ParameterInner::Inline { len, .. } => Ok(Some(len.as_usize())),
            ParameterInner::InlineInetV6(_) | ParameterInner::InlineCidrV6(_) => Ok(Some(20)),
            ParameterInner::Borrowed { bytes, .. } => Ok(Some(bytes.len())),
            ParameterInner::JsonbSlice(slice) | ParameterInner::JsonpathSlice(slice) => slice
                .len()
                .checked_add(1)
                .map(Some)
                .ok_or_else(|| Error::Limit("jsonb/jsonpath parameter length overflow")),
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonStream(s) => s
                .count_bytes(usize::try_from(i32::MAX).unwrap_or(usize::MAX), false)
                .map(Some),
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonbStream(s) => s
                .count_bytes(usize::try_from(i32::MAX).unwrap_or(usize::MAX), true)
                .map(Some),
            ParameterInner::Int2Array(s) => fixed_array_len(s.len(), 2),
            ParameterInner::Int4Array(s) => fixed_array_len(s.len(), 4),
            ParameterInner::Int8Array(s) => fixed_array_len(s.len(), 8),
            ParameterInner::Float4Array(s) => fixed_array_len(s.len(), 4),
            ParameterInner::Float8Array(s) => fixed_array_len(s.len(), 8),
            ParameterInner::BoolArray(s) => fixed_array_len(s.len(), 1),
            ParameterInner::UuidArray(s) => fixed_array_len(s.len(), 16),
            ParameterInner::PgUuidArray(s) => fixed_array_len(s.len(), 16),
            #[cfg(feature = "uuid")]
            ParameterInner::ExternalUuidArray(s) => fixed_array_len(s.len(), 16),
            ParameterInner::TextArray(s) => {
                if s.is_empty() {
                    return Ok(Some(12));
                }
                let _ = i32::try_from(s.len())
                    .map_err(|_| Error::Limit("text array element count exceeds i32::MAX"))?;
                let mut total = 20_usize;
                for item in *s {
                    let _ = i32::try_from(item.len())
                        .map_err(|_| Error::Limit("text array element exceeds i32::MAX"))?;
                    total = total
                        .checked_add(4)
                        .and_then(|n| n.checked_add(item.len()))
                        .ok_or_else(|| Error::Limit("text array encoded length overflow"))?;
                }
                Ok(Some(total))
            }
        }
    }

    /// 单步同时完成内联二进制判别子校验、期望 OID 校验与定长载荷宽度校验，
    /// 供预备语句 96 字节双层预烘焙线模板快路径免除独立 `validate_parameters` 与二次枚举分派。
    #[inline(always)]
    pub(crate) const fn fast_fixed_inline(
        &self,
        expected_oid: Oid,
        expected_len: u8,
    ) -> Option<&[u8; 16]> {
        match &self.0 {
            ParameterInner::Inline { oid, len, bytes }
                if oid.0 == expected_oid.0 && len.as_u8() == expected_len =>
            {
                Some(bytes)
            }
            _ => None,
        }
    }

    /// 若为 16 字节内联二进制标量，返回 `(有效长度, 固定 16 字节数组引用)`，供编码器按定长块拷贝免除运行时 `memcpy@PLT`。
    #[inline]
    pub(crate) fn fast_inline_binary(&self) -> Option<(usize, &[u8; 16])> {
        match &self.0 {
            ParameterInner::Inline { len, bytes, .. } => Some((len.as_usize(), bytes)),
            _ => None,
        }
    }

    /// 零分支快速读取内联/借用/NULL 参数的底层切片与格式（复杂数组/JSONB 返回 `None`）。
    #[inline]
    pub(crate) fn fast_wire_slice(&self) -> Option<(Format, Option<&[u8]>)> {
        match &self.0 {
            ParameterInner::Null { format, .. } => Some((*format, None)),
            ParameterInner::Inline { len, bytes, .. } => {
                Some((Format::Binary, Some(bytes.get(..len.as_usize())?)))
            }
            ParameterInner::InlineInetV6(bytes) | ParameterInner::InlineCidrV6(bytes) => {
                Some((Format::Binary, Some(bytes.as_slice())))
            }
            ParameterInner::Borrowed { format, bytes, .. } => Some((*format, Some(*bytes))),
            _ => None,
        }
    }

    /// 若为前置单字节版本号 `0x01` 的二进制切片参数（`jsonb` / `jsonpath`），返回原始 UTF-8 字节。
    #[inline]
    pub(crate) fn fast_version1_slice(&self) -> Option<&[u8]> {
        match &self.0 {
            ParameterInner::JsonbSlice(bytes) | ParameterInner::JsonpathSlice(bytes) => {
                Some(*bytes)
            }
            _ => None,
        }
    }

    /// 直接把 4 字节长度前缀与载荷写入 `Bind` 目标缓冲（单遍回填长度，零中间堆分配，并返回参数载荷字节数）。
    #[inline]
    pub(crate) fn write_wire_value(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let _ =
            self.write_wire_value_bounded(out, usize::try_from(i32::MAX).unwrap_or(usize::MAX))?;
        Ok(())
    }

    #[inline]
    pub(crate) fn write_wire_value_bounded(
        &self,
        out: &mut Vec<u8>,
        max_payload_bytes: usize,
    ) -> Result<usize, Error> {
        if let Some((len, bytes16)) = self.fast_inline_binary() {
            if len > max_payload_bytes {
                return Err(Error::Limit("frontend request exceeds max_request_len"));
            }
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
                l0, l1, l2, l3, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14,
                b15,
            ];
            let wire_len = 4 + len;
            let base = out.len();
            if out.capacity().saturating_sub(base) >= 20 {
                out.extend_from_slice(&pkt);
                out.truncate(base + wire_len);
            } else if let Some(slice) = pkt.get(..wire_len) {
                out.try_reserve(wire_len).map_err(Error::Allocation)?;
                out.extend_from_slice(slice);
            }
            return Ok(len);
        }
        if let Some((_, maybe_bytes)) = self.fast_wire_slice() {
            let Some(bytes) = maybe_bytes else {
                out.try_reserve(4).map_err(Error::Allocation)?;
                out.extend_from_slice(&(-1_i32).to_be_bytes());
                return Ok(0);
            };
            let len_i32 = i32::try_from(bytes.len())
                .map_err(|_| Error::Limit("parameter value exceeds i32::MAX"))?;
            if bytes.len() > max_payload_bytes {
                return Err(Error::Limit("frontend request exceeds max_request_len"));
            }
            let wire_len = 4_usize
                .checked_add(bytes.len())
                .ok_or_else(|| Error::Limit("frontend message length overflow"))?;
            if bytes.len() <= 20 {
                // 内联标量与短切片在 24 字节栈槽合并 4 字节长度与载荷，容量充裕时整块定长拷贝免除 memcpy@PLT。
                let mut pkt = [0_u8; 24];
                if let Some((full, _)) = pkt.split_at_mut_checked(wire_len)
                    && let Some((hdr, body)) = full.split_at_mut_checked(4)
                {
                    hdr.copy_from_slice(&len_i32.to_be_bytes());
                    body.copy_from_slice(bytes);
                    let base = out.len();
                    if out.capacity().saturating_sub(base) >= 24 {
                        out.extend_from_slice(&pkt);
                        out.truncate(base + wire_len);
                    } else {
                        out.try_reserve(wire_len).map_err(Error::Allocation)?;
                        out.extend_from_slice(full);
                    }
                    return Ok(bytes.len());
                }
            }
            out.try_reserve(wire_len).map_err(Error::Allocation)?;
            out.extend_from_slice(&len_i32.to_be_bytes());
            out.extend_from_slice(bytes);
            return Ok(bytes.len());
        }
        if let Some(v1_bytes) = self.fast_version1_slice() {
            let payload_len = v1_bytes
                .len()
                .checked_add(1)
                .ok_or_else(|| Error::Limit("parameter value exceeds i32::MAX"))?;
            let wire_len_i32 = i32::try_from(payload_len)
                .map_err(|_| Error::Limit("parameter value exceeds i32::MAX"))?;
            if payload_len > max_payload_bytes {
                return Err(Error::Limit("frontend request exceeds max_request_len"));
            }
            let wire_total = payload_len
                .checked_add(4)
                .ok_or_else(|| Error::Limit("frontend message length overflow"))?;
            out.try_reserve(wire_total).map_err(Error::Allocation)?;
            let [l0, l1, l2, l3] = wire_len_i32.to_be_bytes();
            out.extend_from_slice(&[l0, l1, l2, l3, 1]);
            out.extend_from_slice(v1_bytes);
            return Ok(payload_len);
        }
        self.write_wire_value_dynamic(out, max_payload_bytes)
    }

    #[inline(never)]
    fn write_wire_value_dynamic(
        &self,
        out: &mut Vec<u8>,
        max_payload_bytes: usize,
    ) -> Result<usize, Error> {
        out.try_reserve(4).map_err(Error::Allocation)?;
        let len_pos = out.len();
        out.extend_from_slice(&[0_u8; 4]);
        let payload_start = out.len();
        if let Err(err) = self.write_payload_bytes_bounded(out, max_payload_bytes) {
            out.truncate(len_pos);
            return Err(err);
        }
        let payload_len = out.len().saturating_sub(payload_start);
        if payload_len > max_payload_bytes {
            out.truncate(len_pos);
            return Err(Error::Limit("frontend request exceeds max_request_len"));
        }
        let Ok(len_i32) = i32::try_from(payload_len) else {
            out.truncate(len_pos);
            return Err(Error::Limit("parameter value exceeds i32::MAX"));
        };
        if let Some(dst) = out.get_mut(len_pos..payload_start) {
            dst.copy_from_slice(&len_i32.to_be_bytes());
        }
        Ok(payload_len)
    }

    /// 仅写入参数载荷字节（不含外层 4 字节长度），供容器编码复用。
    #[inline]
    pub(crate) fn write_payload_bytes(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.write_payload_bytes_bounded(out, usize::try_from(i32::MAX).unwrap_or(usize::MAX))
    }

    #[inline]
    pub(crate) fn write_payload_bytes_bounded(
        &self,
        out: &mut Vec<u8>,
        max_payload_bytes: usize,
    ) -> Result<(), Error> {
        match &self.0 {
            ParameterInner::Null { .. } => Ok(()),
            ParameterInner::Inline { len, bytes, .. } => {
                if let Some(slice) = bytes.get(..len.as_usize()) {
                    out.try_reserve(slice.len()).map_err(Error::Allocation)?;
                    out.extend_from_slice(slice);
                }
                Ok(())
            }
            ParameterInner::InlineInetV6(bytes) | ParameterInner::InlineCidrV6(bytes) => {
                out.try_reserve(bytes.len()).map_err(Error::Allocation)?;
                out.extend_from_slice(bytes);
                Ok(())
            }
            ParameterInner::Borrowed { bytes, .. } => {
                out.try_reserve(bytes.len()).map_err(Error::Allocation)?;
                out.extend_from_slice(bytes);
                Ok(())
            }
            ParameterInner::JsonbSlice(slice) | ParameterInner::JsonpathSlice(slice) => {
                out.try_reserve(slice.len().saturating_add(1))
                    .map_err(Error::Allocation)?;
                out.push(1);
                out.extend_from_slice(slice);
                Ok(())
            }
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonStream(s) => s.stream_to_vec(out, max_payload_bytes, false),
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonbStream(s) => s.stream_to_vec(out, max_payload_bytes, true),
            _ => {
                if let Ok(Some(need)) = self.encoded_len() {
                    if need > max_payload_bytes {
                        return Err(Error::Limit("frontend request exceeds max_request_len"));
                    }
                    out.try_reserve(need).map_err(Error::Allocation)?;
                }
                self.write_1d_array_payload(out)
            }
        }
    }

    /// 1D 基础切片数组直写冷路径：独立栈帧避免污染标量热路径。
    #[inline(never)]
    fn write_1d_array_payload(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match &self.0 {
            ParameterInner::Int2Array(slice) => {
                write_1d_array_header(out, slice.len(), Oid::INT2)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut buf = [0_u8; 240];
                for chunk in slice.chunks(40) {
                    if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(6)) {
                        for (slot, &v) in dst.as_chunks_mut::<6>().0.iter_mut().zip(chunk) {
                            let [b0, b1] = v.to_be_bytes();
                            *slot = [0, 0, 0, 2, b0, b1];
                        }
                        out.extend_from_slice(dst);
                    }
                }
            }
            ParameterInner::Int4Array(slice) => {
                write_1d_array_header(out, slice.len(), Oid::INT4)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut buf = [0_u8; 256];
                for chunk in slice.chunks(32) {
                    if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(8)) {
                        for (slot, &v) in dst.as_chunks_mut::<8>().0.iter_mut().zip(chunk) {
                            let [b0, b1, b2, b3] = v.to_be_bytes();
                            *slot = [0, 0, 0, 4, b0, b1, b2, b3];
                        }
                        out.extend_from_slice(dst);
                    }
                }
            }
            ParameterInner::Int8Array(slice) => {
                write_1d_array_header(out, slice.len(), Oid::INT8)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut buf = [0_u8; 240];
                for chunk in slice.chunks(20) {
                    if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(12)) {
                        for (slot, &v) in dst.as_chunks_mut::<12>().0.iter_mut().zip(chunk) {
                            let [b0, b1, b2, b3, b4, b5, b6, b7] = v.to_be_bytes();
                            *slot = [0, 0, 0, 8, b0, b1, b2, b3, b4, b5, b6, b7];
                        }
                        out.extend_from_slice(dst);
                    }
                }
            }
            ParameterInner::Float4Array(slice) => {
                write_1d_array_header(out, slice.len(), Oid::FLOAT4)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut buf = [0_u8; 256];
                for chunk in slice.chunks(32) {
                    if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(8)) {
                        for (slot, &v) in dst.as_chunks_mut::<8>().0.iter_mut().zip(chunk) {
                            let [b0, b1, b2, b3] = v.to_be_bytes();
                            *slot = [0, 0, 0, 4, b0, b1, b2, b3];
                        }
                        out.extend_from_slice(dst);
                    }
                }
            }
            ParameterInner::Float8Array(slice) => {
                write_1d_array_header(out, slice.len(), Oid::FLOAT8)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut buf = [0_u8; 240];
                for chunk in slice.chunks(20) {
                    if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(12)) {
                        for (slot, &v) in dst.as_chunks_mut::<12>().0.iter_mut().zip(chunk) {
                            let [b0, b1, b2, b3, b4, b5, b6, b7] = v.to_be_bytes();
                            *slot = [0, 0, 0, 8, b0, b1, b2, b3, b4, b5, b6, b7];
                        }
                        out.extend_from_slice(dst);
                    }
                }
            }
            ParameterInner::BoolArray(slice) => {
                write_1d_array_header(out, slice.len(), Oid::BOOL)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut buf = [0_u8; 250];
                for chunk in slice.chunks(50) {
                    if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(5)) {
                        for (slot, &v) in dst.as_chunks_mut::<5>().0.iter_mut().zip(chunk) {
                            *slot = [0, 0, 0, 1, u8::from(v)];
                        }
                        out.extend_from_slice(dst);
                    }
                }
            }
            ParameterInner::UuidArray(slice) => {
                write_uuid_1d_array(out, slice, |v| *v)?;
            }
            ParameterInner::PgUuidArray(slice) => {
                write_uuid_1d_array(out, slice, |v| v.0)?;
            }
            #[cfg(feature = "uuid")]
            ParameterInner::ExternalUuidArray(slice) => {
                write_uuid_1d_array(out, slice, |v| *v.as_bytes())?;
            }
            ParameterInner::TextArray(slice) => {
                write_1d_array_header(out, slice.len(), Oid::TEXT)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut stage = [0_u8; 256];
                let mut staged = 0_usize;
                for s in *slice {
                    let bytes = s.as_bytes();
                    let item_len = i32::try_from(bytes.len())
                        .map_err(|_| Error::Limit("text array element exceeds i32::MAX"))?;
                    let item_wire = bytes.len().saturating_add(4);
                    if item_wire <= stage.len() {
                        if staged.saturating_add(item_wire) > stage.len() {
                            if let Some(filled) = stage.get(..staged) {
                                out.extend_from_slice(filled);
                            }
                            staged = 0;
                        }
                        let end = staged.saturating_add(item_wire);
                        if let Some(dst) = stage.get_mut(staged..end)
                            && let Some((hdr, body)) = dst.split_at_mut_checked(4)
                        {
                            hdr.copy_from_slice(&item_len.to_be_bytes());
                            body.copy_from_slice(bytes);
                            staged = end;
                        }
                    } else {
                        if staged > 0 {
                            if let Some(filled) = stage.get(..staged) {
                                out.extend_from_slice(filled);
                            }
                            staged = 0;
                        }
                        out.extend_from_slice(&item_len.to_be_bytes());
                        out.extend_from_slice(bytes);
                    }
                }
                if staged > 0
                    && let Some(filled) = stage.get(..staged)
                {
                    out.extend_from_slice(filled);
                }
            }
            ParameterInner::Null { .. }
            | ParameterInner::Inline { .. }
            | ParameterInner::InlineInetV6(_)
            | ParameterInner::InlineCidrV6(_)
            | ParameterInner::Borrowed { .. }
            | ParameterInner::JsonbSlice(_)
            | ParameterInner::JsonpathSlice(_) => {}
            #[cfg(feature = "serde_json")]
            ParameterInner::JsonStream(_) | ParameterInner::JsonbStream(_) => {}
        }
        Ok(())
    }
}

#[inline]
fn write_uuid_1d_array<T>(
    out: &mut Vec<u8>,
    slice: &[T],
    to_bytes: impl Fn(&T) -> [u8; 16],
) -> Result<(), Error> {
    write_1d_array_header(out, slice.len(), Oid::UUID)?;
    if slice.is_empty() {
        return Ok(());
    }
    let mut buf = [0_u8; 240];
    for chunk in slice.chunks(12) {
        if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(20)) {
            for (slot, item) in dst.as_chunks_mut::<20>().0.iter_mut().zip(chunk) {
                let [
                    v0,
                    v1,
                    v2,
                    v3,
                    v4,
                    v5,
                    v6,
                    v7,
                    v8,
                    v9,
                    v10,
                    v11,
                    v12,
                    v13,
                    v14,
                    v15,
                ] = to_bytes(item);
                *slot = [
                    0, 0, 0, 16, v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14,
                    v15,
                ];
            }
            out.extend_from_slice(dst);
        }
    }
    Ok(())
}

#[inline]
fn write_1d_array_header(out: &mut Vec<u8>, count: usize, elem_oid: Oid) -> Result<(), Error> {
    let [o0, o1, o2, o3] = elem_oid.0.to_be_bytes();
    if count == 0 {
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, o0, o1, o2, o3]);
        return Ok(());
    }
    let dim =
        i32::try_from(count).map_err(|_| Error::Limit("array element count exceeds i32::MAX"))?;
    let [d0, d1, d2, d3] = dim.to_be_bytes();
    out.extend_from_slice(&[
        0, 0, 0, 1, 0, 0, 0, 0, o0, o1, o2, o3, d0, d1, d2, d3, 0, 0, 0, 1,
    ]);
    Ok(())
}

#[inline]
pub(crate) fn add_length(a: usize, b: usize) -> Result<usize, CodecError> {
    a.checked_add(b)
        .ok_or_else(|| CodecError::Limit("encoded value length overflow"))
}

#[inline]
pub(crate) fn check_storage_length(len: usize, max_bytes: usize) -> Result<(), CodecError> {
    if len > max_bytes || i32::try_from(len).is_err() {
        return Err(CodecError::Limit("encoded value exceeds max_bytes"));
    }
    Ok(())
}

pub(crate) fn value_storage(len: usize, max_bytes: usize) -> Result<Vec<u8>, CodecError> {
    check_storage_length(len, max_bytes)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| CodecError::Allocation)?;
    if buf.capacity() > max_bytes {
        return Err(CodecError::Limit(
            "allocated buffer capacity exceeds max_bytes",
        ));
    }
    Ok(buf)
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "单元测试允许使用 unwrap 校验 1D 数组与内联参数编码"
)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use super::*;

    #[test]
    fn stack_chunked_1d_arrays_and_inline_ipv6_network_roundtrip() {
        // 1. 超过单次栈分块阈值（>40 项）的 7 类固定宽度 1D 数组零中间分配编码往返。
        let int2_vals: Vec<i16> = (0_i16..45).map(|i| i * 3 - 50).collect();
        let mut buf = Vec::new();
        Parameter::int2_array(&int2_vals)
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::INT2,
            RawValue {
                oid: Oid::INT2_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_i2: Vec<i16> = av.values().map(|r| i16::decode(r).unwrap()).collect();
        assert_eq!(dec_i2, int2_vals);

        let int4_vals: Vec<i32> = (0_i32..45).map(|i| i * 1000 - 20_000).collect();
        buf.clear();
        Parameter::int4_array(&int4_vals)
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::INT4,
            RawValue {
                oid: Oid::INT4_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_i4: Vec<i32> = av.values().map(|r| i32::decode(r).unwrap()).collect();
        assert_eq!(dec_i4, int4_vals);

        let int8_vals: Vec<i64> = (0_i64..45).map(|i| i * 1_000_000 - 9_999_999).collect();
        buf.clear();
        Parameter::int8_array(&int8_vals)
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::INT8,
            RawValue {
                oid: Oid::INT8_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_i8: Vec<i64> = av.values().map(|r| i64::decode(r).unwrap()).collect();
        assert_eq!(dec_i8, int8_vals);

        let f4_vals: Vec<f32> = (0_u16..45).map(|i| f32::from(i) * 0.5).collect();
        buf.clear();
        Parameter::float4_array(&f4_vals)
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::FLOAT4,
            RawValue {
                oid: Oid::FLOAT4_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_f4: Vec<f32> = av.values().map(|r| f32::decode(r).unwrap()).collect();
        assert_eq!(dec_f4, f4_vals);

        let f8_vals: Vec<f64> = (0_u16..45).map(|i| f64::from(i) * 0.25).collect();
        buf.clear();
        Parameter::float8_array(&f8_vals)
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::FLOAT8,
            RawValue {
                oid: Oid::FLOAT8_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_f8: Vec<f64> = av.values().map(|r| f64::decode(r).unwrap()).collect();
        assert_eq!(dec_f8, f8_vals);

        let bool_vals: Vec<bool> = (0_usize..60).map(|i| (i & 1) == 0).collect();
        buf.clear();
        Parameter::bool_array(&bool_vals)
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::BOOL,
            RawValue {
                oid: Oid::BOOL_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_bool: Vec<bool> = av.values().map(|r| bool::decode(r).unwrap()).collect();
        assert_eq!(dec_bool, bool_vals);

        let uuid_vals: Vec<[u8; 16]> = (0_u8..25).map(|i| [i; 16]).collect();
        buf.clear();
        Parameter::from(uuid_vals.as_slice())
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::UUID,
            RawValue {
                oid: Oid::UUID_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_uuid: Vec<[u8; 16]> = av.values().map(|r| Uuid::decode(r).unwrap().0).collect();
        assert_eq!(dec_uuid, uuid_vals);

        let pg_uuid_vals: Vec<Uuid> = (0_u8..25).map(|i| Uuid([i ^ 0x5a; 16])).collect();
        buf.clear();
        Parameter::from(pg_uuid_vals.as_slice())
            .write_payload_bytes(&mut buf)
            .unwrap();
        let av = ArrayView::parse(
            ArrayLayout::UUID,
            RawValue {
                oid: Oid::UUID_ARRAY,
                format: Format::Binary,
                bytes: Some(&buf),
            },
        )
        .unwrap();
        let dec_pg_uuid: Vec<Uuid> = av.values().map(|r| Uuid::decode(r).unwrap()).collect();
        assert_eq!(dec_pg_uuid, pg_uuid_vals);
        assert_eq!(Parameter::from(None::<&[Uuid]>).oid(), Oid::UUID_ARRAY);
        assert_eq!(Parameter::from(None::<&[i32]>).oid(), Oid::INT4_ARRAY);
        assert_eq!(Parameter::from(None::<&[&str]>).oid(), Oid::TEXT_ARRAY);

        // 2. IPv6 Network 内联 20 字节编码往返。
        let net6 = Network::new(
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4)),
            64,
            false,
        )
        .unwrap();
        buf.clear();
        let p = Parameter::from(net6);
        assert_eq!(p.encoded_len().unwrap(), Some(20));
        p.write_payload_bytes(&mut buf).unwrap();
        let dec_net6 = Network::decode(RawValue {
            oid: Oid::INET,
            format: Format::Binary,
            bytes: Some(&buf),
        })
        .unwrap();
        assert_eq!(dec_net6, net6);
    }

    #[test]
    fn codec_validation_symmetry_and_fast_paths() {
        use std::collections::HashSet;
        use std::ops::Bound;

        // 1. 6 个日期时间类型编译期常量校验与三分支 PgTimestampTz 对称转换。
        const VALID_DATE: Result<PgDate, CodecError> = PgDate::finite(0).validate();
        const VALID_TIME: Result<PgTime, CodecError> = PgTime(3_600_000_000).validate();
        const VALID_TIMETZ: Result<PgTimeTz, CodecError> = PgTimeTz {
            micros: 0,
            zone_offset_secs: 0,
        }
        .validate();
        const VALID_TS: Result<PgTimestamp, CodecError> = PgTimestamp::finite(0).validate();
        const VALID_TSTZ: Result<PgTimestampTz, CodecError> = PgTimestampTz::finite(0).validate();
        const VALID_INTERVAL: Result<PgInterval, CodecError> =
            PgInterval::finite(1, 2, 3).validate();
        assert!(VALID_DATE.is_ok());
        assert!(VALID_TIME.is_ok());
        assert!(VALID_TIMETZ.is_ok());
        assert!(VALID_TS.is_ok());
        assert!(VALID_TSTZ.is_ok());
        assert!(VALID_INTERVAL.is_ok());
        assert_eq!(
            PgTimestamp::from(PgTimestampTz::NegativeInfinity),
            PgTimestamp::NegativeInfinity
        );
        assert_eq!(
            PgTimestampTz::from(PgTimestamp::PositiveInfinity),
            PgTimestampTz::PositiveInfinity
        );

        // 2. Numeric 特殊值严格校验 weight == 0 且 dscale == 0，以及 ScaledNumeric::view() O(1) 无错。
        for sign in [
            NumericSign::NaN,
            NumericSign::PositiveInfinity,
            NumericSign::NegativeInfinity,
        ] {
            assert!(encode_numeric(sign, 1, 0, &[], 64).is_err());
            assert!(encode_numeric(sign, 0, 2, &[], 64).is_err());
            let ok = encode_numeric(sign, 0, 0, &[], 64).unwrap();
            assert_eq!(NumericView::decode(ok.raw_value()).unwrap().sign(), sign);
        }
        let bad_nan = [0, 0, 0, 1, 0xc0, 0x00, 0, 0];
        assert!(
            NumericView::decode(RawValue {
                oid: Oid::NUMERIC,
                format: Format::Binary,
                bytes: Some(&bad_nan),
            })
            .is_err()
        );
        let scaled = encode_scaled_numeric(-123_450, 3, 64).unwrap();
        assert_eq!(size_of::<ScaledNumeric>(), 32);
        assert!(format!("{scaled:?}").starts_with("ScaledNumeric"));
        let view = scaled.view();
        assert_eq!(view.to_scaled_i128(3).unwrap(), -123_450);
        assert_eq!(scaled.to_string(), "-123.450");
        let reencoded = view.to_encoded(64).unwrap();
        assert_eq!(NumericView::decode(reencoded.raw_value()).unwrap(), view);
        let mut set = HashSet::new();
        assert!(set.insert(view));
        assert!(!set.insert(scaled.view()));

        // 3. EncodedValue 可失败克隆、字节提取与 Hash。
        let enc = encode_numeric_str("42.5", 64).unwrap();
        let cloned = enc.try_clone().unwrap();
        assert_eq!(enc, cloned);
        assert_eq!(cloned.try_into_bytes().unwrap(), enc.into_bytes());

        // 4. u32 支持 OID / XID / CID，而 Oid 仅接受 OID。
        for oid in [Oid::OID, Oid::XID, Oid::CID] {
            assert!(u32::accepts(oid, Format::Binary));
            let val = u32::decode(RawValue {
                oid,
                format: Format::Binary,
                bytes: Some(&7_u32.to_be_bytes()),
            })
            .unwrap();
            assert_eq!(val, 7);
        }
        assert!(
            Oid::decode(RawValue {
                oid: Oid::XID,
                format: Format::Binary,
                bytes: Some(&7_u32.to_be_bytes()),
            })
            .is_err()
        );

        // 5. bytea 文本解码单遍 UTF-8 核验（含 \x 非法 UTF-8 优先返回 InvalidUtf8）。
        assert!(matches!(
            Vec::<u8>::decode(RawValue {
                oid: Oid::BYTEA,
                format: Format::Text,
                bytes: Some(b"\\x\xff\xff"),
            }),
            Err(CodecError::InvalidUtf8)
        ));
        assert_eq!(
            Vec::<u8>::decode(RawValue {
                oid: Oid::BYTEA,
                format: Format::Text,
                bytes: Some("a\\\\\\102中".as_bytes()),
            })
            .unwrap(),
            b"a\\B\xe4\xb8\xad".to_vec()
        );

        // 6. 容器编码快路径、&View IntoIterator 与迭代器 nth。
        let comp_layout = CompositeLayout {
            oid: Oid(90_001),
            field_oids: &[Oid::INT4, Oid::JSONB, Oid::TEXT],
        };
        let comp_enc = encode_composite(
            comp_layout,
            &[
                Parameter::from(11_i32),
                JsonText("{\"k\":1}").as_jsonb_parameter(),
                Parameter::text("ok"),
            ],
            128,
        )
        .unwrap();
        let comp_view = CompositeView::parse(comp_layout, comp_enc.raw_value()).unwrap();
        assert_eq!(
            IntoIterator::into_iter(&comp_view)
                .nth(2)
                .unwrap()
                .decode::<&str>()
                .unwrap(),
            "ok"
        );

        let mr_enc = encode_multirange(
            MultiRangeLayout::INT4MULTIRANGE,
            &[
                RangeValue::Bounded {
                    lower: Bound::Included(Parameter::from(1_i32)),
                    upper: Bound::Excluded(Parameter::from(5_i32)),
                },
                RangeValue::Bounded {
                    lower: Bound::Included(Parameter::from(10_i32)),
                    upper: Bound::Included(Parameter::from(20_i32)),
                },
            ],
            128,
        )
        .unwrap();
        let mr_view =
            MultiRangeView::parse(MultiRangeLayout::INT4MULTIRANGE, mr_enc.raw_value()).unwrap();
        assert!(IntoIterator::into_iter(&mr_view).nth(1).is_some());

        #[cfg(feature = "serde_json")]
        {
            assert!(matches!(encode_jsonb(&1_i32, 1), Err(CodecError::Limit(_))));
            let jb = Jsonb(42_i32).encode(16).unwrap();
            assert_eq!(Jsonb::<i32>::decode(jb.raw_value()).unwrap().0, 42);
            let j = Json(42_i32).encode(16).unwrap();
            assert_eq!(Json::<i32>::decode(j.raw_value()).unwrap().0, 42);
        }
    }
}
