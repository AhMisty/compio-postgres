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
    ArrayDimension, ArrayLayout, ArrayValues, ArrayView, CompositeFields, CompositeLayout,
    CompositeView, MultiRangeLayout, MultiRangeValues, MultiRangeView, RangeLayout, RangeValue,
    RangeView, RecordFields, RecordView, encode_array, encode_composite, encode_multirange,
    encode_range,
};
#[cfg(feature = "serde_json")]
pub use json::{Json, Jsonb, encode_json, encode_jsonb};
pub use json::{JsonPath, JsonText};
pub use numeric::{
    NumericSign, NumericView, ScaledNumeric, encode_numeric, encode_numeric_str,
    encode_scaled_numeric,
};
#[cfg(feature = "postgres-types")]
pub use postgres_types::{decode_postgres, encode_postgres};
pub use scalar::{
    BinaryTsQuery, BitString, MacAddress, MacAddress8, Network, Oid8, PgLsn, PgMoney, RegClass,
    RegCollation, RegConfig, RegDatabase, RegDictionary, RegNamespace, RegOper, RegOperator,
    RegProc, RegProcedure, RegRole, RegType, Tid, TsLexeme, TsQuery, TsVector, TsVectorIter, Uuid,
    Xid8, encode_bits,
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
    /// 离线查找内置 `postgres_types::Type` 元数据（含 PG 19 新增的 `oid8` 与 `regdatabase`）。
    #[cfg(feature = "postgres-types")]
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
#[derive(Clone, Copy, PartialEq, Eq)]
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
pub(crate) fn err_unexpected_null() -> CodecError {
    CodecError::UnexpectedNull
}

#[cold]
#[inline(never)]
pub(crate) fn err_invalid_utf8() -> CodecError {
    CodecError::InvalidUtf8
}

#[cold]
#[inline(never)]
pub(crate) fn err_invalid(msg: &'static str) -> CodecError {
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
        if !accepted.contains(&self.oid) || (binary_only && self.format != Format::Binary) {
            return Err(err_wrong_type(self.oid, self.format));
        }
        self.bytes.ok_or_else(err_unexpected_null)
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

#[derive(Clone)]
enum EncodedBytes {
    Null,
    Vec(Vec<u8>),
    #[cfg(feature = "postgres-types")]
    Bytes(bytes::Bytes),
}

impl EncodedBytes {
    #[inline]
    fn as_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Null => None,
            Self::Vec(v) => Some(v.as_slice()),
            #[cfg(feature = "postgres-types")]
            Self::Bytes(b) => Some(b.as_ref()),
        }
    }

    #[inline]
    fn into_vec(self) -> Option<Vec<u8>> {
        match self {
            Self::Null => None,
            Self::Vec(v) => Some(v),
            #[cfg(feature = "postgres-types")]
            // 唯一持有时由 bytes vtable 直接复原底层 Vec，实现零拷贝转移。
            Self::Bytes(b) => Some(Vec::from(b)),
        }
    }
}

/// 有界自有编码值，用于 `numeric`、位串、容器、JSON 序列化及 `postgres-types` 桥接结果。
#[derive(Clone)]
pub struct EncodedValue {
    oid: Oid,
    format: Format,
    bytes: EncodedBytes,
}

impl PartialEq for EncodedValue {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.oid == other.oid && self.format == other.format && self.as_bytes() == other.as_bytes()
    }
}

impl Eq for EncodedValue {}

impl fmt::Debug for EncodedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedValue")
            .field("oid", &self.oid)
            .field("format", &self.format)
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
        let storage = match bytes {
            Some(buf) => {
                check_storage_length(buf.len(), max_bytes)?;
                check_storage_length(buf.capacity(), max_bytes)?;
                EncodedBytes::Vec(buf)
            }
            None => EncodedBytes::Null,
        };
        Ok(Self {
            oid,
            format,
            bytes: storage,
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
        Ok(Self {
            oid,
            format,
            bytes: EncodedBytes::Bytes(bytes),
        })
    }

    /// 构造指定 OID 的有界 NULL 编码值。
    #[must_use]
    pub const fn null(oid: Oid, format: Format) -> Self {
        Self {
            oid,
            format,
            bytes: EncodedBytes::Null,
        }
    }

    /// 类型 OID。
    #[must_use]
    #[inline]
    pub const fn oid(&self) -> Oid {
        self.oid
    }

    /// 传输格式。
    #[must_use]
    #[inline]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// 借用编码字节切片（`None` 表示 SQL NULL）。
    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        self.bytes.as_slice()
    }

    /// 取出内部所有权字节向量。
    #[must_use]
    #[inline]
    pub fn into_bytes(self) -> Option<Vec<u8>> {
        self.bytes.into_vec()
    }

    /// 借用为 [`RawValue`]。
    #[must_use]
    #[inline]
    pub fn raw_value(&self) -> RawValue<'_> {
        RawValue {
            oid: self.oid,
            format: self.format,
            bytes: self.as_bytes(),
        }
    }

    /// 借用为 `Bind` 绑定 [`Parameter`]。
    #[must_use]
    #[inline]
    pub fn parameter(&self) -> Parameter<'_> {
        match self.as_bytes() {
            Some(bytes) => Parameter::from_raw_parts(self.oid, self.format, Some(bytes)),
            None => Parameter::null_with_format(self.oid, self.format),
        }
    }
}

impl<'a> From<&'a EncodedValue> for Parameter<'a> {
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

/// `Bind` 绑定参数（24 字节紧凑布局）：小标量内联保存，字节串与 1D 基础切片零拷贝直写线协议缓冲。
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
    /// 零中间分配 1D 数组直写切片。
    Int2Array(&'a [i16]),
    Int4Array(&'a [i32]),
    Int8Array(&'a [i64]),
    Float4Array(&'a [f32]),
    Float8Array(&'a [f64]),
    BoolArray(&'a [bool]),
    TextArray(&'a [&'a str]),
    UuidArray(&'a [[u8; 16]]),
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

    /// 构造 `jsonpath` 文本参数（`Oid::JSONPATH`）。
    #[must_use]
    #[inline]
    pub const fn jsonpath(value: &'a str) -> Self {
        Self::text_raw(Oid::JSONPATH, value)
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
            ParameterInner::Int2Array(_) => Oid::INT2_ARRAY,
            ParameterInner::Int4Array(_) => Oid::INT4_ARRAY,
            ParameterInner::Int8Array(_) => Oid::INT8_ARRAY,
            ParameterInner::Float4Array(_) => Oid::FLOAT4_ARRAY,
            ParameterInner::Float8Array(_) => Oid::FLOAT8_ARRAY,
            ParameterInner::BoolArray(_) => Oid::BOOL_ARRAY,
            ParameterInner::TextArray(_) => Oid::TEXT_ARRAY,
            ParameterInner::UuidArray(_) => Oid::UUID_ARRAY,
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
            | ParameterInner::Int2Array(_)
            | ParameterInner::Int4Array(_)
            | ParameterInner::Int8Array(_)
            | ParameterInner::Float4Array(_)
            | ParameterInner::Float8Array(_)
            | ParameterInner::BoolArray(_)
            | ParameterInner::TextArray(_)
            | ParameterInner::UuidArray(_) => Format::Binary,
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
            | ParameterInner::Int2Array(_)
            | ParameterInner::Int4Array(_)
            | ParameterInner::Int8Array(_)
            | ParameterInner::Float4Array(_)
            | ParameterInner::Float8Array(_)
            | ParameterInner::BoolArray(_)
            | ParameterInner::TextArray(_)
            | ParameterInner::UuidArray(_) => None,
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
            ParameterInner::JsonbSlice(slice) => slice
                .len()
                .checked_add(1)
                .map(Some)
                .ok_or_else(|| Error::Limit("jsonb parameter length overflow")),
            ParameterInner::Int2Array(s) => fixed_array_len(s.len(), 2),
            ParameterInner::Int4Array(s) => fixed_array_len(s.len(), 4),
            ParameterInner::Int8Array(s) => fixed_array_len(s.len(), 8),
            ParameterInner::Float4Array(s) => fixed_array_len(s.len(), 4),
            ParameterInner::Float8Array(s) => fixed_array_len(s.len(), 8),
            ParameterInner::BoolArray(s) => fixed_array_len(s.len(), 1),
            ParameterInner::UuidArray(s) => fixed_array_len(s.len(), 16),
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

    /// 若为借用 `jsonb` 切片参数则返回原始 UTF-8 JSON 字节（写出时前置版本号 `0x01`）。
    #[inline]
    pub(crate) fn fast_jsonb_slice(&self) -> Option<&[u8]> {
        match &self.0 {
            ParameterInner::JsonbSlice(bytes) => Some(*bytes),
            _ => None,
        }
    }

    /// 直接把 4 字节长度前缀与载荷写入 `Bind` 目标缓冲（单遍回填长度，零中间堆分配）。
    #[inline]
    pub(crate) fn write_wire_value(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if let Some((_, maybe_bytes)) = self.fast_wire_slice() {
            let Some(bytes) = maybe_bytes else {
                out.extend_from_slice(&(-1_i32).to_be_bytes());
                return Ok(());
            };
            let len_i32 = i32::try_from(bytes.len())
                .map_err(|_| Error::Limit("parameter value exceeds i32::MAX"))?;
            if bytes.len() <= 20 {
                // 内联标量与短切片在 24 字节栈槽合并 4 字节长度与载荷，单次落盘消除二次容量检查。
                let mut pkt = [0_u8; 24];
                if let Some((full, _)) = pkt.split_at_mut_checked(4 + bytes.len())
                    && let Some((hdr, body)) = full.split_at_mut_checked(4)
                {
                    hdr.copy_from_slice(&len_i32.to_be_bytes());
                    body.copy_from_slice(bytes);
                    out.extend_from_slice(full);
                    return Ok(());
                }
            }
            out.extend_from_slice(&len_i32.to_be_bytes());
            out.extend_from_slice(bytes);
            return Ok(());
        }
        if let Some(jsonb_bytes) = self.fast_jsonb_slice() {
            let wire_len = jsonb_bytes
                .len()
                .checked_add(1)
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| Error::Limit("parameter value exceeds i32::MAX"))?;
            let [l0, l1, l2, l3] = wire_len.to_be_bytes();
            out.extend_from_slice(&[l0, l1, l2, l3, 1]);
            out.extend_from_slice(jsonb_bytes);
            return Ok(());
        }
        self.write_wire_value_dynamic(out)
    }

    #[inline(never)]
    fn write_wire_value_dynamic(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let len_pos = out.len();
        out.extend_from_slice(&[0_u8; 4]);
        let payload_start = out.len();
        if let Err(err) = self.write_payload_bytes(out) {
            out.truncate(len_pos);
            return Err(err);
        }
        let payload_len = out.len().saturating_sub(payload_start);
        let Ok(len_i32) = i32::try_from(payload_len) else {
            out.truncate(len_pos);
            return Err(Error::Limit("parameter value exceeds i32::MAX"));
        };
        if let Some(dst) = out.get_mut(len_pos..payload_start) {
            dst.copy_from_slice(&len_i32.to_be_bytes());
        }
        Ok(())
    }

    /// 仅写入参数载荷字节（不含外层 4 字节长度），供容器编码复用。
    #[inline]
    pub(crate) fn write_payload_bytes(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match &self.0 {
            ParameterInner::Null { .. } => Ok(()),
            ParameterInner::Inline { len, bytes, .. } => {
                if let Some(slice) = bytes.get(..len.as_usize()) {
                    out.extend_from_slice(slice);
                }
                Ok(())
            }
            ParameterInner::InlineInetV6(bytes) | ParameterInner::InlineCidrV6(bytes) => {
                out.extend_from_slice(bytes);
                Ok(())
            }
            ParameterInner::Borrowed { bytes, .. } => {
                out.extend_from_slice(bytes);
                Ok(())
            }
            ParameterInner::JsonbSlice(slice) => {
                out.push(1);
                out.extend_from_slice(slice);
                Ok(())
            }
            _ => self.write_1d_array_payload(out),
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
                write_1d_array_header(out, slice.len(), Oid::UUID)?;
                if slice.is_empty() {
                    return Ok(());
                }
                let mut buf = [0_u8; 240];
                for chunk in slice.chunks(12) {
                    if let Some(dst) = buf.get_mut(..chunk.len().saturating_mul(20)) {
                        for (slot, v) in dst.as_chunks_mut::<20>().0.iter_mut().zip(chunk) {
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
                            ] = *v;
                            *slot = [
                                0, 0, 0, 16, v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12,
                                v13, v14, v15,
                            ];
                        }
                        out.extend_from_slice(dst);
                    }
                }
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
            | ParameterInner::JsonbSlice(_) => {}
        }
        Ok(())
    }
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

pub(crate) fn add_length(a: usize, b: usize) -> Result<usize, CodecError> {
    a.checked_add(b)
        .ok_or_else(|| CodecError::Limit("encoded value length overflow"))
}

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
        Parameter::uuid_array(&uuid_vals)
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
}
