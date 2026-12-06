//! PostgreSQL 19 标量、网络、目录 `reg*` 与全文检索（`tsvector`/`tsquery`）编解码器。

use std::{
    ffi::CStr,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

#[cfg(feature = "uuid")]
use super::value_storage;
use super::{
    CodecError, Decode, EncodedValue, Format, Oid, Parameter, RawValue, TypedParameter, add_length,
    err_invalid,
};

/// 8 字节对象标识（PostgreSQL 19 新增 `oid8`，OID 6437）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid8(pub u64);

/// 64 位事务标识（`xid8`，OID 5069）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Xid8(pub u64);

/// PostgreSQL 金额类型（`money`，按当前 `lc_monetary` 小数位存储的 64 位整数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgMoney(pub i64);

/// PostgreSQL WAL 日志序列号（`pg_lsn`，OID 3220）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgLsn(pub u64);

impl fmt::Display for PgLsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:X}/{:08X}", self.0 >> 32, self.0 & 0xffff_ffff)
    }
}

fn parse_hex_u32_strict(bytes: &[u8], err: &'static str) -> Result<u32, CodecError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(CodecError::Invalid(err));
    }
    let mut acc = 0_u32;
    for &b in bytes {
        let nibble = hex_nibble(b).ok_or_else(|| CodecError::Invalid(err))?;
        acc = (acc << 4) | u32::from(nibble);
    }
    Ok(acc)
}

fn parse_pg_lsn_bytes(bytes: &[u8]) -> Result<PgLsn, CodecError> {
    let slash = bytes
        .iter()
        .position(|&b| b == b'/')
        .ok_or_else(|| CodecError::Invalid("invalid pg_lsn text format"))?;
    let hi_bytes = bytes
        .get(..slash)
        .ok_or_else(|| CodecError::Invalid("invalid pg_lsn text format"))?;
    let lo_bytes = bytes
        .get(slash.saturating_add(1)..)
        .ok_or_else(|| CodecError::Invalid("invalid pg_lsn text format"))?;
    let hi = parse_hex_u32_strict(hi_bytes, "invalid pg_lsn high part")?;
    let lo = parse_hex_u32_strict(lo_bytes, "invalid pg_lsn low part")?;
    Ok(PgLsn((u64::from(hi) << 32) | u64::from(lo)))
}

impl FromStr for PgLsn {
    type Err = CodecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_pg_lsn_bytes(s.as_bytes())
    }
}

/// PostgreSQL 元组物理地址（`tid`，4 字节块号 + 2 字节行内偏移）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid {
    /// 页块号。
    pub block: u32,
    /// 页内偏移编号（从 1 开始）。
    pub offset: u16,
}

/// 16 字节原始 UUID（不依赖外部 `uuid` 特性即可编解码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid(pub [u8; 16]);

#[inline]
const fn hex_lower(nibble: u8) -> u8 {
    let n = nibble & 0x0F;
    if n < 10 { b'0' + n } else { b'a' + (n - 10) }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
        ] = self.0;
        let buf = [
            hex_lower(b0 >> 4),
            hex_lower(b0),
            hex_lower(b1 >> 4),
            hex_lower(b1),
            hex_lower(b2 >> 4),
            hex_lower(b2),
            hex_lower(b3 >> 4),
            hex_lower(b3),
            b'-',
            hex_lower(b4 >> 4),
            hex_lower(b4),
            hex_lower(b5 >> 4),
            hex_lower(b5),
            b'-',
            hex_lower(b6 >> 4),
            hex_lower(b6),
            hex_lower(b7 >> 4),
            hex_lower(b7),
            b'-',
            hex_lower(b8 >> 4),
            hex_lower(b8),
            hex_lower(b9 >> 4),
            hex_lower(b9),
            b'-',
            hex_lower(b10 >> 4),
            hex_lower(b10),
            hex_lower(b11 >> 4),
            hex_lower(b11),
            hex_lower(b12 >> 4),
            hex_lower(b12),
            hex_lower(b13 >> 4),
            hex_lower(b13),
            hex_lower(b14 >> 4),
            hex_lower(b14),
            hex_lower(b15 >> 4),
            hex_lower(b15),
        ];
        if let Ok(text) = std::str::from_utf8(&buf) {
            f.write_str(text)
        } else {
            Ok(())
        }
    }
}

/// 256 字节无分支十六进制查找表（`'0'..='9'` 映射 `0..=9`，`'A'..='F'` 与 `'a'..='f'` 映射 `10..=15`，其余记为 `0xFF`，供 UUID 与 `bytea` 快速解码共用）。
const HEX_NIBBLE_LUT: [u8; 256] = {
    const X: u8 = 0xFF;
    [
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, X, X,
        X, X, X, X, X, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
    ]
};

#[inline]
fn hex_nibble_raw(byte: u8) -> u8 {
    HEX_NIBBLE_LUT
        .get(usize::from(byte))
        .copied()
        .unwrap_or(0xFF)
}

#[inline]
fn hex_nibble(byte: u8) -> Option<u8> {
    let val = hex_nibble_raw(byte);
    (val != 0xFF).then_some(val)
}

#[inline]
fn parse_uuid_bytes(bytes: &[u8]) -> Result<Uuid, CodecError> {
    // 规范 36 字节带连字符 UUID 无循环单分支快路径。
    if let &[
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b'-',
        b0,
        b1,
        b2,
        b3,
        b'-',
        c0,
        c1,
        c2,
        c3,
        b'-',
        d0,
        d1,
        d2,
        d3,
        b'-',
        e0,
        e1,
        e2,
        e3,
        e4,
        e5,
        e6,
        e7,
        e8,
        e9,
        e10,
        e11,
    ] = bytes
    {
        let mut invalid = 0_u8;
        let mut pair = |hi_b: u8, lo_b: u8| -> u8 {
            let hi = hex_nibble_raw(hi_b);
            let lo = hex_nibble_raw(lo_b);
            invalid |= hi | lo;
            (hi << 4) | lo
        };
        let out = [
            pair(a0, a1),
            pair(a2, a3),
            pair(a4, a5),
            pair(a6, a7),
            pair(b0, b1),
            pair(b2, b3),
            pair(c0, c1),
            pair(c2, c3),
            pair(d0, d1),
            pair(d2, d3),
            pair(e0, e1),
            pair(e2, e3),
            pair(e4, e5),
            pair(e6, e7),
            pair(e8, e9),
            pair(e10, e11),
        ];
        if (invalid & 0xF0) == 0 {
            return Ok(Uuid(out));
        }
        return Err(CodecError::Invalid("invalid hex digit in UUID"));
    }
    parse_uuid_bytes_slow(bytes)
}

#[cold]
#[inline(never)]
fn parse_uuid_bytes_slow(bytes: &[u8]) -> Result<Uuid, CodecError> {
    let trimmed = bytes
        .strip_prefix(b"{")
        .and_then(|v| v.strip_suffix(b"}"))
        .unwrap_or(bytes);
    let mut out = [0_u8; 16];
    let mut rest = trimmed;
    for (index, slot) in out.iter_mut().enumerate() {
        let (&[hi, lo], next) = rest
            .split_first_chunk::<2>()
            .ok_or_else(|| CodecError::Invalid("UUID string must contain 32 hex digits"))?;
        let hi = hex_nibble(hi).ok_or_else(|| CodecError::Invalid("invalid hex digit in UUID"))?;
        let lo = hex_nibble(lo).ok_or_else(|| CodecError::Invalid("invalid hex digit in UUID"))?;
        *slot = (hi << 4) | lo;
        // PostgreSQL 允许每四个十六进制数字之间加一个连字符。
        rest = if index % 2 == 1 && index < 15 {
            next.strip_prefix(b"-").unwrap_or(next)
        } else {
            next
        };
    }
    if !rest.is_empty() {
        return Err(CodecError::Invalid("trailing bytes in UUID"));
    }
    Ok(Uuid(out))
}

impl FromStr for Uuid {
    type Err = CodecError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_uuid_bytes(s.as_bytes())
    }
}

macro_rules! define_reg_type {
    ($(#[$doc:meta])* $name:ident, $oid:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u32);

        impl<'a> Decode<'a> for $name {
            #[inline]
            fn accepts(oid: Oid, format: Format) -> bool {
                oid == Oid::$oid && format == Format::Binary
            }

            #[inline]
            fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
                let bytes = value.non_null(&[Oid::$oid], true)?;
                let chunk: [u8; 4] = bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid reg* binary length"))?;
                Ok(Self(u32::from_be_bytes(chunk)))
            }
        }

        impl TypedParameter<'_> for $name {
            const DEFAULT_OID: Oid = Oid::$oid;

            #[inline]
            fn into_parameter(self) -> Parameter<'static> {
                Parameter::inline_binary(Oid::$oid, &self.0.to_be_bytes())
            }
        }

        impl From<$name> for Parameter<'_> {
            #[inline]
            fn from(value: $name) -> Self {
                value.into_parameter()
            }
        }
    };
}

define_reg_type!(
    /// PostgreSQL 函数对象标识类型 `regproc`（OID 24）。
    RegProc,
    REGPROC
);
define_reg_type!(
    /// PostgreSQL 带参数签名的函数对象标识类型 `regprocedure`（OID 2202）。
    RegProcedure,
    REGPROCEDURE
);
define_reg_type!(
    /// PostgreSQL 操作符对象标识类型 `regoper`（OID 2203）。
    RegOper,
    REGOPER
);
define_reg_type!(
    /// PostgreSQL 带操作数签名的操作符对象标识类型 `regoperator`（OID 2204）。
    RegOperator,
    REGOPERATOR
);
define_reg_type!(
    /// PostgreSQL 关系（表、索引、序列或视图）对象标识类型 `regclass`（OID 2205）。
    RegClass,
    REGCLASS
);
define_reg_type!(
    /// PostgreSQL 数据类型对象标识类型 `regtype`（OID 2206）。
    RegType,
    REGTYPE
);
define_reg_type!(
    /// PostgreSQL 全文检索配置对象标识类型 `regconfig`（OID 3734）。
    RegConfig,
    REGCONFIG
);
define_reg_type!(
    /// PostgreSQL 全文检索词典对象标识类型 `regdictionary`（OID 3769）。
    RegDictionary,
    REGDICTIONARY
);
define_reg_type!(
    /// PostgreSQL 模式（命名空间）对象标识类型 `regnamespace`（OID 4089）。
    RegNamespace,
    REGNAMESPACE
);
define_reg_type!(
    /// PostgreSQL 角色（用户或组）对象标识类型 `regrole`（OID 4096）。
    RegRole,
    REGROLE
);
define_reg_type!(
    /// PostgreSQL 排序规则对象标识类型 `regcollation`（OID 4191）。
    RegCollation,
    REGCOLLATION
);
define_reg_type!(
    /// PostgreSQL 19 数据库对象标识类型 `regdatabase`（OID 6490）。
    RegDatabase,
    REGDATABASE
);

/// PostgreSQL `inet` / `cidr` 网络地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Network {
    /// IP 地址（IPv4 或 IPv6）。
    address: IpAddr,
    /// 子网前缀位数（IPv4 为 `0..=32`，IPv6 为 `0..=128`）。
    prefix_len: u8,
    /// `true` 表示 `cidr`，`false` 表示 `inet`。
    is_cidr: bool,
}

impl PartialOrd for Network {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Network {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;

        match (self.address, other.address) {
            (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
            (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let a_bits = u32::from(a);
                let b_bits = u32::from(b);
                let common = self.prefix_len.min(other.prefix_len);
                let mask = if common == 0 {
                    0_u32
                } else {
                    !0_u32 << (32_u32.saturating_sub(u32::from(common)))
                };
                (a_bits & mask)
                    .cmp(&(b_bits & mask))
                    .then_with(|| self.prefix_len.cmp(&other.prefix_len))
                    .then_with(|| a_bits.cmp(&b_bits))
                    .then_with(|| self.is_cidr.cmp(&other.is_cidr))
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let a_bits = u128::from(a);
                let b_bits = u128::from(b);
                let common = self.prefix_len.min(other.prefix_len);
                let mask = if common == 0 {
                    0_u128
                } else {
                    !0_u128 << (128_u32.saturating_sub(u32::from(common)))
                };
                (a_bits & mask)
                    .cmp(&(b_bits & mask))
                    .then_with(|| self.prefix_len.cmp(&other.prefix_len))
                    .then_with(|| a_bits.cmp(&b_bits))
                    .then_with(|| self.is_cidr.cmp(&other.is_cidr))
            }
        }
    }
}

impl Network {
    /// IP 地址。
    #[must_use]
    #[inline]
    pub const fn address(&self) -> IpAddr {
        self.address
    }

    /// 子网前缀长度。
    #[must_use]
    #[inline]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// 是否为 CIDR 网络地址。
    #[must_use]
    #[inline]
    pub const fn is_cidr(&self) -> bool {
        self.is_cidr
    }

    /// 构造并校验 `inet` / `cidr` 值（`cidr` 要求主机位全部为零）。
    pub fn new(address: IpAddr, prefix_len: u8, is_cidr: bool) -> Result<Self, CodecError> {
        let max_bits: u8 = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(err_invalid("network prefix length out of range"));
        }
        if is_cidr && !host_bits_zero(address, prefix_len) {
            return Err(err_invalid("CIDR value has non-zero host bits"));
        }
        Ok(Self {
            address,
            prefix_len,
            is_cidr,
        })
    }
}

fn host_bits_zero(address: IpAddr, prefix_len: u8) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let host_bits = 32_u32.saturating_sub(u32::from(prefix_len));
            if host_bits == 32 {
                bits == 0
            } else if host_bits == 0 {
                true
            } else {
                (bits & ((1_u32 << host_bits) - 1)) == 0
            }
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let host_bits = 128_u32.saturating_sub(u32::from(prefix_len));
            if host_bits == 128 {
                bits == 0
            } else if host_bits == 0 {
                true
            } else {
                (bits & ((1_u128 << host_bits) - 1)) == 0
            }
        }
    }
}

/// 6 字节 MAC 地址（`macaddr`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress(pub [u8; 6]);

/// 8 字节 EUI-64 MAC 地址（`macaddr8`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress8(pub [u8; 8]);

/// 零拷贝位串视图（`bit` / `varbit`，先按大端位载荷比较再按有效位长度打破平局，匹配 PostgreSQL `bitcmp` 语义）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BitString<'a> {
    bytes: &'a [u8],
    bit_len: u32,
}

impl fmt::Debug for BitString<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitString")
            .field("bit_len", &self.bit_len)
            .field("byte_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> BitString<'a> {
    /// 借用指定长度的位串。位长须能写入协议的有符号 32 位字段，末字节的填充位须为零。
    pub fn new(bit_len: u32, bytes: &'a [u8]) -> Result<Self, CodecError> {
        let expected = usize::try_from(bit_len)
            .map_err(|_| CodecError::Limit("bit string length overflow"))?
            .div_ceil(8);
        if bytes.len() != expected {
            return Err(CodecError::Invalid("bit string payload length mismatch"));
        }
        if bit_len > i32::MAX.cast_unsigned() {
            return Err(CodecError::Limit("bit_len exceeds i32::MAX"));
        }
        let used_bits = bit_len % 8;
        if used_bits != 0
            && let Some(last) = bytes.last()
        {
            let padding = (1_u8 << (8 - used_bits)) - 1;
            if last & padding != 0 {
                return Err(CodecError::Invalid("bit string has non-zero trailing bits"));
            }
        }
        Ok(Self { bytes, bit_len })
    }

    /// 有效位长度。
    #[must_use]
    #[inline]
    pub const fn bit_len(&self) -> u32 {
        self.bit_len
    }

    /// 大端位载荷，末尾未用位为零。
    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// 按指定 OID（[`Oid::BIT`] 或 [`Oid::VARBIT`]）编码为二进制 [`EncodedValue`]。
    pub fn to_encoded(&self, oid: Oid, max_bytes: usize) -> Result<EncodedValue, CodecError> {
        encode_bits(oid, self.bit_len, self.bytes, max_bytes)
    }
}

/// 编码 `bit` / `varbit` 二进制参数（`<= 168` 位即 `<= 25` 字节直接栈内联，零堆分配）。
pub fn encode_bits(
    oid: Oid,
    bit_len: u32,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    if oid != Oid::BIT && oid != Oid::VARBIT {
        return Err(CodecError::WrongType {
            oid,
            format: Format::Binary,
        });
    }
    let bits = BitString::new(bit_len, bytes)?;
    let total = add_length(4, bits.as_bytes().len())?;
    let mut out = super::EncodedBuf::with_capacity(total, max_bytes)?;
    out.extend_from_slice(&bits.bit_len().to_be_bytes());
    out.extend_from_slice(bits.as_bytes());
    out.into_encoded(oid, Format::Binary, max_bytes)
}

/// PostgreSQL 全文检索 `tsvector` 中的单条词位及其位置/权重字节视图。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TsLexeme<'a> {
    word: &'a str,
    /// 原始大端 `u16` 位置/权重数组字节（高 2 位为权重 A=3/B=2/C=1/D=0，低 14 位为位置 1..=16383）。
    positions_be: &'a [u8],
}

impl fmt::Debug for TsLexeme<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsLexeme")
            .field("word_len", &self.word.len())
            .field("positions", &self.position_count())
            .finish_non_exhaustive()
    }
}

impl<'a> TsLexeme<'a> {
    /// 借用词位的 UTF-8 文本。
    #[must_use]
    #[inline]
    pub const fn word(&self) -> &'a str {
        self.word
    }

    /// 返回词位附带的位置条目数。
    #[must_use]
    #[inline]
    pub const fn position_count(&self) -> usize {
        self.positions_be.len() / 2
    }

    /// 不可失败地迭代 `(position, weight_char)`（位置为 `1..=16383`，权重为 `'A' | 'B' | 'C' | 'D'`）。
    #[must_use]
    #[inline]
    pub const fn positions(&self) -> TsPositions<'a> {
        TsPositions {
            positions_be: self.positions_be,
        }
    }
}

/// [`TsLexeme`] 位置与权重条目的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct TsPositions<'a> {
    positions_be: &'a [u8],
}

impl fmt::Debug for TsPositions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsPositions")
            .field("remaining", &self.len())
            .finish_non_exhaustive()
    }
}

#[inline]
const fn decode_ts_position(chunk: [u8; 2]) -> (u16, char) {
    let raw = u16::from_be_bytes(chunk);
    let pos = raw & 0x3fff;
    let weight = match raw >> 14 {
        3 => 'A',
        2 => 'B',
        1 => 'C',
        _ => 'D',
    };
    (pos, weight)
}

impl Iterator for TsPositions<'_> {
    type Item = (u16, char);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&chunk, rest) = self.positions_be.split_first_chunk::<2>()?;
        self.positions_be = rest;
        Some(decode_ts_position(chunk))
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(2) else {
            self.positions_be = &[];
            return None;
        };
        let Some(rest) = self.positions_be.get(skip_bytes..) else {
            self.positions_be = &[];
            return None;
        };
        self.positions_be = rest;
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.positions_be.len() / 2;
        (len, Some(len))
    }
}

impl DoubleEndedIterator for TsPositions<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let (rest, &chunk) = self.positions_be.split_last_chunk::<2>()?;
        self.positions_be = rest;
        Some(decode_ts_position(chunk))
    }

    #[inline]
    fn nth_back(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(2) else {
            self.positions_be = &[];
            return None;
        };
        let Some(keep_len) = self.positions_be.len().checked_sub(skip_bytes) else {
            self.positions_be = &[];
            return None;
        };
        let Some(rest) = self.positions_be.get(..keep_len) else {
            self.positions_be = &[];
            return None;
        };
        self.positions_be = rest;
        self.next_back()
    }
}

impl ExactSizeIterator for TsPositions<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.positions_be.len() / 2
    }
}

impl std::iter::FusedIterator for TsPositions<'_> {}

/// PostgreSQL 全文检索 `tsvector` 借用视图（同时支持文本与二进制线格式）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TsVector<'a> {
    /// 文本格式 `tsvector` 字符串。
    Text(&'a str),
    /// 已整帧校验的二进制 `tsvector` 视图。
    Binary(BinaryTsVector<'a>),
}

impl<'a> TsVector<'a> {
    /// 若为二进制视图，返回不可失败的词位迭代器；文本格式返回 `None`。
    #[must_use]
    #[inline]
    pub const fn binary_lexemes(&self) -> Option<TsVectorIter<'a>> {
        match *self {
            Self::Text(_) => None,
            Self::Binary(vec) => Some(vec.lexemes()),
        }
    }

    /// 按当前视图格式零拷贝构造 `Oid::TSVECTOR` 绑定参数。
    #[must_use]
    #[inline]
    pub const fn as_parameter(self) -> Parameter<'a> {
        match self {
            Self::Text(s) => Parameter::tsvector(s),
            Self::Binary(b) => Parameter::binary(Oid::TSVECTOR, b.as_bytes()),
        }
    }
}

impl<'a> TypedParameter<'a> for TsVector<'a> {
    const DEFAULT_OID: Oid = Oid::TSVECTOR;

    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        self.as_parameter()
    }
}

impl<'a> From<TsVector<'a>> for Parameter<'a> {
    #[inline]
    fn from(value: TsVector<'a>) -> Self {
        value.as_parameter()
    }
}

/// 已整帧校验的 PostgreSQL 二进制 `tsvector` 借用视图。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BinaryTsVector<'a> {
    lexeme_count: usize,
    raw: &'a [u8],
}

impl fmt::Debug for BinaryTsVector<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BinaryTsVector")
            .field("lexeme_count", &self.lexeme_count)
            .field("byte_len", &self.raw.len())
            .finish_non_exhaustive()
    }
}

impl<'a> BinaryTsVector<'a> {
    /// 词位条数。
    #[must_use]
    #[inline]
    pub const fn lexeme_count(&self) -> usize {
        self.lexeme_count
    }

    /// 词位条数（与 [`Self::lexeme_count`] 等价）。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.lexeme_count
    }

    /// 是否不含任何词位。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.lexeme_count == 0
    }

    /// 借用包含词位条数在内的完整二进制载荷。
    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// 返回不可失败的精确长度词位迭代器。
    #[must_use]
    #[inline]
    pub const fn lexemes(&self) -> TsVectorIter<'a> {
        let bytes = match self.raw.split_first_chunk::<4>() {
            Some((_, body)) => body,
            None => &[],
        };
        TsVectorIter {
            bytes,
            remaining: self.lexeme_count,
        }
    }
}

impl<'a> IntoIterator for BinaryTsVector<'a> {
    type Item = TsLexeme<'a>;
    type IntoIter = TsVectorIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.lexemes()
    }
}

impl<'a> IntoIterator for &BinaryTsVector<'a> {
    type Item = TsLexeme<'a>;
    type IntoIter = TsVectorIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.lexemes()
    }
}

/// 二进制 `tsvector` 的不可失败精确长度迭代器。
///
/// 迭代器只能从已经校验的二进制视图取得。
/// ```compile_fail
/// use compio_postgres::types::TsVectorIter;
/// let iter = TsVectorIter { bytes: &[], remaining: 1 };
/// ```
#[derive(Clone)]
pub struct TsVectorIter<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for TsVectorIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsVectorIter")
            .field("remaining", &self.remaining)
            .field("byte_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for TsVectorIter<'a> {
    type Item = TsLexeme<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let cstr = CStr::from_bytes_until_nul(self.bytes).ok()?;
        let rest = self.bytes.get(cstr.to_bytes_with_nul().len()..)?;
        let (&pos_count_bytes, rest) = rest.split_first_chunk::<2>()?;
        let pos_bytes_len = usize::from(u16::from_be_bytes(pos_count_bytes)) * 2;
        let (positions_be, next) = rest.split_at_checked(pos_bytes_len)?;
        self.bytes = next;
        self.remaining = self.remaining.saturating_sub(1);
        Some(TsLexeme {
            word: std::str::from_utf8(cstr.to_bytes()).unwrap_or_default(),
            positions_be,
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
            let cstr = CStr::from_bytes_until_nul(cursor).ok()?;
            let rest = cursor.get(cstr.to_bytes_with_nul().len()..)?;
            let (&pos_count_bytes, rest) = rest.split_first_chunk::<2>()?;
            let pos_bytes_len = usize::from(u16::from_be_bytes(pos_count_bytes)) * 2;
            cursor = rest.get(pos_bytes_len..)?;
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

impl ExactSizeIterator for TsVectorIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for TsVectorIter<'_> {}

/// PostgreSQL 全文检索 `tsquery` 借用视图（同时支持文本与二进制线格式）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TsQuery<'a> {
    /// 文本格式 `tsquery` 表达式。
    Text(&'a str),
    /// 已校验头部与项结构的二进制 `tsquery` 原始字节。
    Binary(BinaryTsQuery<'a>),
}

impl<'a> TsQuery<'a> {
    /// 按当前视图格式零拷贝构造 `Oid::TSQUERY` 绑定参数。
    #[must_use]
    #[inline]
    pub const fn as_parameter(self) -> Parameter<'a> {
        match self {
            Self::Text(s) => Parameter::tsquery(s),
            Self::Binary(b) => Parameter::binary(Oid::TSQUERY, b.as_bytes()),
        }
    }
}

impl<'a> TypedParameter<'a> for TsQuery<'a> {
    const DEFAULT_OID: Oid = Oid::TSQUERY;

    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        self.as_parameter()
    }
}

impl<'a> From<TsQuery<'a>> for Parameter<'a> {
    #[inline]
    fn from(value: TsQuery<'a>) -> Self {
        value.as_parameter()
    }
}

/// 已校验的 PostgreSQL 二进制全文查询树。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BinaryTsQuery<'a> {
    item_count: usize,
    raw: &'a [u8],
}

impl fmt::Debug for BinaryTsQuery<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BinaryTsQuery")
            .field("item_count", &self.item_count)
            .field("byte_len", &self.raw.len())
            .finish_non_exhaustive()
    }
}

impl<'a> BinaryTsQuery<'a> {
    /// 查询树节点数。
    #[must_use]
    #[inline]
    pub const fn item_count(&self) -> usize {
        self.item_count
    }

    /// 查询树节点数（与 [`Self::item_count`] 等价）。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.item_count
    }

    /// 查询树是否不含任何节点。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.item_count == 0
    }

    /// 借用包含节点数在内的完整二进制载荷。
    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
}

// ============================================================================
// 基础标量 Decode 与 Parameter / TypedParameter 实现
// ============================================================================

#[cold]
#[inline(never)]
fn decode_bool_text_slow(bytes: &[u8]) -> Result<bool, CodecError> {
    if bytes.eq_ignore_ascii_case(b"t")
        || bytes.eq_ignore_ascii_case(b"true")
        || bytes.eq_ignore_ascii_case(b"yes")
        || bytes.eq_ignore_ascii_case(b"on")
        || bytes == b"1"
    {
        Ok(true)
    } else if bytes.eq_ignore_ascii_case(b"f")
        || bytes.eq_ignore_ascii_case(b"false")
        || bytes.eq_ignore_ascii_case(b"no")
        || bytes.eq_ignore_ascii_case(b"off")
        || bytes == b"0"
    {
        Ok(false)
    } else {
        Err(invalid_ascii_text_error(bytes, "invalid text bool payload"))
    }
}

impl<'a> Decode<'a> for bool {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::BOOL
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::BOOL], false)?;
        match value.format {
            Format::Binary => match bytes {
                [0] => Ok(false),
                [1] => Ok(true),
                _ => Err(err_invalid("invalid binary bool payload")),
            },
            Format::Text => match bytes {
                b"t" => Ok(true),
                b"f" => Ok(false),
                _ => decode_bool_text_slow(bytes),
            },
        }
    }
}

impl TypedParameter<'_> for bool {
    const DEFAULT_OID: Oid = Oid::BOOL;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::BOOL, &[u8::from(self)])
    }
}

impl From<bool> for Parameter<'_> {
    #[inline]
    fn from(value: bool) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for i8 {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::CHAR && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::CHAR], true)?;
        let [byte] = *bytes else {
            return Err(err_invalid("invalid pg_char binary length"));
        };
        Ok(i8::from_be_bytes([byte]))
    }
}

impl TypedParameter<'_> for i8 {
    const DEFAULT_OID: Oid = Oid::CHAR;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::CHAR, &self.to_be_bytes())
    }
}

impl From<i8> for Parameter<'_> {
    #[inline]
    fn from(value: i8) -> Self {
        value.into_parameter()
    }
}

#[cold]
#[inline(never)]
fn invalid_ascii_text_error(bytes: &[u8], msg: &'static str) -> CodecError {
    if std::str::from_utf8(bytes).is_err() {
        CodecError::InvalidUtf8
    } else {
        CodecError::Invalid(msg)
    }
}

#[inline]
fn parse_u64_digits(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    if digits.len() <= 18 {
        let mut acc = 0_u64;
        for &b in digits {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(d);
        }
        return Some(acc);
    }
    let mut acc = 0_u64;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(acc)
}

#[inline]
fn parse_i64_ascii(bytes: &[u8]) -> Option<i64> {
    let (neg, digits) = if let Some(rest) = bytes.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = bytes.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, bytes)
    };
    let magnitude = parse_u64_digits(digits)?;
    if neg {
        0_i64.checked_sub_unsigned(magnitude)
    } else {
        i64::try_from(magnitude).ok()
    }
}

#[cold]
#[inline(never)]
fn decode_u64_text(bytes: &[u8], msg: &'static str) -> Result<u64, CodecError> {
    parse_u64_digits(bytes.strip_prefix(b"+").unwrap_or(bytes))
        .ok_or_else(|| invalid_ascii_text_error(bytes, msg))
}

#[cold]
#[inline(never)]
fn decode_i64_text(bytes: &[u8]) -> Result<i64, CodecError> {
    parse_i64_ascii(bytes)
        .ok_or_else(|| invalid_ascii_text_error(bytes, "invalid integer text format"))
}

#[cold]
#[inline(never)]
fn decode_i16_text(bytes: &[u8]) -> Result<i16, CodecError> {
    decode_i64_text(bytes)
        .and_then(|v| i16::try_from(v).map_err(|_| err_invalid("invalid integer text format")))
}

#[cold]
#[inline(never)]
fn decode_i32_text(bytes: &[u8]) -> Result<i32, CodecError> {
    decode_i64_text(bytes)
        .and_then(|v| i32::try_from(v).map_err(|_| err_invalid("invalid integer text format")))
}

#[cold]
#[inline(never)]
fn decode_u32_text(bytes: &[u8]) -> Result<u32, CodecError> {
    decode_u64_text(bytes, "invalid integer text format")
        .and_then(|v| u32::try_from(v).map_err(|_| err_invalid("invalid integer text format")))
}

macro_rules! impl_int_scalar {
    ($ty:ty, $oid:ident, $size:expr, $decode_text:expr) => {
        impl<'a> Decode<'a> for $ty {
            #[inline]
            fn accepts(oid: Oid, _format: Format) -> bool {
                oid == Oid::$oid
            }

            #[inline]
            fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
                let bytes = value.non_null(&[Oid::$oid], false)?;
                match value.format {
                    Format::Binary => {
                        let chunk: [u8; $size] = bytes
                            .try_into()
                            .map_err(|_| err_invalid("invalid integer binary length"))?;
                        Ok(<$ty>::from_be_bytes(chunk))
                    }
                    Format::Text => ($decode_text)(bytes),
                }
            }
        }

        impl TypedParameter<'_> for $ty {
            const DEFAULT_OID: Oid = Oid::$oid;
            #[inline]
            fn into_parameter(self) -> Parameter<'static> {
                Parameter::inline_binary(Oid::$oid, &self.to_be_bytes())
            }
        }

        impl From<$ty> for Parameter<'_> {
            #[inline]
            fn from(value: $ty) -> Self {
                value.into_parameter()
            }
        }
    };
}

impl_int_scalar!(i16, INT2, 2, decode_i16_text);
impl_int_scalar!(i32, INT4, 4, decode_i32_text);
impl_int_scalar!(i64, INT8, 8, decode_i64_text);

impl<'a> Decode<'a> for u32 {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        matches!(oid, Oid::OID | Oid::XID | Oid::CID)
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::OID, Oid::XID, Oid::CID], false)?;
        match value.format {
            Format::Binary => {
                let chunk: [u8; 4] = bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid integer binary length"))?;
                Ok(u32::from_be_bytes(chunk))
            }
            Format::Text => decode_u32_text(bytes),
        }
    }
}

impl TypedParameter<'_> for u32 {
    const DEFAULT_OID: Oid = Oid::OID;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::OID, &self.to_be_bytes())
    }
}

impl From<u32> for Parameter<'_> {
    #[inline]
    fn from(value: u32) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for u64 {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::OID8 || oid == Oid::XID8
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::OID8, Oid::XID8], false)?;
        match value.format {
            Format::Binary => {
                let chunk: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid u64 binary length"))?;
                Ok(u64::from_be_bytes(chunk))
            }
            Format::Text => decode_u64_text(bytes, "invalid u64 text format"),
        }
    }
}

impl<'a> Decode<'a> for Oid {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::OID
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        if value.oid != Oid::OID {
            return Err(super::err_wrong_type(value.oid, value.format));
        }
        u32::decode(value).map(Self)
    }
}

impl TypedParameter<'_> for Oid {
    const DEFAULT_OID: Oid = Oid::OID;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::OID, &self.0.to_be_bytes())
    }
}

impl From<Oid> for Parameter<'_> {
    #[inline]
    fn from(value: Oid) -> Self {
        value.into_parameter()
    }
}

#[inline]
fn decode_u64_id(
    value: RawValue<'_>,
    expected_oid: Oid,
    bin_err: &'static str,
    txt_err: &'static str,
) -> Result<u64, CodecError> {
    let bytes = value.non_null(&[expected_oid], false)?;
    match value.format {
        Format::Binary => {
            let chunk: [u8; 8] = bytes.try_into().map_err(|_| err_invalid(bin_err))?;
            Ok(u64::from_be_bytes(chunk))
        }
        Format::Text => decode_u64_text(bytes, txt_err),
    }
}

impl<'a> Decode<'a> for Oid8 {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::OID8
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        decode_u64_id(
            value,
            Oid::OID8,
            "invalid oid8 binary length",
            "invalid oid8 text format",
        )
        .map(Self)
    }
}

impl TypedParameter<'_> for Oid8 {
    const DEFAULT_OID: Oid = Oid::OID8;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::OID8, &self.0.to_be_bytes())
    }
}

impl From<Oid8> for Parameter<'_> {
    #[inline]
    fn from(value: Oid8) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for Xid8 {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::XID8
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        decode_u64_id(
            value,
            Oid::XID8,
            "invalid xid8 binary length",
            "invalid xid8 text format",
        )
        .map(Self)
    }
}

impl TypedParameter<'_> for Xid8 {
    const DEFAULT_OID: Oid = Oid::XID8;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::XID8, &self.0.to_be_bytes())
    }
}

impl From<Xid8> for Parameter<'_> {
    #[inline]
    fn from(value: Xid8) -> Self {
        value.into_parameter()
    }
}

#[inline(never)]
fn decode_f32_text(bytes: &[u8]) -> Result<f32, CodecError> {
    let s = std::str::from_utf8(bytes).map_err(|_| CodecError::InvalidUtf8)?;
    s.parse::<f32>()
        .map_err(|_| CodecError::Invalid("invalid float4 text format"))
}

#[inline(never)]
fn decode_f64_text(bytes: &[u8]) -> Result<f64, CodecError> {
    let s = std::str::from_utf8(bytes).map_err(|_| CodecError::InvalidUtf8)?;
    s.parse::<f64>()
        .map_err(|_| CodecError::Invalid("invalid floating-point text format"))
}

impl<'a> Decode<'a> for f32 {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::FLOAT4
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::FLOAT4], false)?;
        match value.format {
            Format::Binary => {
                let chunk: [u8; 4] = bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid float4 binary length"))?;
                Ok(f32::from_be_bytes(chunk))
            }
            Format::Text => decode_f32_text(bytes),
        }
    }
}

impl TypedParameter<'_> for f32 {
    const DEFAULT_OID: Oid = Oid::FLOAT4;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::FLOAT4, &self.to_be_bytes())
    }
}

impl From<f32> for Parameter<'_> {
    #[inline]
    fn from(value: f32) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for f64 {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::FLOAT8
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::FLOAT8], false)?;
        match value.format {
            Format::Binary => {
                let chunk: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid float8 binary length"))?;
                Ok(f64::from_be_bytes(chunk))
            }
            Format::Text => decode_f64_text(bytes),
        }
    }
}

impl TypedParameter<'_> for f64 {
    const DEFAULT_OID: Oid = Oid::FLOAT8;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::FLOAT8, &self.to_be_bytes())
    }
}

impl From<f64> for Parameter<'_> {
    #[inline]
    fn from(value: f64) -> Self {
        value.into_parameter()
    }
}

const STRING_OIDS: &[Oid] = &[Oid::TEXT, Oid::VARCHAR, Oid::BPCHAR, Oid::NAME, Oid::XML];

impl<'a> Decode<'a> for &'a str {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        STRING_OIDS.contains(&oid)
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        value.utf8(STRING_OIDS)
    }
}

impl<'a> Decode<'a> for String {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        STRING_OIDS.contains(&oid)
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let text = value.utf8(STRING_OIDS)?;
        let mut out = String::new();
        out.try_reserve_exact(text.len())
            .map_err(|_| CodecError::Allocation)?;
        out.push_str(text);
        Ok(out)
    }
}

impl<'a> TypedParameter<'a> for &'a str {
    const DEFAULT_OID: Oid = Oid::TEXT;
    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        Parameter::text(self)
    }
}

impl<'a> From<&'a str> for Parameter<'a> {
    #[inline]
    fn from(value: &'a str) -> Self {
        Parameter::text(value)
    }
}

impl<'a> TypedParameter<'a> for &'a String {
    const DEFAULT_OID: Oid = Oid::TEXT;
    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        Parameter::text(self.as_str())
    }
}

impl<'a> From<&'a String> for Parameter<'a> {
    #[inline]
    fn from(value: &'a String) -> Self {
        Parameter::text(value.as_str())
    }
}

impl<'a> Decode<'a> for &'a [u8] {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::BYTEA && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        value.non_null(&[Oid::BYTEA], true)
    }
}

/// 解析文本格式 `bytea`（`\x...` 十六进制单遍查表直解；传统八进制转义单遍同时完成 UTF-8 核验与解码长度统计）。
#[inline(never)]
fn decode_bytea_text(bytes: &[u8]) -> Result<Vec<u8>, CodecError> {
    if let Some(hex) = bytes.strip_prefix(b"\\x") {
        if !hex.len().is_multiple_of(2) {
            return Err(invalid_ascii_text_error(hex, "odd hex length in bytea"));
        }
        let mut out = Vec::new();
        out.try_reserve_exact(hex.len() / 2)
            .map_err(|_| CodecError::Allocation)?;
        let mut invalid_mask = 0_u8;
        out.extend(hex.as_chunks::<2>().0.iter().map(|&[h, l]| {
            let hi = hex_nibble_raw(h);
            let lo = hex_nibble_raw(l);
            invalid_mask |= hi | lo;
            (hi << 4) | lo
        }));
        if (invalid_mask & 0xF0) != 0 {
            return Err(invalid_ascii_text_error(hex, "invalid hex digit in bytea"));
        }
        return Ok(out);
    }

    // 传统 escape 格式：单遍同时完成协议文本 UTF-8 校验、八进制转义核验与精确输出字节数统计。
    let mut decoded_len = 0_usize;
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        if b < 0x80 {
            if b == b'\\' {
                let Some(&next) = bytes.get(idx + 1) else {
                    return Err(CodecError::Invalid("truncated escape in bytea"));
                };
                if next == b'\\' {
                    idx += 2;
                } else {
                    let Some(&d1) = bytes.get(idx + 2) else {
                        return Err(invalid_ascii_text_error(
                            bytes.get(idx..).unwrap_or_default(),
                            "truncated octal escape in bytea",
                        ));
                    };
                    let Some(&d2) = bytes.get(idx + 3) else {
                        return Err(invalid_ascii_text_error(
                            bytes.get(idx..).unwrap_or_default(),
                            "truncated octal escape in bytea",
                        ));
                    };
                    if !matches!(next, b'0'..=b'3')
                        || !matches!(d1, b'0'..=b'7')
                        || !matches!(d2, b'0'..=b'7')
                    {
                        return Err(invalid_ascii_text_error(
                            bytes.get(idx..).unwrap_or_default(),
                            "invalid octal escape in bytea",
                        ));
                    }
                    idx += 4;
                }
            } else {
                idx += 1;
            }
            decoded_len += 1;
        } else {
            let seq_len = match b {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return Err(CodecError::InvalidUtf8),
            };
            let seq = bytes
                .get(idx..idx + seq_len)
                .ok_or(CodecError::InvalidUtf8)?;
            if std::str::from_utf8(seq).is_err() {
                return Err(CodecError::InvalidUtf8);
            }
            idx += seq_len;
            decoded_len += seq_len;
        }
    }

    let mut out = Vec::new();
    out.try_reserve_exact(decoded_len)
        .map_err(|_| CodecError::Allocation)?;
    idx = 0;
    while let Some(&b) = bytes.get(idx) {
        if b == b'\\' {
            let next = *bytes.get(idx + 1).unwrap_or(&0);
            if next == b'\\' {
                out.push(b'\\');
                idx += 2;
            } else {
                let d0 = next;
                let d1 = *bytes.get(idx + 2).unwrap_or(&b'0');
                let d2 = *bytes.get(idx + 3).unwrap_or(&b'0');
                out.push(((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0'));
                idx += 4;
            }
        } else {
            out.push(b);
            idx += 1;
        }
    }
    Ok(out)
}

impl<'a> Decode<'a> for Vec<u8> {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::BYTEA
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::BYTEA], false)?;
        match value.format {
            Format::Binary => {
                let mut out = Vec::new();
                out.try_reserve_exact(bytes.len())
                    .map_err(|_| CodecError::Allocation)?;
                out.extend_from_slice(bytes);
                Ok(out)
            }
            Format::Text => decode_bytea_text(bytes),
        }
    }
}

impl<'a> TypedParameter<'a> for &'a [u8] {
    const DEFAULT_OID: Oid = Oid::BYTEA;
    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        Parameter::bytea(self)
    }
}

impl<'a> From<&'a [u8]> for Parameter<'a> {
    #[inline]
    fn from(value: &'a [u8]) -> Self {
        Parameter::bytea(value)
    }
}

impl<'a> TypedParameter<'a> for &'a Vec<u8> {
    const DEFAULT_OID: Oid = Oid::BYTEA;
    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        Parameter::bytea(self.as_slice())
    }
}

impl<'a> From<&'a Vec<u8>> for Parameter<'a> {
    #[inline]
    fn from(value: &'a Vec<u8>) -> Self {
        Parameter::bytea(value.as_slice())
    }
}

impl<'a> Decode<'a> for PgMoney {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::MONEY && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::MONEY], true)?;
        let chunk: [u8; 8] = bytes
            .try_into()
            .map_err(|_| err_invalid("invalid money binary length"))?;
        Ok(Self(i64::from_be_bytes(chunk)))
    }
}

impl TypedParameter<'_> for PgMoney {
    const DEFAULT_OID: Oid = Oid::MONEY;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::MONEY, &self.0.to_be_bytes())
    }
}

impl From<PgMoney> for Parameter<'_> {
    #[inline]
    fn from(value: PgMoney) -> Self {
        value.into_parameter()
    }
}

#[inline(never)]
fn decode_pg_lsn_text(bytes: &[u8]) -> Result<PgLsn, CodecError> {
    parse_pg_lsn_bytes(bytes).map_err(|err| {
        if std::str::from_utf8(bytes).is_err() {
            CodecError::InvalidUtf8
        } else {
            err
        }
    })
}

impl<'a> Decode<'a> for PgLsn {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::PG_LSN
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::PG_LSN], false)?;
        match value.format {
            Format::Binary => {
                let chunk: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid pg_lsn binary length"))?;
                Ok(Self(u64::from_be_bytes(chunk)))
            }
            Format::Text => decode_pg_lsn_text(bytes),
        }
    }
}

impl TypedParameter<'_> for PgLsn {
    const DEFAULT_OID: Oid = Oid::PG_LSN;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::PG_LSN, &self.0.to_be_bytes())
    }
}

impl From<PgLsn> for Parameter<'_> {
    #[inline]
    fn from(value: PgLsn) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for Tid {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::TID && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::TID], true)?;
        let (&[b0, b1, b2, b3, o0, o1], tail) = bytes
            .split_first_chunk::<6>()
            .ok_or_else(|| err_invalid("invalid tid binary length"))?;
        if !tail.is_empty() {
            return Err(err_invalid("invalid tid binary length"));
        }
        Ok(Self {
            block: u32::from_be_bytes([b0, b1, b2, b3]),
            offset: u16::from_be_bytes([o0, o1]),
        })
    }
}

impl TypedParameter<'_> for Tid {
    const DEFAULT_OID: Oid = Oid::TID;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        let [b0, b1, b2, b3] = self.block.to_be_bytes();
        let [o0, o1] = self.offset.to_be_bytes();
        Parameter::inline_binary(Oid::TID, &[b0, b1, b2, b3, o0, o1])
    }
}

impl From<Tid> for Parameter<'_> {
    #[inline]
    fn from(value: Tid) -> Self {
        value.into_parameter()
    }
}

#[inline(never)]
fn decode_uuid_text(bytes: &[u8]) -> Result<Uuid, CodecError> {
    parse_uuid_bytes(bytes).map_err(|err| {
        if std::str::from_utf8(bytes).is_err() {
            CodecError::InvalidUtf8
        } else {
            err
        }
    })
}

impl<'a> Decode<'a> for Uuid {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::UUID
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::UUID], false)?;
        match value.format {
            Format::Binary => {
                let chunk: [u8; 16] = bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid uuid binary length"))?;
                Ok(Self(chunk))
            }
            Format::Text => decode_uuid_text(bytes),
        }
    }
}

impl TypedParameter<'_> for Uuid {
    const DEFAULT_OID: Oid = Oid::UUID;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::UUID, &self.0)
    }
}

impl From<Uuid> for Parameter<'_> {
    #[inline]
    fn from(value: Uuid) -> Self {
        value.into_parameter()
    }
}

macro_rules! impl_1d_slice_parameter {
    ($slice_ty:ty, $oid:ident, $ctor:ident) => {
        impl<'a> TypedParameter<'a> for &'a [$slice_ty] {
            const DEFAULT_OID: Oid = Oid::$oid;

            #[inline]
            fn into_parameter(self) -> Parameter<'a> {
                Parameter::$ctor(self)
            }
        }

        impl<'a> From<&'a [$slice_ty]> for Parameter<'a> {
            #[inline]
            fn from(values: &'a [$slice_ty]) -> Self {
                Parameter::$ctor(values)
            }
        }
    };
}

impl_1d_slice_parameter!(Uuid, UUID_ARRAY, from_uuid_slice);
impl_1d_slice_parameter!([u8; 16], UUID_ARRAY, uuid_array);
impl_1d_slice_parameter!(bool, BOOL_ARRAY, bool_array);
impl_1d_slice_parameter!(i16, INT2_ARRAY, int2_array);
impl_1d_slice_parameter!(i32, INT4_ARRAY, int4_array);
impl_1d_slice_parameter!(i64, INT8_ARRAY, int8_array);
impl_1d_slice_parameter!(f32, FLOAT4_ARRAY, float4_array);
impl_1d_slice_parameter!(f64, FLOAT8_ARRAY, float8_array);

impl<'a> TypedParameter<'a> for &'a [&'a str] {
    const DEFAULT_OID: Oid = Oid::TEXT_ARRAY;

    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        Parameter::text_array(self)
    }
}

impl<'a> From<&'a [&'a str]> for Parameter<'a> {
    #[inline]
    fn from(values: &'a [&'a str]) -> Self {
        Parameter::text_array(values)
    }
}

#[cfg(feature = "uuid")]
impl<'a> Decode<'a> for ::uuid::Uuid {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        Uuid::accepts(oid, format)
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        Uuid::decode(value).map(|u| ::uuid::Uuid::from_bytes(u.0))
    }
}

#[cfg(feature = "uuid")]
impl TypedParameter<'_> for ::uuid::Uuid {
    const DEFAULT_OID: Oid = Oid::UUID;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::UUID, self.as_bytes())
    }
}

#[cfg(feature = "uuid")]
impl From<::uuid::Uuid> for Parameter<'_> {
    #[inline]
    fn from(value: ::uuid::Uuid) -> Self {
        value.into_parameter()
    }
}

#[cfg(feature = "uuid")]
impl<'a> TypedParameter<'a> for &'a [::uuid::Uuid] {
    const DEFAULT_OID: Oid = Oid::UUID_ARRAY;

    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        Parameter::external_uuid_array(self)
    }
}

#[cfg(feature = "uuid")]
impl<'a> From<&'a [::uuid::Uuid]> for Parameter<'a> {
    #[inline]
    fn from(values: &'a [::uuid::Uuid]) -> Self {
        Parameter::external_uuid_array(values)
    }
}

/// 将一维 `uuid::Uuid` 切片编码为有界二进制 `uuid[]`（`Oid::UUID_ARRAY`）。
#[cfg(feature = "uuid")]
pub fn encode_uuid_array(
    values: &[::uuid::Uuid],
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    let [o0, o1, o2, o3] = Oid::UUID.0.to_be_bytes();
    if values.is_empty() {
        let mut out = super::EncodedBuf::with_capacity(12, max_bytes)?;
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, o0, o1, o2, o3]);
        return out.into_encoded(Oid::UUID_ARRAY, Format::Binary, max_bytes);
    }
    let dim = i32::try_from(values.len())
        .map_err(|_| CodecError::Limit("array element count exceeds i32::MAX"))?;
    let body = values
        .len()
        .checked_mul(20)
        .and_then(|n| n.checked_add(20))
        .ok_or_else(|| CodecError::Limit("encoded value length overflow"))?;
    let mut out = value_storage(body, max_bytes)?;
    let [d0, d1, d2, d3] = dim.to_be_bytes();
    out.extend_from_slice(&[
        0, 0, 0, 1, 0, 0, 0, 0, o0, o1, o2, o3, d0, d1, d2, d3, 0, 0, 0, 1,
    ]);
    let mut buf = [0_u8; 240];
    for chunk in values.chunks(12) {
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
                ] = *v.as_bytes();
                *slot = [
                    0, 0, 0, 16, v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14,
                    v15,
                ];
            }
            out.extend_from_slice(dst);
        }
    }
    EncodedValue::from_raw(Oid::UUID_ARRAY, Format::Binary, Some(out), max_bytes)
}

impl<'a> Decode<'a> for Network {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        (oid == Oid::INET || oid == Oid::CIDR) && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::INET, Oid::CIDR], true)?;
        let (&[family, bits, is_cidr_byte, addr_len], addr_bytes) = bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| err_invalid("truncated inet/cidr header"))?;
        let is_cidr = match is_cidr_byte {
            0 => false,
            1 => true,
            _ => return Err(err_invalid("invalid inet/cidr flag")),
        };
        if (value.oid == Oid::CIDR) != is_cidr {
            return Err(err_invalid("inet/cidr flag mismatches OID"));
        }
        let address = match (family, addr_len) {
            (2, 4) => {
                let octets: [u8; 4] = addr_bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid IPv4 byte length"))?;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            (3, 16) => {
                let octets: [u8; 16] = addr_bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid IPv6 byte length"))?;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            _ => return Err(err_invalid("invalid inet/cidr address family")),
        };
        Self::new(address, bits, is_cidr)
    }
}

impl From<Network> for Parameter<'_> {
    #[inline]
    fn from(value: Network) -> Self {
        let oid = if value.is_cidr { Oid::CIDR } else { Oid::INET };
        match value.address {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Parameter::inline_binary(
                    oid,
                    &[
                        2,
                        value.prefix_len,
                        u8::from(value.is_cidr),
                        4,
                        o[0],
                        o[1],
                        o[2],
                        o[3],
                    ],
                )
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                let buf = [
                    3,
                    value.prefix_len,
                    u8::from(value.is_cidr),
                    16,
                    o[0],
                    o[1],
                    o[2],
                    o[3],
                    o[4],
                    o[5],
                    o[6],
                    o[7],
                    o[8],
                    o[9],
                    o[10],
                    o[11],
                    o[12],
                    o[13],
                    o[14],
                    o[15],
                ];
                Parameter::inline_net_v6(value.is_cidr, buf)
            }
        }
    }
}

// 直接解析单主机 inet 二进制载荷，跳过重复 OID 与 CIDR 宿主位校验。
impl<'a> Decode<'a> for IpAddr {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::INET && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::INET], true)?;
        let (&[family, bits, is_cidr_byte, addr_len], addr_bytes) = bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| err_invalid("truncated inet/cidr header"))?;
        if is_cidr_byte != 0 {
            return Err(err_invalid("inet/cidr flag mismatches OID"));
        }
        match (family, addr_len) {
            (2, 4) => {
                if bits != 32 {
                    return Err(err_invalid(
                        "IpAddr requires a host-only inet mask (/32 or /128)",
                    ));
                }
                let octets: [u8; 4] = addr_bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid IPv4 byte length"))?;
                Ok(Self::V4(Ipv4Addr::from(octets)))
            }
            (3, 16) => {
                if bits != 128 {
                    return Err(err_invalid(
                        "IpAddr requires a host-only inet mask (/32 or /128)",
                    ));
                }
                let octets: [u8; 16] = addr_bytes
                    .try_into()
                    .map_err(|_| err_invalid("invalid IPv6 byte length"))?;
                Ok(Self::V6(Ipv6Addr::from(octets)))
            }
            _ => Err(err_invalid("invalid inet/cidr address family")),
        }
    }
}

impl TypedParameter<'_> for IpAddr {
    const DEFAULT_OID: Oid = Oid::INET;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        let prefix = match self {
            Self::V4(_) => 32,
            Self::V6(_) => 128,
        };
        Parameter::from(Network {
            address: self,
            prefix_len: prefix,
            is_cidr: false,
        })
    }
}

impl From<IpAddr> for Parameter<'_> {
    #[inline]
    fn from(value: IpAddr) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for Ipv4Addr {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::INET && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        match IpAddr::decode(value)? {
            IpAddr::V4(v4) => Ok(v4),
            IpAddr::V6(_) => Err(err_invalid("expected IPv4 inet value")),
        }
    }
}

impl TypedParameter<'_> for Ipv4Addr {
    const DEFAULT_OID: Oid = Oid::INET;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        IpAddr::V4(self).into_parameter()
    }
}

impl From<Ipv4Addr> for Parameter<'_> {
    #[inline]
    fn from(value: Ipv4Addr) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for Ipv6Addr {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::INET && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        match IpAddr::decode(value)? {
            IpAddr::V6(v6) => Ok(v6),
            IpAddr::V4(_) => Err(err_invalid("expected IPv6 inet value")),
        }
    }
}

impl TypedParameter<'_> for Ipv6Addr {
    const DEFAULT_OID: Oid = Oid::INET;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        IpAddr::V6(self).into_parameter()
    }
}

impl From<Ipv6Addr> for Parameter<'_> {
    #[inline]
    fn from(value: Ipv6Addr) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for MacAddress {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::MACADDR && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::MACADDR], true)?;
        let chunk: [u8; 6] = bytes
            .try_into()
            .map_err(|_| err_invalid("invalid macaddr binary length"))?;
        Ok(Self(chunk))
    }
}

impl TypedParameter<'_> for MacAddress {
    const DEFAULT_OID: Oid = Oid::MACADDR;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::MACADDR, &self.0)
    }
}

impl From<MacAddress> for Parameter<'_> {
    #[inline]
    fn from(value: MacAddress) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for MacAddress8 {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::MACADDR8 && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::MACADDR8], true)?;
        let chunk: [u8; 8] = bytes
            .try_into()
            .map_err(|_| err_invalid("invalid macaddr8 binary length"))?;
        Ok(Self(chunk))
    }
}

impl TypedParameter<'_> for MacAddress8 {
    const DEFAULT_OID: Oid = Oid::MACADDR8;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        Parameter::inline_binary(Oid::MACADDR8, &self.0)
    }
}

impl From<MacAddress8> for Parameter<'_> {
    #[inline]
    fn from(value: MacAddress8) -> Self {
        value.into_parameter()
    }
}

impl<'a> Decode<'a> for BitString<'a> {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        (oid == Oid::BIT || oid == Oid::VARBIT) && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::BIT, Oid::VARBIT], true)?;
        let (&len_bytes, payload) = bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| err_invalid("truncated bit string header"))?;
        let raw_len = i32::from_be_bytes(len_bytes);
        let bit_len =
            u32::try_from(raw_len).map_err(|_| err_invalid("negative bit string length"))?;
        Self::new(bit_len, payload)
    }
}

/// PostgreSQL 全文检索单条词位或查询操作数的最大字节长度（`MAXSTRLEN = (1 << 11) - 1`）。
const TS_MAX_STRLEN: usize = 2047;
/// PostgreSQL 全文检索词位数据区或操作数字符池的最大累计字节偏移上限（`MAXSTRPOS = (1 << 20) - 1`）。
const TS_MAX_STRPOS: usize = 1_048_575;

impl<'a> Decode<'a> for TsVector<'a> {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::TSVECTOR
    }

    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::TSVECTOR], false)?;
        match value.format {
            Format::Text => {
                let s = std::str::from_utf8(bytes).map_err(|_| super::err_invalid_utf8())?;
                Ok(Self::Text(s))
            }
            Format::Binary => {
                let (&count_bytes, body) = bytes
                    .split_first_chunk::<4>()
                    .ok_or_else(|| err_invalid("truncated tsvector header"))?;
                let count = usize::try_from(i32::from_be_bytes(count_bytes))
                    .map_err(|_| err_invalid("invalid tsvector lexeme count"))?;
                let mut data_len = 0_usize;
                let mut rest = body;
                for _ in 0..count {
                    let cstr = CStr::from_bytes_until_nul(rest)
                        .map_err(|_| err_invalid("missing NUL in tsvector lexeme"))?;
                    let word_bytes = cstr.to_bytes();
                    if word_bytes.is_empty() {
                        return Err(err_invalid("empty tsvector lexeme"));
                    }
                    if word_bytes.len() > TS_MAX_STRLEN {
                        return Err(err_invalid("tsvector lexeme exceeds MAXSTRLEN"));
                    }
                    let _ = cstr.to_str().map_err(|_| super::err_invalid_utf8())?;
                    let after_nul = rest
                        .get(cstr.to_bytes_with_nul().len()..)
                        .ok_or_else(|| err_invalid("truncated tsvector lexeme"))?;
                    let (&pos_count_bytes, after_count) = after_nul
                        .split_first_chunk::<2>()
                        .ok_or_else(|| err_invalid("truncated tsvector position count"))?;
                    let pos_count = usize::from(u16::from_be_bytes(pos_count_bytes));
                    if pos_count > 256 {
                        return Err(err_invalid("too many tsvector positions"));
                    }
                    data_len = data_len
                        .checked_add(word_bytes.len())
                        .ok_or_else(|| err_invalid("tsvector data exceeds MAXSTRPOS"))?;
                    if pos_count > 0 {
                        // PostgreSQL tsvectorrecv 在附带位置列表时先做 2 字节对齐，再存储 uint16 长度与位置数组。
                        let aligned = data_len
                            .checked_add(1)
                            .ok_or_else(|| err_invalid("tsvector data exceeds MAXSTRPOS"))?
                            & !1_usize;
                        data_len = aligned
                            .checked_add((pos_count + 1) * 2)
                            .ok_or_else(|| err_invalid("tsvector data exceeds MAXSTRPOS"))?;
                    }
                    if data_len > TS_MAX_STRPOS {
                        return Err(err_invalid("tsvector data exceeds MAXSTRPOS"));
                    }
                    let (positions, next) = after_count
                        .split_at_checked(pos_count * 2)
                        .ok_or_else(|| err_invalid("truncated tsvector positions"))?;
                    let mut previous = 0;
                    for pair in positions.as_chunks::<2>().0 {
                        let position = u16::from_be_bytes(*pair) & 0x3fff;
                        if position <= previous {
                            return Err(err_invalid(
                                "tsvector positions must be positive and strictly increasing",
                            ));
                        }
                        previous = position;
                    }
                    rest = next;
                }
                if !rest.is_empty() {
                    return Err(err_invalid("trailing bytes in tsvector"));
                }
                Ok(Self::Binary(BinaryTsVector {
                    lexeme_count: count,
                    raw: bytes,
                }))
            }
        }
    }
}

impl<'a> Decode<'a> for TsQuery<'a> {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::TSQUERY
    }

    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::TSQUERY], false)?;
        match value.format {
            Format::Text => {
                let s = std::str::from_utf8(bytes).map_err(|_| super::err_invalid_utf8())?;
                Ok(Self::Text(s))
            }
            Format::Binary => {
                let (&count_bytes, mut rest) = bytes
                    .split_first_chunk::<4>()
                    .ok_or_else(|| err_invalid("truncated tsquery header"))?;
                let item_count = usize::try_from(i32::from_be_bytes(count_bytes))
                    .map_err(|_| err_invalid("invalid tsquery item count"))?;
                // 线格式以根开头。叶子填满一个子节点，一元操作符保持缺额，二元操作符净增一个缺额。
                let mut missing = usize::from(item_count != 0);
                let mut operand_bytes = 0_usize;
                for _ in 0..item_count {
                    if missing == 0 {
                        return Err(err_invalid("multiple roots in tsquery"));
                    }
                    let (&kind, after_kind) = rest
                        .split_first()
                        .ok_or_else(|| err_invalid("truncated tsquery item"))?;
                    match kind {
                        // QI_VAL（1）：权重（1 字节）+ 前缀标记（1 字节）+ NUL 结尾词条。
                        1 => {
                            let (&[weight, prefix], after_hdr) = after_kind
                                .split_first_chunk::<2>()
                                .ok_or_else(|| err_invalid("truncated tsquery val header"))?;
                            if weight > 0x0f || prefix > 1 {
                                return Err(err_invalid("invalid tsquery operand flags"));
                            }
                            let cstr = CStr::from_bytes_until_nul(after_hdr)
                                .map_err(|_| err_invalid("missing NUL in tsquery value"))?;
                            let word_bytes = cstr.to_bytes();
                            if word_bytes.is_empty() {
                                return Err(err_invalid("empty tsquery operand"));
                            }
                            if word_bytes.len() > TS_MAX_STRLEN {
                                return Err(err_invalid("tsquery operand exceeds MAXSTRLEN"));
                            }
                            let with_nul_len = cstr.to_bytes_with_nul().len();
                            operand_bytes =
                                operand_bytes.checked_add(with_nul_len).ok_or_else(|| {
                                    err_invalid("tsquery operand storage exceeds MAXSTRPOS")
                                })?;
                            if operand_bytes > TS_MAX_STRPOS {
                                return Err(err_invalid(
                                    "tsquery operand storage exceeds MAXSTRPOS",
                                ));
                            }
                            let _ = cstr.to_str().map_err(|_| super::err_invalid_utf8())?;
                            rest = after_hdr
                                .get(with_nul_len..)
                                .ok_or_else(|| err_invalid("truncated tsquery value"))?;
                            missing -= 1;
                        }
                        // QI_OPR（2）：操作符（1 字节），当 OP_PHRASE = 4 时额外附带距离（2 字节）。
                        2 => {
                            let (&oper, after_oper) = after_kind
                                .split_first()
                                .ok_or_else(|| err_invalid("truncated tsquery operator"))?;
                            if oper == 4 {
                                let (&distance, next) = after_oper
                                    .split_first_chunk::<2>()
                                    .ok_or_else(|| err_invalid("truncated tsquery phrase dist"))?;
                                if u16::from_be_bytes(distance) > (1 << 14) {
                                    return Err(err_invalid("invalid tsquery phrase distance"));
                                }
                                rest = next;
                            } else if matches!(oper, 1..=3) {
                                rest = after_oper;
                            } else {
                                return Err(err_invalid("invalid tsquery operator code"));
                            }
                            if oper != 1 {
                                // 每个操作符至少消耗两个载荷字节，缺额总数受切片长度约束。
                                missing += 1;
                            }
                        }
                        _ => return Err(err_invalid("invalid tsquery node kind")),
                    }
                }
                if !rest.is_empty() {
                    return Err(err_invalid("trailing bytes in tsquery"));
                }
                if missing != 0 {
                    return Err(err_invalid("missing tsquery operand"));
                }
                Ok(Self::Binary(BinaryTsQuery {
                    item_count,
                    raw: bytes,
                }))
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn network_ord_matches_postgresql_network_cmp_and_eq() {
        let ordered = [
            Network::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0, false).unwrap(),
            Network::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0, true).unwrap(),
            Network::new(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), 0, false).unwrap(),
            Network::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 16, false).unwrap(),
            Network::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24, false).unwrap(),
            Network::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24, true).unwrap(),
            Network::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24, false).unwrap(),
            Network::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 0)), 24, true).unwrap(),
            Network::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, false).unwrap(),
            Network::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 9, 0, 0, 0, 1)),
                32,
                false,
            )
            .unwrap(),
            Network::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)),
                64,
                true,
            )
            .unwrap(),
            Network::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                128,
                false,
            )
            .unwrap(),
        ];

        for (i, a) in ordered.iter().enumerate() {
            assert_eq!(a.cmp(a), Ordering::Equal);
            for (j, b) in ordered.iter().enumerate() {
                let expected = i.cmp(&j);
                assert_eq!(a.cmp(b), expected, "{a:?} vs {b:?}");
                assert_eq!(a.partial_cmp(b), Some(expected));
                assert_eq!((a == b), (expected == Ordering::Equal));
            }
        }
    }

    #[test]
    fn tsvector_and_tsquery_enforce_maxstrlen_and_maxstrpos() {
        let build_tsvector = |words: &[(&[u8], u16)]| -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&i32::try_from(words.len()).unwrap().to_be_bytes());
            for &(w, pos_count) in words {
                buf.extend_from_slice(w);
                buf.push(0);
                buf.extend_from_slice(&pos_count.to_be_bytes());
                for p in 1..=pos_count {
                    buf.extend_from_slice(&p.to_be_bytes());
                }
            }
            buf
        };

        let ok_word = vec![b'a'; TS_MAX_STRLEN];
        let ok_vec = build_tsvector(&[(&ok_word, 0)]);
        assert!(
            TsVector::decode(RawValue {
                oid: Oid::TSVECTOR,
                format: Format::Binary,
                bytes: Some(&ok_vec),
            })
            .is_ok()
        );

        let long_word = vec![b'a'; TS_MAX_STRLEN + 1];
        let long_vec = build_tsvector(&[(&long_word, 0)]);
        assert!(matches!(
            TsVector::decode(RawValue {
                oid: Oid::TSVECTOR,
                format: Format::Binary,
                bytes: Some(&long_vec),
            }),
            Err(CodecError::Invalid("tsvector lexeme exceeds MAXSTRLEN"))
        ));

        // 构造恰好填满 MAXSTRPOS（1_048_575 = 512 * 2047 + 511）的二进制 tsvector，再追加 1 字节验证超限拒绝。
        let chunk_word = vec![b'x'; TS_MAX_STRLEN];
        let rem_word = vec![b'y'; TS_MAX_STRPOS % TS_MAX_STRLEN];
        let mut exact_entries: Vec<(&[u8], u16)> =
            vec![(chunk_word.as_slice(), 0); TS_MAX_STRPOS / TS_MAX_STRLEN];
        exact_entries.push((rem_word.as_slice(), 0));
        let exact_vec = build_tsvector(&exact_entries);
        assert!(
            TsVector::decode(RawValue {
                oid: Oid::TSVECTOR,
                format: Format::Binary,
                bytes: Some(&exact_vec),
            })
            .is_ok()
        );

        let mut over_entries = exact_entries;
        over_entries.push((b"z", 0));
        let over_vec = build_tsvector(&over_entries);
        assert!(matches!(
            TsVector::decode(RawValue {
                oid: Oid::TSVECTOR,
                format: Format::Binary,
                bytes: Some(&over_vec),
            }),
            Err(CodecError::Invalid("tsvector data exceeds MAXSTRPOS"))
        ));

        let build_and_tsquery = |operands: &[&[u8]]| -> Vec<u8> {
            let item_count = operands.len() * 2 - 1;
            let mut buf = Vec::new();
            buf.extend_from_slice(&i32::try_from(item_count).unwrap().to_be_bytes());
            for _ in 0..operands.len().saturating_sub(1) {
                buf.extend_from_slice(&[2, 2]);
            }
            for &op in operands {
                buf.extend_from_slice(&[1, 0, 0]);
                buf.extend_from_slice(op);
                buf.push(0);
            }
            buf
        };

        let ok_q = build_and_tsquery(&[&ok_word]);
        assert!(
            TsQuery::decode(RawValue {
                oid: Oid::TSQUERY,
                format: Format::Binary,
                bytes: Some(&ok_q),
            })
            .is_ok()
        );

        let long_q = build_and_tsquery(&[&long_word]);
        assert!(matches!(
            TsQuery::decode(RawValue {
                oid: Oid::TSQUERY,
                format: Format::Binary,
                bytes: Some(&long_q),
            }),
            Err(CodecError::Invalid("tsquery operand exceeds MAXSTRLEN"))
        ));

        // 每个 2047 字节操作数含 NUL 占 2048 字节；511 * 2048 = 1_046_528，剩余 2047 字节（2046 字符 + 1 NUL）恰好达到 1_048_575。
        let tail_ok = vec![b'q'; 2046];
        let mut q_ops: Vec<&[u8]> = vec![ok_word.as_slice(); 511];
        q_ops.push(tail_ok.as_slice());
        let exact_q = build_and_tsquery(&q_ops);
        assert!(
            TsQuery::decode(RawValue {
                oid: Oid::TSQUERY,
                format: Format::Binary,
                bytes: Some(&exact_q),
            })
            .is_ok()
        );

        q_ops.pop();
        q_ops.push(ok_word.as_slice());
        let over_q = build_and_tsquery(&q_ops);
        assert!(matches!(
            TsQuery::decode(RawValue {
                oid: Oid::TSQUERY,
                format: Format::Binary,
                bytes: Some(&over_q),
            }),
            Err(CodecError::Invalid(
                "tsquery operand storage exceeds MAXSTRPOS"
            ))
        ));
    }

    #[test]
    fn bool_and_u64_id_decoders_accept_standard_literals_and_reject_invalid() {
        for truthy in [
            "t", "T", "true", "True", "TRUE", "yes", "YES", "on", "On", "1",
        ] {
            let v = bool::decode(RawValue {
                oid: Oid::BOOL,
                format: Format::Text,
                bytes: Some(truthy.as_bytes()),
            })
            .unwrap();
            assert!(v, "{truthy}");
        }
        for falsy in [
            "f", "F", "false", "False", "FALSE", "no", "NO", "off", "Off", "0",
        ] {
            let v = bool::decode(RawValue {
                oid: Oid::BOOL,
                format: Format::Text,
                bytes: Some(falsy.as_bytes()),
            })
            .unwrap();
            assert!(!v, "{falsy}");
        }
        assert!(matches!(
            bool::decode(RawValue {
                oid: Oid::BOOL,
                format: Format::Text,
                bytes: Some(b"maybe"),
            }),
            Err(CodecError::Invalid("invalid text bool payload"))
        ));
        assert!(matches!(
            bool::decode(RawValue {
                oid: Oid::BOOL,
                format: Format::Text,
                bytes: Some(&[0xff]),
            }),
            Err(CodecError::InvalidUtf8)
        ));

        assert_eq!(
            Oid8::decode(RawValue {
                oid: Oid::OID8,
                format: Format::Text,
                bytes: Some(b"18446744073709551615"),
            })
            .unwrap(),
            Oid8(u64::MAX)
        );
        assert_eq!(
            Xid8::decode(RawValue {
                oid: Oid::XID8,
                format: Format::Binary,
                bytes: Some(&42_u64.to_be_bytes()),
            })
            .unwrap(),
            Xid8(42)
        );
        assert!(matches!(
            Oid8::decode(RawValue {
                oid: Oid::OID8,
                format: Format::Binary,
                bytes: Some(&[1, 2, 3]),
            }),
            Err(CodecError::Invalid("invalid oid8 binary length"))
        ));
        assert!(matches!(
            Xid8::decode(RawValue {
                oid: Oid::XID8,
                format: Format::Binary,
                bytes: Some(&[1, 2, 3]),
            }),
            Err(CodecError::Invalid("invalid xid8 binary length"))
        ));
    }
}
