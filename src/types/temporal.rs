//! PostgreSQL 日期时间类型（`date`/`time`/`timetz`/`timestamp`/`timestamptz`/`interval`）
//! 及可选 `jiff` 1.x 零分配适配器。

use super::{CodecError, Decode, Format, Oid, Parameter, RawValue, err_invalid};

const PG_DATE_POS_INF: i32 = i32::MAX;
const PG_DATE_NEG_INF: i32 = i32::MIN;
const PG_TIMESTAMP_POS_INF: i64 = i64::MAX;
const PG_TIMESTAMP_NEG_INF: i64 = i64::MIN;
// PostgreSQL 的可表示区间以其纪元为原点，上界不含在内。界值来自服务端 datatype/timestamp.h。
const PG_MIN_DATE_DAYS: i32 = -2_451_545;
const PG_END_DATE_DAYS: i32 = 2_147_483_494 - 2_451_545;
const PG_MIN_TIMESTAMP_MICROS: i64 = -211_813_488_000_000_000;
const PG_END_TIMESTAMP_MICROS: i64 = 9_223_371_331_200_000_000;
const MAX_TIME_MICROS: i64 = 86_400_000_000;
const MAX_TZ_OFFSET_SECS: i32 = 15 * 3600 + 59 * 60 + 59;

/// PostgreSQL `date`（以 `2000-01-01` 为 0 的有符号天数，支持正负无穷）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PgDate {
    /// 早于一切有限日期的负无穷日期（`-infinity`，线协议哨兵 `i32::MIN`）。
    NegativeInfinity,
    /// 距离 PostgreSQL 纪元 `2000-01-01` 的有符号天数。
    Finite(i32),
    /// 晚于一切有限日期的正无穷日期（`infinity`，线协议哨兵 `i32::MAX`）。
    PositiveInfinity,
}

impl PgDate {
    /// 构造有限日期。
    #[must_use]
    #[inline]
    pub const fn finite(days: i32) -> Self {
        Self::Finite(days)
    }

    /// 校验有限日期落在 PostgreSQL 支持的日期区间内。
    #[inline]
    pub const fn validate(self) -> Result<Self, CodecError> {
        if let Self::Finite(days) = self
            && (days < PG_MIN_DATE_DAYS || days >= PG_END_DATE_DAYS)
        {
            return Err(err_invalid("finite date outside PostgreSQL range"));
        }
        Ok(self)
    }

    #[inline]
    fn to_wire_i32(self) -> Result<i32, CodecError> {
        match self.validate()? {
            Self::NegativeInfinity => Ok(PG_DATE_NEG_INF),
            Self::Finite(days) => Ok(days),
            Self::PositiveInfinity => Ok(PG_DATE_POS_INF),
        }
    }
}

impl<'a> Decode<'a> for PgDate {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::DATE && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::DATE], true)?;
        let chunk: [u8; 4] = bytes
            .try_into()
            .map_err(|_| err_invalid("invalid date binary length"))?;
        match i32::from_be_bytes(chunk) {
            PG_DATE_NEG_INF => Ok(Self::NegativeInfinity),
            PG_DATE_POS_INF => Ok(Self::PositiveInfinity),
            days => Self::Finite(days).validate(),
        }
    }
}

impl TryFrom<PgDate> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: PgDate) -> Result<Self, Self::Error> {
        Ok(Parameter::inline_binary(
            Oid::DATE,
            &value.to_wire_i32()?.to_be_bytes(),
        ))
    }
}

impl TryFrom<Option<PgDate>> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: Option<PgDate>) -> Result<Self, Self::Error> {
        match value {
            Some(v) => Self::try_from(v),
            None => Ok(Self::null(Oid::DATE)),
        }
    }
}

/// PostgreSQL `time`（自午夜起的微秒数，合法范围 `0..=86_400_000_000`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgTime(pub i64);

impl PgTime {
    /// 校验范围合法性。
    #[inline]
    pub const fn validate(self) -> Result<Self, CodecError> {
        if self.0 < 0 || self.0 > MAX_TIME_MICROS {
            return Err(err_invalid("PgTime microseconds out of range"));
        }
        Ok(self)
    }
}

impl<'a> Decode<'a> for PgTime {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::TIME && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::TIME], true)?;
        let chunk: [u8; 8] = bytes
            .try_into()
            .map_err(|_| err_invalid("invalid time binary length"))?;
        Self(i64::from_be_bytes(chunk)).validate()
    }
}

impl TryFrom<PgTime> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: PgTime) -> Result<Self, Self::Error> {
        let valid = value.validate()?;
        Ok(Parameter::inline_binary(Oid::TIME, &valid.0.to_be_bytes()))
    }
}

impl TryFrom<Option<PgTime>> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: Option<PgTime>) -> Result<Self, Self::Error> {
        match value {
            Some(v) => Self::try_from(v),
            None => Ok(Self::null(Oid::TIME)),
        }
    }
}

/// PostgreSQL `timetz`（自午夜起微秒数 + 西向为正的时区偏移秒数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PgTimeTz {
    /// 自午夜起微秒数（`0..=86_400_000_000`）。
    pub micros: i64,
    /// PostgreSQL 协议时区偏移秒数（UTC 以西为正，以东为负）。
    pub zone_offset_secs: i32,
}

impl PgTimeTz {
    /// 校验时间与时区偏移范围。
    #[inline]
    pub const fn validate(self) -> Result<Self, CodecError> {
        if self.micros < 0 || self.micros > MAX_TIME_MICROS {
            return Err(err_invalid("timetz microseconds out of range"));
        }
        if self.zone_offset_secs < -MAX_TZ_OFFSET_SECS || self.zone_offset_secs > MAX_TZ_OFFSET_SECS
        {
            return Err(err_invalid("timetz zone offset out of range"));
        }
        Ok(self)
    }
}

impl<'a> Decode<'a> for PgTimeTz {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::TIMETZ && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::TIMETZ], true)?;
        let (&[m0, m1, m2, m3, m4, m5, m6, m7, z0, z1, z2, z3], tail) = bytes
            .split_first_chunk::<12>()
            .ok_or_else(|| err_invalid("invalid timetz binary length"))?;
        if !tail.is_empty() {
            return Err(err_invalid("invalid timetz binary length"));
        }
        Self {
            micros: i64::from_be_bytes([m0, m1, m2, m3, m4, m5, m6, m7]),
            zone_offset_secs: i32::from_be_bytes([z0, z1, z2, z3]),
        }
        .validate()
    }
}

impl TryFrom<PgTimeTz> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: PgTimeTz) -> Result<Self, Self::Error> {
        let valid = value.validate()?;
        let [m0, m1, m2, m3, m4, m5, m6, m7] = valid.micros.to_be_bytes();
        let [z0, z1, z2, z3] = valid.zone_offset_secs.to_be_bytes();
        let buf = [m0, m1, m2, m3, m4, m5, m6, m7, z0, z1, z2, z3];
        Ok(Parameter::inline_binary(Oid::TIMETZ, &buf))
    }
}

impl TryFrom<Option<PgTimeTz>> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: Option<PgTimeTz>) -> Result<Self, Self::Error> {
        match value {
            Some(v) => Self::try_from(v),
            None => Ok(Self::null(Oid::TIMETZ)),
        }
    }
}

/// PostgreSQL `timestamp`（以 `2000-01-01 00:00:00` 为 0 的微秒数，支持正负无穷）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PgTimestamp {
    /// 早于一切有限时间点的负无穷时间戳（`-infinity`，线协议哨兵 `i64::MIN`）。
    NegativeInfinity,
    /// 距离 PostgreSQL 纪元 `2000-01-01 00:00:00` 的有符号微秒数。
    Finite(i64),
    /// 晚于一切有限时间点的正无穷时间戳（`infinity`，线协议哨兵 `i64::MAX`）。
    PositiveInfinity,
}

impl PgTimestamp {
    /// 构造有限时间戳。
    #[must_use]
    #[inline]
    pub const fn finite(micros: i64) -> Self {
        Self::Finite(micros)
    }

    /// 校验有限时间戳落在 PostgreSQL 支持的微秒区间内。
    #[inline]
    pub const fn validate(self) -> Result<Self, CodecError> {
        if let Self::Finite(us) = self
            && (us < PG_MIN_TIMESTAMP_MICROS || us >= PG_END_TIMESTAMP_MICROS)
        {
            return Err(err_invalid("finite timestamp outside PostgreSQL range"));
        }
        Ok(self)
    }

    #[inline]
    fn from_wire_i64(value: i64) -> Result<Self, CodecError> {
        match value {
            PG_TIMESTAMP_NEG_INF => Ok(Self::NegativeInfinity),
            PG_TIMESTAMP_POS_INF => Ok(Self::PositiveInfinity),
            us => Self::Finite(us).validate(),
        }
    }

    #[inline]
    fn to_wire_i64(self) -> Result<i64, CodecError> {
        match self.validate()? {
            Self::NegativeInfinity => Ok(PG_TIMESTAMP_NEG_INF),
            Self::Finite(us) => Ok(us),
            Self::PositiveInfinity => Ok(PG_TIMESTAMP_POS_INF),
        }
    }
}

impl<'a> Decode<'a> for PgTimestamp {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::TIMESTAMP && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::TIMESTAMP], true)?;
        let chunk: [u8; 8] = bytes
            .try_into()
            .map_err(|_| err_invalid("invalid timestamp binary length"))?;
        Self::from_wire_i64(i64::from_be_bytes(chunk))
    }
}

impl TryFrom<PgTimestamp> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: PgTimestamp) -> Result<Self, Self::Error> {
        Ok(Parameter::inline_binary(
            Oid::TIMESTAMP,
            &value.to_wire_i64()?.to_be_bytes(),
        ))
    }
}

impl TryFrom<Option<PgTimestamp>> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: Option<PgTimestamp>) -> Result<Self, Self::Error> {
        match value {
            Some(v) => Self::try_from(v),
            None => Ok(Self::null(Oid::TIMESTAMP)),
        }
    }
}

/// PostgreSQL `timestamptz`（以 `2000-01-01T00:00:00Z` 为 0 的有符号微秒偏移，支持正负无穷）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PgTimestampTz {
    /// 早于一切有限时间点的负无穷带时区时间戳（`-infinity`，线协议哨兵 `i64::MIN`）。
    NegativeInfinity,
    /// 距离 PostgreSQL 纪元（`2000-01-01T00:00:00Z`）的有符号微秒偏移。
    Finite(i64),
    /// 晚于一切有限时间点的正无穷带时区时间戳（`infinity`，线协议哨兵 `i64::MAX`）。
    PositiveInfinity,
}

impl PgTimestampTz {
    /// 构造有限带时区时间戳。
    #[must_use]
    #[inline]
    pub const fn finite(micros: i64) -> Self {
        Self::Finite(micros)
    }

    /// 校验有限时间戳落在 PostgreSQL 支持的微秒区间内。
    #[inline]
    pub const fn validate(self) -> Result<Self, CodecError> {
        if let Self::Finite(us) = self
            && (us < PG_MIN_TIMESTAMP_MICROS || us >= PG_END_TIMESTAMP_MICROS)
        {
            return Err(err_invalid("finite timestamptz outside PostgreSQL range"));
        }
        Ok(self)
    }

    #[inline]
    fn from_wire_i64(value: i64) -> Result<Self, CodecError> {
        match value {
            PG_TIMESTAMP_NEG_INF => Ok(Self::NegativeInfinity),
            PG_TIMESTAMP_POS_INF => Ok(Self::PositiveInfinity),
            us => Self::Finite(us).validate(),
        }
    }

    #[inline]
    fn to_wire_i64(self) -> Result<i64, CodecError> {
        match self.validate()? {
            Self::NegativeInfinity => Ok(PG_TIMESTAMP_NEG_INF),
            Self::Finite(us) => Ok(us),
            Self::PositiveInfinity => Ok(PG_TIMESTAMP_POS_INF),
        }
    }
}

impl From<PgTimestamp> for PgTimestampTz {
    #[inline]
    fn from(value: PgTimestamp) -> Self {
        match value {
            PgTimestamp::NegativeInfinity => Self::NegativeInfinity,
            PgTimestamp::Finite(micros) => Self::Finite(micros),
            PgTimestamp::PositiveInfinity => Self::PositiveInfinity,
        }
    }
}

impl From<PgTimestampTz> for PgTimestamp {
    #[inline]
    fn from(value: PgTimestampTz) -> Self {
        match value {
            PgTimestampTz::NegativeInfinity => Self::NegativeInfinity,
            PgTimestampTz::Finite(micros) => Self::Finite(micros),
            PgTimestampTz::PositiveInfinity => Self::PositiveInfinity,
        }
    }
}

impl<'a> Decode<'a> for PgTimestampTz {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::TIMESTAMPTZ && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::TIMESTAMPTZ], true)?;
        let chunk: [u8; 8] = bytes
            .try_into()
            .map_err(|_| err_invalid("invalid timestamptz binary length"))?;
        Self::from_wire_i64(i64::from_be_bytes(chunk))
    }
}

impl TryFrom<PgTimestampTz> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: PgTimestampTz) -> Result<Self, Self::Error> {
        Ok(Parameter::inline_binary(
            Oid::TIMESTAMPTZ,
            &value.to_wire_i64()?.to_be_bytes(),
        ))
    }
}

impl TryFrom<Option<PgTimestampTz>> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: Option<PgTimestampTz>) -> Result<Self, Self::Error> {
        match value {
            Some(v) => Self::try_from(v),
            None => Ok(Self::null(Oid::TIMESTAMPTZ)),
        }
    }
}

/// PostgreSQL `interval`（16 字节：8 字节微秒 + 4 字节天数 + 4 字节月数，支持正负无穷）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PgInterval {
    /// 负无穷时间间隔（`-infinity`，线协议哨兵 `(i64::MIN, i32::MIN, i32::MIN)`）。
    NegativeInfinity,
    /// 有限时间间隔。
    Finite {
        /// 微秒部分。
        micros: i64,
        /// 天数部分。
        days: i32,
        /// 月数部分。
        months: i32,
    },
    /// 正无穷时间间隔（`infinity`，线协议哨兵 `(i64::MAX, i32::MAX, i32::MAX)`）。
    PositiveInfinity,
}

impl PgInterval {
    /// 构造有限时间间隔。
    #[must_use]
    #[inline]
    pub const fn finite(micros: i64, days: i32, months: i32) -> Self {
        Self::Finite {
            micros,
            days,
            months,
        }
    }

    /// 校验有限时间间隔不占用无穷大哨兵且各分量不触发有符号最小值取反溢出。
    #[inline]
    pub const fn validate(self) -> Result<Self, CodecError> {
        if let Self::Finite {
            micros,
            days,
            months,
        } = self
            && (micros == i64::MIN
                || days == i32::MIN
                || months == i32::MIN
                || (micros == i64::MAX && days == i32::MAX && months == i32::MAX))
        {
            return Err(err_invalid("finite interval outside PostgreSQL range"));
        }
        Ok(self)
    }

    #[inline]
    fn to_wire_bytes(self) -> Result<[u8; 16], CodecError> {
        let (micros, days, months) = match self.validate()? {
            Self::NegativeInfinity => (i64::MIN, i32::MIN, i32::MIN),
            Self::Finite {
                micros,
                days,
                months,
            } => (micros, days, months),
            Self::PositiveInfinity => (i64::MAX, i32::MAX, i32::MAX),
        };
        let [m0, m1, m2, m3, m4, m5, m6, m7] = micros.to_be_bytes();
        let [d0, d1, d2, d3] = days.to_be_bytes();
        let [mo0, mo1, mo2, mo3] = months.to_be_bytes();
        Ok([
            m0, m1, m2, m3, m4, m5, m6, m7, d0, d1, d2, d3, mo0, mo1, mo2, mo3,
        ])
    }
}

impl<'a> Decode<'a> for PgInterval {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::INTERVAL && format == Format::Binary
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::INTERVAL], true)?;
        let (&chunk, tail) = bytes
            .split_first_chunk::<16>()
            .ok_or_else(|| err_invalid("invalid interval binary length"))?;
        if !tail.is_empty() {
            return Err(err_invalid("invalid interval binary length"));
        }
        let micros = i64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let days = i32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
        let months = i32::from_be_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
        match (micros, days, months) {
            (i64::MIN, i32::MIN, i32::MIN) => Ok(Self::NegativeInfinity),
            (i64::MAX, i32::MAX, i32::MAX) => Ok(Self::PositiveInfinity),
            _ => Self::Finite {
                micros,
                days,
                months,
            }
            .validate(),
        }
    }
}

impl TryFrom<PgInterval> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: PgInterval) -> Result<Self, Self::Error> {
        Ok(Parameter::inline_binary(
            Oid::INTERVAL,
            &value.to_wire_bytes()?,
        ))
    }
}

impl TryFrom<Option<PgInterval>> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: Option<PgInterval>) -> Result<Self, Self::Error> {
        match value {
            Some(v) => Self::try_from(v),
            None => Ok(Self::null(Oid::INTERVAL)),
        }
    }
}

// ============================================================================
// 可选 `jiff` 1.x 零分配适配器
// ============================================================================

#[cfg(feature = "jiff")]
mod jiff_compat {
    use ::jiff::{
        Timestamp,
        civil::{Date, DateTime, Time},
    };

    use super::{
        CodecError, Decode, Format, MAX_TIME_MICROS, Oid, Parameter, PgDate, PgTime, PgTimestamp,
        PgTimestampTz, RawValue, err_invalid,
    };

    const PG_EPOCH_UNIX_SECONDS: i64 = 946_684_800;
    const MICROS_PER_SECOND: i64 = 1_000_000;
    const PG_EPOCH_UNIX_MICROS: i64 = PG_EPOCH_UNIX_SECONDS * MICROS_PER_SECOND;
    const SECONDS_PER_DAY: i64 = 86_400;
    const MICROS_PER_DAY: i64 = SECONDS_PER_DAY * MICROS_PER_SECOND;

    /// Howard Hinnant 公历到距离 `2000-01-01` 天数的无循环整数映射（以 `2000-03-01` 为 400 年纪元零点）。
    #[inline]
    fn days_from_civil_date(value: Date) -> i32 {
        let month = value.month();
        let y = i32::from(value.year()) - i32::from(month <= 2) - 2000;
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400).cast_unsigned();
        let m = i32::from(month).cast_unsigned();
        let d = i32::from(value.day()).cast_unsigned();
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe.cast_signed() + 60
    }

    #[inline]
    fn encode_timestamp(value: Timestamp) -> Result<PgTimestamp, CodecError> {
        if value.subsec_nanosecond() % 1_000 != 0 {
            return Err(err_invalid("PostgreSQL requires microsecond precision"));
        }
        let micros = value
            .as_microsecond()
            .checked_sub(PG_EPOCH_UNIX_MICROS)
            .ok_or_else(|| err_invalid("timestamp exceeds wire range"))?;
        Ok(PgTimestamp::Finite(micros))
    }

    #[inline]
    fn decode_timestamp(value: PgTimestamp) -> Result<Timestamp, CodecError> {
        let PgTimestamp::Finite(micros) = value else {
            return Err(err_invalid("jiff cannot represent an infinite timestamp"));
        };
        let unix_micros = micros
            .checked_add(PG_EPOCH_UNIX_MICROS)
            .ok_or_else(|| err_invalid("timestamp exceeds jiff range"))?;
        Timestamp::from_microsecond(unix_micros)
            .map_err(|error| CodecError::Conversion(Box::new(error)))
    }

    #[inline]
    fn decode_civil_date(days: i32) -> Result<Date, CodecError> {
        // Howard Hinnant 无分支公历逆映射：直接在整数空间还原年月日（以 `2000-03-01` 为 400 年纪元零点），覆盖 -9999-01-01..=9999-12-31。
        let g = i64::from(days) - 60;
        let era = g.div_euclid(146_097);
        let doe = u32::try_from(g.rem_euclid(146_097)).unwrap_or(0);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = i64::from(yoe) + era * 400 + 2000;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = i8::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
        let month_u32 = if mp < 10 { mp + 3 } else { mp - 9 };
        let year_i64 = y + i64::from(month_u32 <= 2);
        let Ok(year) = i16::try_from(year_i64) else {
            // 超出 i16 年份时交由 Date::new 产生统一越界错误。
            return Date::new(i16::MAX, 12, 31)
                .and_then(|d| d.checked_add(::jiff::Span::new().days(2)))
                .map_err(|error| CodecError::Conversion(Box::new(error)));
        };
        let month = i8::try_from(month_u32).unwrap_or(1);
        Date::new(year, month, day).map_err(|error| CodecError::Conversion(Box::new(error)))
    }

    #[inline]
    fn encode_time_micros(value: Time) -> Result<i64, CodecError> {
        let subsec = value.subsec_nanosecond();
        if subsec % 1_000 != 0 {
            return Err(err_invalid("PostgreSQL requires microsecond precision"));
        }
        let seconds = i64::from(value.hour()) * 3600
            + i64::from(value.minute()) * 60
            + i64::from(value.second());
        Ok(seconds * MICROS_PER_SECOND + i64::from(subsec / 1_000))
    }

    #[inline]
    fn decode_time_micros(micros: i64) -> Result<Time, CodecError> {
        if micros == MAX_TIME_MICROS {
            return Err(err_invalid("jiff::civil::Time cannot represent 24:00:00"));
        }
        let micros_u64 = u64::try_from(micros).map_err(|_| err_invalid("PgTime out of range"))?;
        let total_secs = u32::try_from(micros_u64 / 1_000_000)
            .map_err(|_| err_invalid("PgTime hour out of range"))?;
        let subsec_micros = u32::try_from(micros_u64 % 1_000_000).unwrap_or(0);
        let hour =
            i8::try_from(total_secs / 3600).map_err(|_| err_invalid("PgTime hour out of range"))?;
        let rem_secs = total_secs % 3600;
        let minute =
            i8::try_from(rem_secs / 60).map_err(|_| err_invalid("PgTime minute out of range"))?;
        let second =
            i8::try_from(rem_secs % 60).map_err(|_| err_invalid("PgTime second out of range"))?;
        let nanos = i32::try_from(subsec_micros * 1_000)
            .map_err(|_| err_invalid("PgTime subsec out of range"))?;
        Time::new(hour, minute, second, nanos)
            .map_err(|error| CodecError::Conversion(Box::new(error)))
    }

    impl TryFrom<Date> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Date) -> Result<Self, Self::Error> {
            Parameter::try_from(PgDate::Finite(days_from_civil_date(value)))
        }
    }

    impl TryFrom<Option<Date>> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Option<Date>) -> Result<Self, Self::Error> {
            match value {
                Some(v) => Self::try_from(v),
                None => Ok(Self::null(Oid::DATE)),
            }
        }
    }

    impl<'a> Decode<'a> for Date {
        #[inline]
        fn accepts(oid: Oid, format: Format) -> bool {
            PgDate::accepts(oid, format)
        }

        #[inline]
        fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
            let PgDate::Finite(days) = PgDate::decode(value)? else {
                return Err(err_invalid("jiff::civil::Date cannot represent infinity"));
            };
            decode_civil_date(days)
        }
    }

    impl TryFrom<Time> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Time) -> Result<Self, Self::Error> {
            Parameter::try_from(PgTime(encode_time_micros(value)?))
        }
    }

    impl TryFrom<Option<Time>> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Option<Time>) -> Result<Self, Self::Error> {
            match value {
                Some(v) => Self::try_from(v),
                None => Ok(Self::null(Oid::TIME)),
            }
        }
    }

    impl<'a> Decode<'a> for Time {
        #[inline]
        fn accepts(oid: Oid, format: Format) -> bool {
            PgTime::accepts(oid, format)
        }

        #[inline]
        fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
            let PgTime(micros) = PgTime::decode(value)?;
            decode_time_micros(micros)
        }
    }

    impl TryFrom<DateTime> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: DateTime) -> Result<Self, Self::Error> {
            let day_secs = i64::from(days_from_civil_date(value.date())) * SECONDS_PER_DAY;
            let time_micros = encode_time_micros(value.time())?;
            let micros = day_secs
                .checked_mul(MICROS_PER_SECOND)
                .and_then(|d| d.checked_add(time_micros))
                .ok_or_else(|| err_invalid("timestamp exceeds wire range"))?;
            Parameter::try_from(PgTimestamp::Finite(micros))
        }
    }

    impl TryFrom<Option<DateTime>> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Option<DateTime>) -> Result<Self, Self::Error> {
            match value {
                Some(v) => Self::try_from(v),
                None => Ok(Self::null(Oid::TIMESTAMP)),
            }
        }
    }

    impl<'a> Decode<'a> for DateTime {
        #[inline]
        fn accepts(oid: Oid, format: Format) -> bool {
            PgTimestamp::accepts(oid, format)
        }

        #[inline]
        fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
            let PgTimestamp::Finite(micros) = PgTimestamp::decode(value)? else {
                return Err(err_invalid(
                    "jiff::civil::DateTime cannot represent infinity",
                ));
            };
            let days = i32::try_from(micros.div_euclid(MICROS_PER_DAY))
                .map_err(|_| err_invalid("timestamp exceeds jiff range"))?;
            let time_micros = micros.rem_euclid(MICROS_PER_DAY);
            Ok(Self::from_parts(
                decode_civil_date(days)?,
                decode_time_micros(time_micros)?,
            ))
        }
    }

    impl TryFrom<Timestamp> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Timestamp) -> Result<Self, Self::Error> {
            Parameter::try_from(PgTimestampTz::from(encode_timestamp(value)?))
        }
    }

    impl TryFrom<Option<Timestamp>> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Option<Timestamp>) -> Result<Self, Self::Error> {
            match value {
                Some(v) => Self::try_from(v),
                None => Ok(Self::null(Oid::TIMESTAMPTZ)),
            }
        }
    }

    impl<'a> Decode<'a> for Timestamp {
        #[inline]
        fn accepts(oid: Oid, format: Format) -> bool {
            PgTimestampTz::accepts(oid, format)
        }

        #[inline]
        fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
            decode_timestamp(PgTimestamp::from(PgTimestampTz::decode(value)?))
        }
    }
}
