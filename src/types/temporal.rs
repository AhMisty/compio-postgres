//! PostgreSQL 日期时间类型（`date`/`time`/`timetz`/`timestamp`/`timestamptz`/`interval`）
//! 及可选 `jiff` 1.x 零分配适配器。

use super::{CodecError, Decode, Format, Oid, Parameter, RawValue, TypedParameter, err_invalid};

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
    /// `-infinity`。
    NegativeInfinity,
    /// 距离 `2000-01-01` 的天数。
    Finite(i32),
    /// `infinity`。
    PositiveInfinity,
}

impl PgDate {
    /// 校验有限日期落在 PostgreSQL 支持的日期区间内。
    #[inline]
    pub fn validate(self) -> Result<Self, CodecError> {
        if let Self::Finite(days) = self
            && !(PG_MIN_DATE_DAYS..PG_END_DATE_DAYS).contains(&days)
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
    pub fn validate(self) -> Result<Self, CodecError> {
        if !(0..=MAX_TIME_MICROS).contains(&self.0) {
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
    pub fn validate(self) -> Result<Self, CodecError> {
        let _ = PgTime(self.micros).validate()?;
        if !(-MAX_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&self.zone_offset_secs) {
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
    /// `-infinity`。
    NegativeInfinity,
    /// 距离 `2000-01-01 00:00:00` 的微秒数。
    Finite(i64),
    /// `infinity`。
    PositiveInfinity,
}

impl PgTimestamp {
    /// 校验有限时间戳落在 PostgreSQL 支持的微秒区间内。
    #[inline]
    pub fn validate(self) -> Result<Self, CodecError> {
        if let Self::Finite(us) = self
            && !(PG_MIN_TIMESTAMP_MICROS..PG_END_TIMESTAMP_MICROS).contains(&us)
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

/// PostgreSQL `timestamptz`（以 `2000-01-01 00:00:00 UTC` 为 0 的微秒数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgTimestampTz(pub PgTimestamp);

impl PgTimestampTz {
    /// 校验有限时间戳落在 PostgreSQL 支持的微秒区间内。
    #[inline]
    pub fn validate(self) -> Result<Self, CodecError> {
        self.0.validate().map(Self)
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
        PgTimestamp::from_wire_i64(i64::from_be_bytes(chunk)).map(Self)
    }
}

impl TryFrom<PgTimestampTz> for Parameter<'_> {
    type Error = CodecError;
    #[inline]
    fn try_from(value: PgTimestampTz) -> Result<Self, Self::Error> {
        Ok(Parameter::inline_binary(
            Oid::TIMESTAMPTZ,
            &value.0.to_wire_i64()?.to_be_bytes(),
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

/// PostgreSQL `interval`（16 字节：8 字节微秒 + 4 字节天数 + 4 字节月数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PgInterval {
    /// 微秒部分。
    pub micros: i64,
    /// 天数部分。
    pub days: i32,
    /// 月数部分。
    pub months: i32,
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
        Ok(Self {
            micros: i64::from_be_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]),
            days: i32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
            months: i32::from_be_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]),
        })
    }
}

impl TypedParameter<'_> for PgInterval {
    const DEFAULT_OID: Oid = Oid::INTERVAL;
    #[inline]
    fn into_parameter(self) -> Parameter<'static> {
        let [m0, m1, m2, m3, m4, m5, m6, m7] = self.micros.to_be_bytes();
        let [d0, d1, d2, d3] = self.days.to_be_bytes();
        let [mo0, mo1, mo2, mo3] = self.months.to_be_bytes();
        let buf = [
            m0, m1, m2, m3, m4, m5, m6, m7, d0, d1, d2, d3, mo0, mo1, mo2, mo3,
        ];
        Parameter::inline_binary(Oid::INTERVAL, &buf)
    }
}

impl From<PgInterval> for Parameter<'_> {
    #[inline]
    fn from(value: PgInterval) -> Self {
        value.into_parameter()
    }
}

// ============================================================================
// 可选 `jiff` 1.x 零分配适配器
// ============================================================================

#[cfg(feature = "jiff")]
mod jiff_compat {
    use ::jiff::{
        SignedDuration, Timestamp,
        civil::{Date, DateTime, Time},
    };

    use super::{
        CodecError, Decode, Format, MAX_TIME_MICROS, Oid, Parameter, PgDate, PgTime, PgTimestamp,
        PgTimestampTz, RawValue, err_invalid,
    };

    const PG_EPOCH_DATE: Date = Date::constant(2000, 1, 1);
    const PG_EPOCH_UNIX_SECONDS: i64 = 946_684_800;
    const MICROS_PER_SECOND: i64 = 1_000_000;
    const PG_EPOCH_UNIX_MICROS: i64 = PG_EPOCH_UNIX_SECONDS * MICROS_PER_SECOND;
    const SECONDS_PER_DAY: i64 = 86_400;
    const MICROS_PER_DAY: i64 = SECONDS_PER_DAY * MICROS_PER_SECOND;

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
        // 直接在 civil 日历空间加减天数，完整覆盖 -9999-01-01..=9999-12-31（避免受 Timestamp::MAX 26 小时边界截断）。
        PG_EPOCH_DATE
            .checked_add(SignedDuration::from_secs(i64::from(days) * SECONDS_PER_DAY))
            .map_err(|error| CodecError::Conversion(Box::new(error)))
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
        let total_secs = micros / MICROS_PER_SECOND;
        let subsec_micros = micros % MICROS_PER_SECOND;
        let hour =
            i8::try_from(total_secs / 3600).map_err(|_| err_invalid("PgTime hour out of range"))?;
        let minute = i8::try_from((total_secs % 3600) / 60)
            .map_err(|_| err_invalid("PgTime minute out of range"))?;
        let second =
            i8::try_from(total_secs % 60).map_err(|_| err_invalid("PgTime second out of range"))?;
        let nanos = i32::try_from(subsec_micros * 1_000)
            .map_err(|_| err_invalid("PgTime subsec out of range"))?;
        Time::new(hour, minute, second, nanos)
            .map_err(|error| CodecError::Conversion(Box::new(error)))
    }

    impl TryFrom<Date> for Parameter<'_> {
        type Error = CodecError;
        #[inline]
        fn try_from(value: Date) -> Result<Self, Self::Error> {
            let secs = value.duration_since(PG_EPOCH_DATE).as_secs();
            let days = i32::try_from(secs / SECONDS_PER_DAY)
                .map_err(|_| err_invalid("date exceeds PostgreSQL range"))?;
            Parameter::try_from(PgDate::Finite(days))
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
            let day_secs = value.date().duration_since(PG_EPOCH_DATE).as_secs();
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
            Parameter::try_from(PgTimestampTz(encode_timestamp(value)?))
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
            decode_timestamp(PgTimestampTz::decode(value)?.0)
        }
    }
}
