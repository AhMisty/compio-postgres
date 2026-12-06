//! PostgreSQL `numeric` 单遍解码视图、格式化输出、十进制文本编码与内联定点整数编码。

use std::fmt;

use super::{
    CodecError, Decode, EncodedBuf, EncodedValue, Format, Oid, Parameter, RawValue, TypedParameter,
    add_length, check_storage_length,
};

const NUMERIC_HEADER_BYTES: usize = 8;
const MAX_SCALED_NUMERIC_BYTES: usize = NUMERIC_HEADER_BYTES + 11 * 2;
const POW10_U32: [u32; 4] = [1, 10, 100, 1_000];
const POW10_I128: [i128; 39] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000_000,
];

/// 128 字节栈上十进制格式化缓冲，将典型 `NumericView::fmt` 收敛为单次 `f.write_str` 分派。
struct NumericFmtBuf<'a, 'b> {
    out: &'a mut fmt::Formatter<'b>,
    buf: [u8; 128],
    len: usize,
}

impl<'a, 'b> NumericFmtBuf<'a, 'b> {
    #[inline]
    fn new(out: &'a mut fmt::Formatter<'b>) -> Self {
        Self {
            out,
            buf: [0_u8; 128],
            len: 0,
        }
    }

    #[inline]
    fn flush(&mut self) -> fmt::Result {
        if self.len > 0 {
            if let Some(slice) = self.buf.get(..self.len)
                && let Ok(text) = std::str::from_utf8(slice)
            {
                self.out.write_str(text)?;
            }
            self.len = 0;
        }
        Ok(())
    }

    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) -> fmt::Result {
        if self.len.saturating_add(bytes.len()) > self.buf.len() {
            self.flush()?;
            if bytes.len() > self.buf.len() {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    self.out.write_str(text)?;
                }
                return Ok(());
            }
        }
        let next = self.len.saturating_add(bytes.len());
        if let Some(dst) = self.buf.get_mut(self.len..next) {
            dst.copy_from_slice(bytes);
            self.len = next;
        }
        Ok(())
    }
}

/// 两位十进制 ASCII 查找表，消除基数 10000 组格式化中的逐位除模开销。
const DEC_PAIRS: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

#[inline]
fn dec_group(d: u16) -> [u8; 4] {
    let [b0, b1] = DEC_PAIRS
        .get(usize::from(d / 100))
        .copied()
        .unwrap_or(*b"00");
    let [b2, b3] = DEC_PAIRS
        .get(usize::from(d % 100))
        .copied()
        .unwrap_or(*b"00");
    [b0, b1, b2, b3]
}

impl NumericFmtBuf<'_, '_> {
    #[inline]
    fn push_first_group(&mut self, d: u16) -> fmt::Result {
        let [b0, b1, b2, b3] = dec_group(d);
        let slice: &[u8] = if d >= 1_000 {
            &[b0, b1, b2, b3]
        } else if d >= 100 {
            &[b1, b2, b3]
        } else if d >= 10 {
            &[b2, b3]
        } else {
            &[b3]
        };
        self.push_bytes(slice)
    }

    #[inline]
    fn push_group_prefix(&mut self, d: u16, emit: usize) -> fmt::Result {
        let group = dec_group(d);
        if let Some(slice) = group.get(..emit) {
            self.push_bytes(slice)?;
        }
        Ok(())
    }
}

/// `numeric` 符号及 PostgreSQL 三种非有限特殊值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NumericSign {
    /// 正数或零（线协议符号码 `0x0000`）。
    Positive,
    /// 负数（线协议符号码 `0x4000`）。
    Negative,
    /// 非数特殊值 `NaN`（线协议符号码 `0xc000`）。
    NaN,
    /// 正无穷特殊值 `Infinity`（线协议符号码 `0xd000`）。
    PositiveInfinity,
    /// 负无穷特殊值 `-Infinity`（线协议符号码 `0xf000`）。
    NegativeInfinity,
}

/// PostgreSQL `numeric` 二进制值的零拷贝借用视图。
///
/// 线格式依次为 `u16` 数位数、`i16` `weight`、`u16` 符号、`u16` `dscale`（显示小数位），
/// 随后每个数位为一个大端 `u16`（基数 `10000`）。视图省略首尾零组并保留有限数值的显示精度。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NumericView<'a> {
    sign: NumericSign,
    weight: i16,
    scale: u16,
    digits: &'a [[u8; 2]],
}

impl fmt::Debug for NumericView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NumericView")
            .field("sign", &self.sign)
            .field("weight", &self.weight)
            .field("scale", &self.scale)
            .field("digits", &self.digits.len())
            .finish()
    }
}

impl fmt::Display for NumericView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.sign {
            NumericSign::NaN => return f.write_str("NaN"),
            NumericSign::PositiveInfinity => return f.write_str("Infinity"),
            NumericSign::NegativeInfinity => return f.write_str("-Infinity"),
            NumericSign::Negative | NumericSign::Positive => {}
        }
        let mut out = NumericFmtBuf::new(f);
        if self.sign == NumericSign::Negative {
            out.push_bytes(b"-")?;
        }
        let mut digits = self.digits();
        let dscale = usize::from(self.scale);

        // 输出整数部分。
        if self.weight < 0 || digits.len() == 0 {
            out.push_bytes(b"0")?;
        } else {
            let int_groups = usize::try_from(self.weight).unwrap_or(0).saturating_add(1);
            let first = digits.next().unwrap_or(0);
            out.push_first_group(first)?;
            for _ in 1..int_groups {
                let d = digits.next().unwrap_or(0);
                out.push_group_prefix(d, 4)?;
            }
        }

        if dscale == 0 {
            return out.flush();
        }
        out.push_bytes(b".")?;

        // 计算小数点后前导零组数（当 weight < -1 时）。
        let mut remaining_chars = dscale;
        if self.weight < -1 {
            let leading_zero_groups = usize::try_from(-1_i32 - i32::from(self.weight)).unwrap_or(0);
            let mut zeros = leading_zero_groups.saturating_mul(4).min(remaining_chars);
            remaining_chars = remaining_chars.saturating_sub(zeros);
            const ZEROS_16: &[u8] = b"0000000000000000";
            while zeros > 0 {
                let n = zeros.min(ZEROS_16.len());
                if let Some(chunk) = ZEROS_16.get(..n) {
                    out.push_bytes(chunk)?;
                }
                zeros = zeros.saturating_sub(n);
            }
        }
        while remaining_chars > 0 {
            let d = digits.next().unwrap_or(0);
            let emit = remaining_chars.min(4);
            out.push_group_prefix(d, emit)?;
            remaining_chars = remaining_chars.saturating_sub(emit);
        }
        out.flush()
    }
}

impl<'a> NumericView<'a> {
    /// 符号与特殊值标识。
    #[must_use]
    #[inline]
    pub const fn sign(&self) -> NumericSign {
        self.sign
    }

    /// 首个数位的基数 10000 权重。
    #[must_use]
    #[inline]
    pub const fn weight(&self) -> i16 {
        self.weight
    }

    /// 有限值的显示小数位数（`dscale`），特殊值为 0。
    #[must_use]
    #[inline]
    pub const fn scale(&self) -> u16 {
        self.scale
    }

    /// 将当前已校验视图直接编码为有界二进制 `numeric` [`EncodedValue`]（`<= 25` 字节零堆分配）。
    pub fn to_encoded(&self, max_bytes: usize) -> Result<EncodedValue, CodecError> {
        let count = u16::try_from(self.digits.len())
            .map_err(|_| CodecError::Limit("numeric digit count exceeds wire range"))?;
        let digit_bytes = self.digits.as_flattened();
        let mut output = EncodedBuf::with_capacity(
            add_length(NUMERIC_HEADER_BYTES, digit_bytes.len())?,
            max_bytes,
        )?;
        output.extend_from_slice(&numeric_header(count, self.weight, self.sign, self.scale));
        output.extend_from_slice(digit_bytes);
        output.into_encoded(Oid::NUMERIC, Format::Binary, max_bytes)
    }

    /// 按权重从高到低不可失败地遍历 base-10000 数位。
    #[must_use]
    #[inline]
    pub const fn digits(&self) -> NumericDigits<'a> {
        NumericDigits {
            digits: self.digits,
        }
    }

    /// 单遍精确转换为 `值 × 10^scale` 的 `i128` 系数，同时保证舍入错误优先于溢出错误。
    pub fn to_scaled_i128(&self, scale: u16) -> Result<i128, CodecError> {
        const OVERFLOW: CodecError =
            CodecError::Limit("numeric coefficient exceeds the i128 range");
        const ROUNDING: CodecError =
            CodecError::Invalid("numeric requires rounding at the requested scale");

        let sign = match self.sign {
            NumericSign::Positive => 1_i32,
            NumericSign::Negative => -1_i32,
            _ => {
                return Err(CodecError::Invalid(
                    "nonfinite numeric has no integer coefficient",
                ));
            }
        };

        let mut digits = self.digits();
        let mut coefficient = 0_i128;
        let mut exponent = i32::from(self.weight) * 4 + i32::from(scale);
        let mut overflowed = false;

        // 常见 4 组（<= 16 位十进制，最大 < 10^16 < u64::MAX）走原生 u64 累加快路径，免除 128 位乘法与溢出检查。
        if self.digits.len() <= 4 {
            let mut acc = 0_u64;
            while exponent >= 0 {
                let Some(digit) = digits.next() else { break };
                acc = acc * 10_000 + u64::from(digit);
                exponent -= 4;
            }
            coefficient = if sign < 0 {
                -i128::from(acc)
            } else {
                i128::from(acc)
            };
        } else {
            // 单遍累加所有整数组；若发生溢出，仅记录标志并继续检查尾部是否存在舍入错误。
            while exponent >= 0 {
                let Some(digit) = digits.next() else { break };
                if !overflowed {
                    if let Some(next) = coefficient
                        .checked_mul(10_000)
                        .and_then(|v| v.checked_add(i128::from(sign * i32::from(digit))))
                    {
                        coefficient = next;
                    } else {
                        overflowed = true;
                    }
                }
                exponent -= 4;
            }
        }

        // 处理跨小数边界的对齐数位与剩余尾部数位（常量除数匹配，令 LLVM 降级为魔数乘法，消除硬件 div）。
        let mut fractional_contrib = 0_i128;
        if (-3..=-1).contains(&exponent) {
            if let Some(digit) = digits.next() {
                let (quot, rem) = match exponent {
                    -1 => (digit / 10, digit % 10),
                    -2 => (digit / 100, digit % 100),
                    _ => (digit / 1_000, digit % 1_000),
                };
                if rem != 0 {
                    return Err(ROUNDING);
                }
                fractional_contrib = i128::from(sign * i32::from(quot));
                if digits.any(|rest| rest != 0) {
                    return Err(ROUNDING);
                }
            }
        } else if exponent < -3 && digits.any(|rest| rest != 0) {
            return Err(ROUNDING);
        }

        if overflowed {
            return Err(OVERFLOW);
        }

        if coefficient != 0 && exponent != -4 {
            let last_exponent = exponent + 4;
            let Some(&pow) = usize::try_from(last_exponent)
                .ok()
                .and_then(|idx| POW10_I128.get(idx))
            else {
                return Err(OVERFLOW);
            };
            let Some(scaled) = coefficient.checked_mul(pow) else {
                return Err(OVERFLOW);
            };
            coefficient = scaled;
        }

        if fractional_contrib != 0 {
            let Some(combined) = coefficient.checked_add(fractional_contrib) else {
                return Err(OVERFLOW);
            };
            coefficient = combined;
        }

        Ok(coefficient)
    }
}

/// [`NumericView`] 各 base-10000 数位的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct NumericDigits<'a> {
    digits: &'a [[u8; 2]],
}

impl fmt::Debug for NumericDigits<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NumericDigits")
            .field("remaining", &self.digits.len())
            .finish_non_exhaustive()
    }
}

impl Iterator for NumericDigits<'_> {
    type Item = u16;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&pair, rest) = self.digits.split_first()?;
        self.digits = rest;
        Some(u16::from_be_bytes(pair))
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some(rest) = self.digits.get(n..) else {
            self.digits = &[];
            return None;
        };
        self.digits = rest;
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.digits.len();
        (len, Some(len))
    }
}

impl DoubleEndedIterator for NumericDigits<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let (&pair, rest) = self.digits.split_last()?;
        self.digits = rest;
        Some(u16::from_be_bytes(pair))
    }

    #[inline]
    fn nth_back(&mut self, n: usize) -> Option<Self::Item> {
        let Some(keep_len) = self.digits.len().checked_sub(n) else {
            self.digits = &[];
            return None;
        };
        let Some(rest) = self.digits.get(..keep_len) else {
            self.digits = &[];
            return None;
        };
        self.digits = rest;
        self.next_back()
    }
}

impl ExactSizeIterator for NumericDigits<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.digits.len()
    }
}

impl std::iter::FusedIterator for NumericDigits<'_> {}

/// 与 PostgreSQL 的数值存储一致，首尾零组不占空间；零保持显示精度，符号和权重固定。
fn canonical_numeric_groups<T: PartialEq>(
    sign: NumericSign,
    weight: i16,
    mut digits: &[T],
    zero: T,
) -> Result<(NumericSign, i16, &[T]), CodecError> {
    let original_len = digits.len();
    while let Some((digit, rest)) = digits.split_first()
        && *digit == zero
    {
        digits = rest;
    }
    if digits.is_empty() {
        return Ok((NumericSign::Positive, 0, digits));
    }
    let skipped = i32::try_from(original_len - digits.len())
        .map_err(|_| CodecError::Limit("numeric digit count exceeds wire range"))?;
    let weight = i16::try_from(i32::from(weight) - skipped)
        .map_err(|_| CodecError::Invalid("numeric weight outside wire range"))?;
    while let Some((digit, rest)) = digits.split_last()
        && *digit == zero
    {
        digits = rest;
    }
    Ok((sign, weight, digits))
}

fn validate_numeric_digits(
    weight: i16,
    scale: u16,
    digits: NumericDigits<'_>,
) -> Result<(), CodecError> {
    let len = digits.len();
    if len == 0 {
        return Ok(());
    }
    let start_exp = i32::from(weight) * 4 + i32::from(scale);
    if let Ok(len_i32) = i32::try_from(len)
        && let Some(last_exp) = start_exp.checked_sub((len_i32 - 1) * 4)
        && last_exp >= 0
    {
        for digit in digits {
            if digit >= 10_000 {
                return Err(CodecError::Invalid("numeric base-10000 digit >= 10000"));
            }
        }
        return Ok(());
    }
    let mut exponent = start_exp;
    for digit in digits {
        if digit >= 10_000 {
            return Err(CodecError::Invalid("numeric base-10000 digit >= 10000"));
        }
        if exponent < -3 {
            if digit != 0 {
                return Err(CodecError::Invalid(
                    "numeric has non-zero digits beyond dscale",
                ));
            }
        } else if exponent < 0 {
            let rem = match exponent {
                -1 => digit % 10,
                -2 => digit % 100,
                _ => digit % 1_000,
            };
            if rem != 0 {
                return Err(CodecError::Invalid(
                    "numeric has non-zero digits beyond dscale",
                ));
            }
        }
        exponent -= 4;
    }
    Ok(())
}

impl<'a> Decode<'a> for NumericView<'a> {
    #[inline]
    fn accepts(oid: Oid, format: Format) -> bool {
        oid == Oid::NUMERIC && format == Format::Binary
    }

    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::NUMERIC], true)?;
        let (&[a, b, c, d, e, f, g, h], digits) = bytes
            .split_first_chunk::<NUMERIC_HEADER_BYTES>()
            .ok_or_else(|| CodecError::Invalid("truncated numeric header"))?;
        let count = usize::from(u16::from_be_bytes([a, b]));
        let weight = i16::from_be_bytes([c, d]);
        let sign = match u16::from_be_bytes([e, f]) {
            0x0000 => NumericSign::Positive,
            0x4000 => NumericSign::Negative,
            0xc000 => NumericSign::NaN,
            0xd000 => NumericSign::PositiveInfinity,
            0xf000 => NumericSign::NegativeInfinity,
            _ => return Err(CodecError::Invalid("invalid numeric sign")),
        };
        let scale = u16::from_be_bytes([g, h]);
        if scale > 0x3fff {
            return Err(CodecError::Invalid("invalid numeric scale"));
        }
        if digits.len() != count.saturating_mul(2) {
            return Err(CodecError::Invalid(
                "numeric digit count differs from its payload",
            ));
        }
        let groups = digits.as_chunks::<2>().0;
        let finite = matches!(sign, NumericSign::Positive | NumericSign::Negative);
        let (sign, weight, digits) = if finite {
            canonical_numeric_groups(sign, weight, groups, [0, 0])?
        } else {
            if !groups.is_empty() {
                return Err(CodecError::Invalid(
                    "special numeric value has ordinary digits",
                ));
            }
            if weight != 0 || scale != 0 {
                return Err(CodecError::Invalid(
                    "special numeric value must have zero weight and scale",
                ));
            }
            (sign, 0, groups)
        };
        let view = Self {
            sign,
            weight,
            scale: if finite { scale } else { 0 },
            digits,
        };
        validate_numeric_digits(weight, scale, view.digits())?;
        Ok(view)
    }
}

fn numeric_header(
    count: u16,
    weight: i16,
    sign: NumericSign,
    scale: u16,
) -> [u8; NUMERIC_HEADER_BYTES] {
    let sign_code: u16 = match sign {
        NumericSign::Positive => 0x0000,
        NumericSign::Negative => 0x4000,
        NumericSign::NaN => 0xc000,
        NumericSign::PositiveInfinity => 0xd000,
        NumericSign::NegativeInfinity => 0xf000,
    };
    let [a, b] = count.to_be_bytes();
    let [c, d] = weight.to_be_bytes();
    let [e, f] = sign_code.to_be_bytes();
    let [g, h] = scale.to_be_bytes();
    [a, b, c, d, e, f, g, h]
}

/// 跳过重复校验直接将已验证数位写入有界二进制 `numeric` 载荷。
fn encode_numeric_raw(
    sign: NumericSign,
    weight: i16,
    scale: u16,
    digits: &[u16],
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    let count = u16::try_from(digits.len())
        .map_err(|_| CodecError::Limit("numeric digit count exceeds wire range"))?;
    let body_bytes = digits
        .len()
        .checked_mul(2)
        .ok_or_else(|| CodecError::Limit("numeric length overflow"))?;
    let mut output =
        EncodedBuf::with_capacity(add_length(NUMERIC_HEADER_BYTES, body_bytes)?, max_bytes)?;
    output.extend_from_slice(&numeric_header(count, weight, sign, scale));
    if !digits.is_empty() {
        let mut chunk_buf = [0_u8; 128];
        for chunk in digits.chunks(64) {
            if let Some(dst) = chunk_buf.get_mut(..chunk.len().saturating_mul(2)) {
                for (slot, &digit) in dst.as_chunks_mut::<2>().0.iter_mut().zip(chunk) {
                    *slot = digit.to_be_bytes();
                }
                output.extend_from_slice(dst);
            }
        }
    }
    output.into_encoded(Oid::NUMERIC, Format::Binary, max_bytes)
}

/// 将 base-10000 数位数组编码为有界二进制 `numeric` 值。
pub fn encode_numeric(
    sign: NumericSign,
    weight: i16,
    scale: u16,
    digits: &[u16],
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    let (sign, weight, scale, digits) =
        if matches!(sign, NumericSign::Positive | NumericSign::Negative) {
            let _ = u16::try_from(digits.len())
                .map_err(|_| CodecError::Limit("numeric digit count exceeds wire range"))?;
            if scale > 0x3fff {
                return Err(CodecError::Invalid("invalid numeric scale"));
            }
            let (sign, weight, digits) = canonical_numeric_groups(sign, weight, digits, 0)?;
            let mut exponent = i32::from(weight) * 4 + i32::from(scale);
            for &digit in digits {
                if digit >= 10_000 {
                    return Err(CodecError::Invalid("numeric base-10000 digit >= 10000"));
                }
                if exponent < -3 {
                    if digit != 0 {
                        return Err(CodecError::Invalid(
                            "numeric has non-zero digits beyond dscale",
                        ));
                    }
                } else if exponent < 0 {
                    let rem = match exponent {
                        -1 => digit % 10,
                        -2 => digit % 100,
                        _ => digit % 1_000,
                    };
                    if rem != 0 {
                        return Err(CodecError::Invalid(
                            "numeric has non-zero digits beyond dscale",
                        ));
                    }
                }
                exponent -= 4;
            }
            (sign, weight, scale, digits)
        } else {
            if !digits.is_empty() {
                return Err(CodecError::Invalid(
                    "special numeric value has ordinary digits",
                ));
            }
            if weight != 0 || scale != 0 {
                return Err(CodecError::Invalid(
                    "special numeric value must have zero weight and scale",
                ));
            }
            (sign, 0, 0, digits)
        };
    encode_numeric_raw(sign, weight, scale, digits, max_bytes)
}

/// 将十进制文本字符串（如 `"-12345.6789"`、`"NaN"`、`"Infinity"`、`"-Infinity"`）编码为二进制 `numeric`。
///
/// 校验数位数、权重及字节预算后分配目标缓冲，直接写入大端数位。
pub fn encode_numeric_str(input: &str, max_bytes: usize) -> Result<EncodedValue, CodecError> {
    let trimmed = input.trim_ascii();
    if trimmed.eq_ignore_ascii_case("nan") {
        return encode_numeric_raw(NumericSign::NaN, 0, 0, &[], max_bytes);
    }
    if trimmed.eq_ignore_ascii_case("infinity")
        || trimmed.eq_ignore_ascii_case("+infinity")
        || trimmed.eq_ignore_ascii_case("inf")
        || trimmed.eq_ignore_ascii_case("+inf")
    {
        return encode_numeric_raw(NumericSign::PositiveInfinity, 0, 0, &[], max_bytes);
    }
    if trimmed.eq_ignore_ascii_case("-infinity") || trimmed.eq_ignore_ascii_case("-inf") {
        return encode_numeric_raw(NumericSign::NegativeInfinity, 0, 0, &[], max_bytes);
    }

    let (sign, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (NumericSign::Negative, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (NumericSign::Positive, r)
    } else {
        (NumericSign::Positive, trimmed)
    };

    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => (i, f),
        None => (rest, ""),
    };
    if (int_part.is_empty() && frac_part.is_empty())
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CodecError::Invalid("invalid decimal numeric string"));
    }

    let dscale =
        u16::try_from(frac_part.len()).map_err(|_| CodecError::Invalid("invalid numeric scale"))?;
    if dscale > 0x3fff {
        return Err(CodecError::Invalid("invalid numeric scale"));
    }

    // 去除整数部分前导零与小数部分尾随零。
    let int_trimmed = int_part.trim_start_matches('0');
    let frac_trimmed = frac_part.trim_end_matches('0');

    if int_trimmed.is_empty() && frac_trimmed.is_empty() {
        return encode_numeric_raw(NumericSign::Positive, 0, dscale, &[], max_bytes);
    }

    let mut stage = [0_u8; 128];
    if !int_trimmed.is_empty() {
        let int_groups = int_trimmed.len().div_ceil(4);
        let weight = i16::try_from(int_groups.saturating_sub(1))
            .map_err(|_| CodecError::Limit("numeric weight overflow"))?;
        let (int_emit_groups, ndigits) = if frac_trimmed.is_empty() {
            // 整数末尾完整的 4 位全零组可直接裁剪，不写入线协议尾零数位。
            let trailing_zeros = int_trimmed.bytes().rev().take_while(|&b| b == b'0').count();
            let emit = int_groups.saturating_sub(trailing_zeros / 4);
            (emit, emit)
        } else {
            let frac_groups = frac_trimmed.len().div_ceil(4);
            let total = int_groups
                .checked_add(frac_groups)
                .ok_or_else(|| CodecError::Limit("numeric digit count exceeds wire range"))?;
            (int_groups, total)
        };
        let count = u16::try_from(ndigits)
            .map_err(|_| CodecError::Limit("numeric digit count exceeds wire range"))?;
        let body_bytes = ndigits
            .checked_mul(2)
            .ok_or_else(|| CodecError::Limit("numeric length overflow"))?;
        let mut output =
            EncodedBuf::with_capacity(add_length(NUMERIC_HEADER_BYTES, body_bytes)?, max_bytes)?;
        let mut staged = stage_numeric_header(&mut stage, count, weight, sign, dscale);

        let int_bytes = int_trimmed.as_bytes();
        let first_len = match int_bytes.len() % 4 {
            0 => 4,
            rem => rem,
        };
        if int_emit_groups > 0 {
            let first_slice = int_bytes
                .get(..first_len)
                .ok_or_else(|| CodecError::Invalid("invalid numeric integer slice"))?;
            stage_u16_be(
                &mut output,
                &mut stage,
                &mut staged,
                parse_dec_group(first_slice),
            );
            let mut pos = first_len;
            for _ in 1..int_emit_groups {
                let chunk = int_bytes
                    .get(pos..pos.saturating_add(4))
                    .ok_or_else(|| CodecError::Invalid("invalid numeric integer slice"))?;
                stage_u16_be(&mut output, &mut stage, &mut staged, parse_dec_group(chunk));
                pos = pos.saturating_add(4);
            }
        }
        let frac_bytes = frac_trimmed.as_bytes();
        let mut fpos = 0_usize;
        while fpos < frac_bytes.len() {
            let end = fpos.saturating_add(4).min(frac_bytes.len());
            let slice = frac_bytes
                .get(fpos..end)
                .ok_or_else(|| CodecError::Invalid("invalid numeric fraction slice"))?;
            stage_u16_be(
                &mut output,
                &mut stage,
                &mut staged,
                parse_frac_group(slice),
            );
            fpos = end;
        }
        if let Some(filled) = stage.get(..staged) {
            output.extend_from_slice(filled);
        }
        output.into_encoded(Oid::NUMERIC, Format::Binary, max_bytes)
    } else {
        // 纯小数：跳过完整 4 位全零前缀；因 frac_trimmed 已去尾零，末组必定非零。
        let leading_zeros = frac_trimmed.bytes().take_while(|&b| b == b'0').count();
        let skipped_groups = leading_zeros / 4;
        let weight = i32::try_from(skipped_groups)
            .ok()
            .and_then(|g| (-1_i32).checked_sub(g))
            .and_then(|w| i16::try_from(w).ok())
            .ok_or_else(|| CodecError::Limit("numeric negative weight overflow"))?;
        let start = skipped_groups.saturating_mul(4);
        let frac_bytes = frac_trimmed.as_bytes();
        let ndigits = frac_bytes.len().saturating_sub(start).div_ceil(4);
        let count = u16::try_from(ndigits)
            .map_err(|_| CodecError::Limit("numeric digit count exceeds wire range"))?;
        let body_bytes = ndigits
            .checked_mul(2)
            .ok_or_else(|| CodecError::Limit("numeric length overflow"))?;
        let mut output =
            EncodedBuf::with_capacity(add_length(NUMERIC_HEADER_BYTES, body_bytes)?, max_bytes)?;
        let mut staged = stage_numeric_header(&mut stage, count, weight, sign, dscale);

        let mut fpos = start;
        while fpos < frac_bytes.len() {
            let end = fpos.saturating_add(4).min(frac_bytes.len());
            let slice = frac_bytes
                .get(fpos..end)
                .ok_or_else(|| CodecError::Invalid("invalid numeric fraction slice"))?;
            stage_u16_be(
                &mut output,
                &mut stage,
                &mut staged,
                parse_frac_group(slice),
            );
            fpos = end;
        }
        if let Some(filled) = stage.get(..staged) {
            output.extend_from_slice(filled);
        }
        output.into_encoded(Oid::NUMERIC, Format::Binary, max_bytes)
    }
}

#[inline]
fn stage_numeric_header(
    stage: &mut [u8; 128],
    count: u16,
    weight: i16,
    sign: NumericSign,
    dscale: u16,
) -> usize {
    if let Some(hdr) = stage.get_mut(..NUMERIC_HEADER_BYTES) {
        hdr.copy_from_slice(&numeric_header(count, weight, sign, dscale));
    }
    NUMERIC_HEADER_BYTES
}

#[inline]
fn stage_u16_be(out: &mut EncodedBuf, stage: &mut [u8; 128], staged: &mut usize, digit: u16) {
    if staged.saturating_add(2) > stage.len() {
        if let Some(filled) = stage.get(..*staged) {
            out.extend_from_slice(filled);
        }
        *staged = 0;
    }
    let end = staged.saturating_add(2);
    if let Some(dst) = stage.get_mut(*staged..end) {
        dst.copy_from_slice(&digit.to_be_bytes());
        *staged = end;
    }
}

#[inline]
fn parse_dec_group(bytes: &[u8]) -> u16 {
    let mut val = 0_u16;
    for &b in bytes {
        val = val * 10 + u16::from(b - b'0');
    }
    val
}

#[inline]
fn parse_frac_group(bytes: &[u8]) -> u16 {
    let mut val = parse_dec_group(bytes);
    for _ in bytes.len()..4 {
        val *= 10;
    }
    val
}

/// 固定小数位二进制 `numeric` 的定长内联结果，零堆分配。
#[derive(Clone, Copy)]
pub struct ScaledNumeric {
    bytes: [u8; MAX_SCALED_NUMERIC_BYTES],
    start: u8,
    end: u8,
}

const _: () = assert!(size_of::<ScaledNumeric>() == 32);

impl fmt::Debug for ScaledNumeric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScaledNumeric")
            .field("byte_len", &self.as_bytes().len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for ScaledNumeric {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for ScaledNumeric {}

impl std::hash::Hash for ScaledNumeric {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl fmt::Display for ScaledNumeric {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.view().fmt(f)
    }
}

impl ScaledNumeric {
    /// 借用编码后的完整二进制 `numeric` 载荷（含 `u16` 数位数、`i16` 权重、`u16` 符号、`u16` 显示小数位与数位）。
    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
            .get(usize::from(self.start)..usize::from(self.end))
            .unwrap_or_default()
    }

    /// 零拷贝构造 [`NumericView`]（构造期已完成全部规范化校验，O(1) 不可失败）。
    #[must_use]
    #[inline]
    pub fn view(&self) -> NumericView<'_> {
        let Some((&[_, _, c, d, e, f, g, h], digit_bytes)) =
            self.as_bytes().split_first_chunk::<NUMERIC_HEADER_BYTES>()
        else {
            return NumericView {
                sign: NumericSign::Positive,
                weight: 0,
                scale: 0,
                digits: &[],
            };
        };
        let sign = match u16::from_be_bytes([e, f]) {
            0x4000 => NumericSign::Negative,
            0xc000 => NumericSign::NaN,
            0xd000 => NumericSign::PositiveInfinity,
            0xf000 => NumericSign::NegativeInfinity,
            _ => NumericSign::Positive,
        };
        NumericView {
            sign,
            weight: i16::from_be_bytes([c, d]),
            scale: u16::from_be_bytes([g, h]),
            digits: digit_bytes.as_chunks::<2>().0,
        }
    }

    /// 借用字节构造二进制 `numeric` 绑定参数（`<= 16` 字节直接提升为内联标量）。
    #[must_use]
    #[inline]
    pub fn parameter(&self) -> Parameter<'_> {
        Parameter::inline_slice_binary(Oid::NUMERIC, self.as_bytes())
    }

    /// 借出原始值视图。
    #[must_use]
    #[inline]
    pub fn raw_value(&self) -> RawValue<'_> {
        RawValue {
            oid: Oid::NUMERIC,
            format: Format::Binary,
            bytes: Some(self.as_bytes()),
        }
    }
}

impl<'a> From<&'a ScaledNumeric> for Parameter<'a> {
    #[inline]
    fn from(value: &'a ScaledNumeric) -> Self {
        value.parameter()
    }
}

impl<'a> TypedParameter<'a> for &'a ScaledNumeric {
    const DEFAULT_OID: Oid = Oid::NUMERIC;

    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        self.parameter()
    }
}

/// 将 `coefficient × 10^-scale` 精确编码为栈上定长内联的 [`ScaledNumeric`]。
pub fn encode_scaled_numeric(
    coefficient: i128,
    scale: u16,
    max_bytes: usize,
) -> Result<ScaledNumeric, CodecError> {
    if scale > 0x3fff {
        return Err(CodecError::Invalid("invalid numeric scale"));
    }
    let sign = if coefficient < 0 {
        NumericSign::Negative
    } else {
        NumericSign::Positive
    };
    let mut magnitude = coefficient.unsigned_abs();
    let padding = POW10_U32
        .get(usize::from((4 - scale % 4) % 4))
        .copied()
        .unwrap_or(1);
    let mut bytes = [0_u8; MAX_SCALED_NUMERIC_BYTES];
    let mut groups = 0_usize;
    let mut trailing_zero_groups = 0_usize;
    let mut carry = 0_u32;

    if let Some(digit_area) = bytes.get_mut(NUMERIC_HEADER_BYTES..) {
        let (pairs, _) = digit_area.as_chunks_mut::<2>();
        // 系数可由 u64 表示时，用原生字宽除法分解数位。
        if let Ok(mut mag64) = u64::try_from(magnitude) {
            for pair in pairs.iter_mut().rev() {
                if mag64 == 0 && carry == 0 {
                    break;
                }
                let rem = u32::try_from(mag64 % 10_000).unwrap_or(0);
                let group = rem * padding + carry;
                let digit = u16::try_from(group % 10_000).unwrap_or(0);
                if digit == 0 && trailing_zero_groups == groups {
                    trailing_zero_groups += 1;
                }
                *pair = digit.to_be_bytes();
                carry = group / 10_000;
                mag64 /= 10_000;
                groups += 1;
            }
        } else {
            for pair in pairs.iter_mut().rev() {
                if magnitude == 0 && carry == 0 {
                    break;
                }
                let rem = u32::try_from(magnitude % 10_000).unwrap_or(0);
                let group = rem * padding + carry;
                let digit = u16::try_from(group % 10_000).unwrap_or(0);
                if digit == 0 && trailing_zero_groups == groups {
                    trailing_zero_groups += 1;
                }
                *pair = digit.to_be_bytes();
                carry = group / 10_000;
                magnitude /= 10_000;
                groups += 1;
            }
        }
    }

    let start = MAX_SCALED_NUMERIC_BYTES
        .saturating_sub(groups * 2)
        .saturating_sub(NUMERIC_HEADER_BYTES);
    let end = MAX_SCALED_NUMERIC_BYTES.saturating_sub(trailing_zero_groups * 2);
    check_storage_length(end.saturating_sub(start), max_bytes)?;

    let weight = if groups == 0 {
        0_i16
    } else {
        let g = i16::try_from(groups).unwrap_or(0);
        let frac_groups = i16::try_from(scale.div_ceil(4)).unwrap_or(0);
        g - 1 - frac_groups
    };
    let count = u16::try_from(groups.saturating_sub(trailing_zero_groups)).unwrap_or(0);
    bytes
        .get_mut(start..start + NUMERIC_HEADER_BYTES)
        .ok_or_else(|| CodecError::Invalid("missing numeric header"))?
        .copy_from_slice(&numeric_header(count, weight, sign, scale));

    Ok(ScaledNumeric {
        bytes,
        start: u8::try_from(start).unwrap_or(0),
        end: u8::try_from(end).unwrap_or(0),
    })
}
