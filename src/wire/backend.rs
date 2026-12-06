//! PostgreSQL 3.2 服务端消息零拷贝单遍解析器。

use std::{error::Error as StdError, ffi::CStr, fmt};

use crate::types::{Format, Oid};

/// PostgreSQL 线协议 3.2 版本号（主版本 3，次版本 2）。
pub const PROTOCOL_VERSION: u32 = 0x0003_0002;
/// 协议 3.2 允许的最短取消密钥长度（字节）。
pub const MIN_CANCEL_KEY_LEN: usize = 4;
/// 协议 3.2 允许的最长取消密钥长度（字节）。
pub const MAX_CANCEL_KEY_LEN: usize = 256;

/// 协议帧头固定长度（1 字节标签 + 4 字节大端长度）。
const FRAME_HEADER_LEN: usize = 5;

/// 线协议解析错误。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProtocolError {
    /// 协议帧声明长度非法（小于 4 字节或超过 32 位有符号整数上限 `i32::MAX`）。
    InvalidFrameLength(u32),
    /// 单条协议帧总长度超过配置上限。
    FrameTooLarge {
        /// 帧声明总字节数（含 1 字节标签）。
        actual: usize,
        /// 允许的最大字节数。
        max: usize,
    },
    /// 协议帧载荷被截断。
    Truncated(&'static str),
    /// 协议帧尾部残留未消费的多余字节。
    TrailingBytes(&'static str),
    /// 遇到未知的服务端消息标签。
    UnknownMessageTag(u8),
    /// 遇到协议中未定义或非法的认证状态码。
    InvalidAuthenticationCode(i32),
    /// 遇到非法的事务状态指示字节。
    InvalidTransactionStatus(u8),
    /// 遇到非法的字段格式码（非 0 且非 1）。
    InvalidFormatCode(i16),
    /// C 字符串缺少终止 NUL 字节。
    MissingNulTerminator(&'static str),
    /// 协议文本字段不是合法 UTF-8。
    InvalidUtf8(&'static str),
    /// 字段值或计数违反协议约束。
    InvalidField(&'static str),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrameLength(len) => write!(f, "invalid PostgreSQL frame length: {len}"),
            Self::FrameTooLarge { actual, max } => {
                write!(f, "PostgreSQL frame length {actual} exceeds limit {max}")
            }
            Self::Truncated(ctx) => write!(f, "truncated PostgreSQL message in {ctx}"),
            Self::TrailingBytes(ctx) => write!(f, "trailing bytes in PostgreSQL message: {ctx}"),
            Self::UnknownMessageTag(tag) => {
                write!(f, "unknown PostgreSQL backend message tag 0x{tag:02x}")
            }
            Self::InvalidAuthenticationCode(code) => {
                write!(f, "invalid PostgreSQL authentication code {code}")
            }
            Self::InvalidTransactionStatus(byte) => {
                write!(f, "invalid transaction status indicator 0x{byte:02x}")
            }
            Self::InvalidFormatCode(code) => write!(f, "invalid PostgreSQL format code {code}"),
            Self::MissingNulTerminator(ctx) => write!(f, "missing NUL terminator in {ctx}"),
            Self::InvalidUtf8(ctx) => write!(f, "invalid UTF-8 in PostgreSQL message: {ctx}"),
            Self::InvalidField(msg) => f.write_str(msg),
        }
    }
}

impl StdError for ProtocolError {}

/// 服务端 `ReadyForQuery` 报告的事务状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionStatus {
    /// 空闲，不在事务块中（`I`）。
    Idle,
    /// 位于活跃事务块中（`T`）。
    InTransaction,
    /// 位于已失败的事务块中，必须回滚或回退到保存点（`E`）。
    FailedTransaction,
}

#[cold]
#[inline(never)]
const fn err_invalid_frame_len(len: u32) -> ProtocolError {
    ProtocolError::InvalidFrameLength(len)
}

#[cold]
#[inline(never)]
const fn err_frame_too_large(actual: usize, max: usize) -> ProtocolError {
    ProtocolError::FrameTooLarge { actual, max }
}

#[cold]
#[inline(never)]
const fn err_truncated(ctx: &'static str) -> ProtocolError {
    ProtocolError::Truncated(ctx)
}

#[cold]
#[inline(never)]
const fn err_trailing(ctx: &'static str) -> ProtocolError {
    ProtocolError::TrailingBytes(ctx)
}

#[cold]
#[inline(never)]
const fn err_invalid(msg: &'static str) -> ProtocolError {
    ProtocolError::InvalidField(msg)
}

#[cold]
#[inline(never)]
const fn err_missing_nul(ctx: &'static str) -> ProtocolError {
    ProtocolError::MissingNulTerminator(ctx)
}

#[cold]
#[inline(never)]
const fn err_invalid_utf8(ctx: &'static str) -> ProtocolError {
    ProtocolError::InvalidUtf8(ctx)
}

impl TransactionStatus {
    /// 从单字节协议指示符解析事务状态。
    #[inline]
    pub const fn from_byte(byte: u8) -> Result<Self, ProtocolError> {
        match byte {
            b'I' => Ok(Self::Idle),
            b'T' => Ok(Self::InTransaction),
            b'E' => Ok(Self::FailedTransaction),
            _ => Err(ProtocolError::InvalidTransactionStatus(byte)),
        }
    }
}

/// 已定界的单条服务端协议帧（零拷贝借用接收缓冲）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Frame<'a> {
    /// 单字节消息类型标签。
    pub tag: u8,
    /// 不含 5 字节帧头的原始载荷切片。
    pub payload: &'a [u8],
}

impl fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("tag", &self.tag)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// 增量分帧解析结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameParse<'a> {
    /// 当前字节不足以构成完整帧，调用方应继续接收。
    Incomplete,
    /// 已解析出完整帧及消耗的总字节数（`5 + payload.len()`）。
    Complete {
        /// 借用的完整帧。
        frame: Frame<'a>,
        /// 从输入切片开头消耗的字节数。
        consumed: usize,
    },
}

/// 仅解析 5 字节帧头，返回 `(tag, total_frame_len)`；字节不足 5 时返回 `Ok(None)`。
#[inline]
pub(crate) fn frame_header(
    input: &[u8],
    max_frame_len: usize,
) -> Result<Option<(u8, usize)>, ProtocolError> {
    let Some((&[tag, b0, b1, b2, b3], _)) = input.split_first_chunk::<FRAME_HEADER_LEN>() else {
        return Ok(None);
    };
    let declared = u32::from_be_bytes([b0, b1, b2, b3]);
    let Some(payload_u32) = declared.checked_sub(4).filter(|&len| len <= 0x7fff_fffb) else {
        return Err(err_invalid_frame_len(declared));
    };
    let total = usize::try_from(payload_u32)
        .ok()
        .and_then(|n| n.checked_add(FRAME_HEADER_LEN))
        .ok_or_else(|| err_frame_too_large(usize::MAX, max_frame_len))?;
    if total > max_frame_len {
        return Err(err_frame_too_large(total, max_frame_len));
    }
    Ok(Some((tag, total)))
}

/// 从输入切片开头解析一条完整服务端协议帧。
#[inline]
pub fn parse_frame<'a>(
    input: &'a [u8],
    max_frame_len: usize,
) -> Result<FrameParse<'a>, ProtocolError> {
    let Some((tag, total)) = frame_header(input, max_frame_len)? else {
        return Ok(FrameParse::Incomplete);
    };
    let Some(payload) = input.get(FRAME_HEADER_LEN..total) else {
        return Ok(FrameParse::Incomplete);
    };
    Ok(FrameParse::Complete {
        frame: Frame { tag, payload },
        consumed: total,
    })
}

/// 零拷贝只读游标。
struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    #[inline]
    const fn remaining(&self) -> &'a [u8] {
        self.bytes
    }

    #[inline]
    fn finish(self, ctx: &'static str) -> Result<(), ProtocolError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(err_trailing(ctx))
        }
    }

    #[inline]
    fn take_u8(&mut self, ctx: &'static str) -> Result<u8, ProtocolError> {
        let (&byte, rest) = self.bytes.split_first().ok_or_else(|| err_truncated(ctx))?;
        self.bytes = rest;
        Ok(byte)
    }

    #[inline]
    fn take_array<const N: usize>(&mut self, ctx: &'static str) -> Result<[u8; N], ProtocolError> {
        let (&chunk, rest) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or_else(|| err_truncated(ctx))?;
        self.bytes = rest;
        Ok(chunk)
    }

    #[inline]
    fn take_u16(&mut self, ctx: &'static str) -> Result<u16, ProtocolError> {
        let (&chunk, rest) = self
            .bytes
            .split_first_chunk::<2>()
            .ok_or_else(|| err_truncated(ctx))?;
        self.bytes = rest;
        Ok(u16::from_be_bytes(chunk))
    }

    #[inline]
    fn take_i32(&mut self, ctx: &'static str) -> Result<i32, ProtocolError> {
        let (&chunk, rest) = self
            .bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| err_truncated(ctx))?;
        self.bytes = rest;
        Ok(i32::from_be_bytes(chunk))
    }

    #[inline]
    fn take_u32(&mut self, ctx: &'static str) -> Result<u32, ProtocolError> {
        let (&chunk, rest) = self
            .bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| err_truncated(ctx))?;
        self.bytes = rest;
        Ok(u32::from_be_bytes(chunk))
    }

    #[inline]
    fn take_bytes(&mut self, len: usize, ctx: &'static str) -> Result<&'a [u8], ProtocolError> {
        let (head, tail) = self
            .bytes
            .split_at_checked(len)
            .ok_or_else(|| err_truncated(ctx))?;
        self.bytes = tail;
        Ok(head)
    }

    #[inline]
    fn skip_bytes(&mut self, len: usize, ctx: &'static str) -> Result<(), ProtocolError> {
        self.bytes = self.bytes.get(len..).ok_or_else(|| err_truncated(ctx))?;
        Ok(())
    }

    #[inline]
    fn take_cstr(&mut self, ctx: &'static str) -> Result<&'a str, ProtocolError> {
        let cstr = CStr::from_bytes_until_nul(self.bytes).map_err(|_| err_missing_nul(ctx))?;
        self.bytes = self
            .bytes
            .get(cstr.to_bytes_with_nul().len()..)
            .ok_or_else(|| err_truncated(ctx))?;
        cstr.to_str().map_err(|_| err_invalid_utf8(ctx))
    }
}

#[inline]
fn parse_format_code(code: i16) -> Result<Format, ProtocolError> {
    match code {
        0 => Ok(Format::Text),
        1 => Ok(Format::Binary),
        _ => Err(ProtocolError::InvalidFormatCode(code)),
    }
}

/// 已经整帧校验的以 NUL 分隔的 UTF-8 字符串列表（例如 SASL 机制列表）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct StringList<'a> {
    encoded: &'a str,
    count: usize,
}

impl fmt::Debug for StringList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StringList")
            .field("count", &self.count)
            .field("byte_len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

impl<'a> StringList<'a> {
    /// 列表中的字符串条数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// 列表是否为空。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// 不可失败地按顺序迭代全部字符串（整帧已在解析期校验完毕）。
    #[must_use]
    #[inline]
    pub const fn iter(&self) -> StringListIter<'a> {
        StringListIter {
            text: self.encoded,
            remaining: self.count,
        }
    }

    /// 列表是否包含目标字符串。
    #[must_use]
    pub fn contains(&self, target: &str) -> bool {
        self.iter().any(|item| item == target)
    }
}

/// [`StringList`] 的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct StringListIter<'a> {
    text: &'a str,
    remaining: usize,
}

impl fmt::Debug for StringListIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StringListIter")
            .field("remaining", &self.remaining)
            .field("byte_len", &self.text.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for StringListIter<'a> {
    type Item = &'a str;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (head, tail) = self.text.split_once('\0')?;
        self.text = tail;
        self.remaining = self.remaining.saturating_sub(1);
        Some(head)
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        if n >= self.remaining {
            self.text = "";
            self.remaining = 0;
            return None;
        }
        let mut bytes = self.text.as_bytes();
        for _ in 0..n {
            let Ok(cstr) = CStr::from_bytes_until_nul(bytes) else {
                self.text = "";
                self.remaining = 0;
                return None;
            };
            bytes = bytes
                .get(cstr.to_bytes_with_nul().len()..)
                .unwrap_or_default();
        }
        let skip_len = self.text.len().saturating_sub(bytes.len());
        self.text = self.text.get(skip_len..).unwrap_or_default();
        self.remaining = self.remaining.saturating_sub(n);
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for StringListIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for StringListIter<'_> {}

impl<'a> IntoIterator for StringList<'a> {
    type Item = &'a str;
    type IntoIter = StringListIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &StringList<'a> {
    type Item = &'a str;
    type IntoIter = StringListIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

fn parse_string_list<'a>(
    bytes: &'a [u8],
    ctx: &'static str,
) -> Result<StringList<'a>, ProtocolError> {
    let mut rest = bytes;
    let mut count = 0_usize;
    loop {
        if let Some((&0, tail)) = rest.split_first() {
            if !tail.is_empty() {
                return Err(err_trailing(ctx));
            }
            let content = bytes
                .strip_suffix(b"\0")
                .ok_or_else(|| err_missing_nul(ctx))?;
            let encoded = std::str::from_utf8(content).map_err(|_| err_invalid_utf8(ctx))?;
            return Ok(StringList { encoded, count });
        }
        let cstr = CStr::from_bytes_until_nul(rest).map_err(|_| err_missing_nul(ctx))?;
        rest = rest
            .get(cstr.to_bytes_with_nul().len()..)
            .ok_or_else(|| err_truncated(ctx))?;
        count = count
            .checked_add(1)
            .ok_or_else(|| err_invalid("string list count overflow"))?;
    }
}

/// 服务端 `Authentication` 消息载荷。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Authentication<'a> {
    /// 认证已通过，无需客户端继续提交凭据（认证码 `0`）。
    Ok,
    /// 服务端请求旧式 `Kerberos V5` 认证交互（认证码 `2`）。
    KerberosV5,
    /// 服务端请求客户端发送明文密码（认证码 `3`）。
    CleartextPassword,
    /// 服务端请求客户端使用附带的 4 字节随机盐计算 `MD5` 摘要密码（认证码 `5`）。
    Md5Password([u8; 4]),
    /// 服务端请求启动 `GSSAPI` 认证上下文协商（认证码 `7`）。
    Gss,
    /// 服务端返回的 `GSSAPI` 或 `SSPI` 续传握手令牌载荷（认证码 `8`）。
    GssContinue(&'a [u8]),
    /// 服务端请求启动 Windows `SSPI` 认证上下文协商（认证码 `9`）。
    Sspi,
    /// 服务端通告支持的 `SASL` 认证机制名称列表（认证码 `10`）。
    Sasl(StringList<'a>),
    /// 服务端下发的 `SASL` 中间挑战载荷（认证码 `11`）。
    SaslContinue(&'a [u8]),
    /// 服务端下发的 `SASL` 最终认证结果与服务端证明载荷（认证码 `12`）。
    SaslFinal(&'a [u8]),
}

impl fmt::Debug for Authentication<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("Ok"),
            Self::KerberosV5 => f.write_str("KerberosV5"),
            Self::CleartextPassword => f.write_str("CleartextPassword"),
            Self::Gss => f.write_str("Gss"),
            Self::Sspi => f.write_str("Sspi"),
            Self::Md5Password(value) => f
                .debug_struct("Md5Password")
                .field("payload_len", &value.len())
                .finish(),
            Self::SaslContinue(value) => f
                .debug_struct("SaslContinue")
                .field("payload_len", &value.len())
                .finish(),
            Self::SaslFinal(value) => f
                .debug_struct("SaslFinal")
                .field("payload_len", &value.len())
                .finish(),
            Self::GssContinue(value) => f
                .debug_struct("GssContinue")
                .field("payload_len", &value.len())
                .finish(),
            Self::Sasl(mechanisms) => f
                .debug_struct("Sasl")
                .field("mechanism_count", &mechanisms.len())
                .finish(),
        }
    }
}

fn parse_authentication<'a>(payload: &'a [u8]) -> Result<Authentication<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let code = cursor.take_i32("Authentication")?;
    match code {
        0 => {
            cursor.finish("AuthenticationOk")?;
            Ok(Authentication::Ok)
        }
        2 => {
            cursor.finish("AuthenticationKerberosV5")?;
            Ok(Authentication::KerberosV5)
        }
        3 => {
            cursor.finish("AuthenticationCleartextPassword")?;
            Ok(Authentication::CleartextPassword)
        }
        5 => {
            let salt = cursor.take_array::<4>("AuthenticationMD5Password")?;
            cursor.finish("AuthenticationMD5Password")?;
            Ok(Authentication::Md5Password(salt))
        }
        7 => {
            cursor.finish("AuthenticationGSS")?;
            Ok(Authentication::Gss)
        }
        8 => Ok(Authentication::GssContinue(cursor.remaining())),
        9 => {
            cursor.finish("AuthenticationSSPI")?;
            Ok(Authentication::Sspi)
        }
        10 => Ok(Authentication::Sasl(parse_string_list(
            cursor.remaining(),
            "AuthenticationSASL",
        )?)),
        11 => Ok(Authentication::SaslContinue(cursor.remaining())),
        12 => Ok(Authentication::SaslFinal(cursor.remaining())),
        _ => Err(ProtocolError::InvalidAuthenticationCode(code)),
    }
}

/// 服务端 `NegotiateProtocolVersion` 消息。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtocolNegotiation<'a> {
    /// 服务端支持的最高协议版本号。
    pub protocol_version: u32,
    /// 服务端不识别的启动选项名称列表。
    pub unrecognized_options: StringList<'a>,
}

fn parse_negotiate_protocol_version<'a>(
    payload: &'a [u8],
) -> Result<ProtocolNegotiation<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let protocol_version = cursor.take_u32("NegotiateProtocolVersion.version")?;
    let count_raw = cursor.take_i32("NegotiateProtocolVersion.count")?;
    let count = usize::try_from(count_raw)
        .map_err(|_| ProtocolError::InvalidField("negative unrecognized option count"))?;
    let options_start = cursor.remaining();
    if options_start.len() < count {
        return Err(err_truncated("NegotiateProtocolVersion.option"));
    }
    let mut rest = options_start;
    for _ in 0..count {
        let cstr = CStr::from_bytes_until_nul(rest)
            .map_err(|_| err_missing_nul("NegotiateProtocolVersion.option"))?;
        rest = rest
            .get(cstr.to_bytes_with_nul().len()..)
            .ok_or_else(|| err_truncated("NegotiateProtocolVersion.option"))?;
    }
    if !rest.is_empty() {
        return Err(err_trailing("NegotiateProtocolVersion"));
    }
    let encoded = std::str::from_utf8(options_start)
        .map_err(|_| err_invalid_utf8("NegotiateProtocolVersion.option"))?;
    Ok(ProtocolNegotiation {
        protocol_version,
        unrecognized_options: StringList { encoded, count },
    })
}

/// 服务端 `BackendKeyData` 消息（协议 3.2 支持 4..=256 字节变长取消密钥）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackendKeyData<'a> {
    /// 后端进程号。
    pub process_id: i32,
    /// 变长取消密钥字节。
    pub secret_key: &'a [u8],
}

impl fmt::Debug for BackendKeyData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendKeyData")
            .field("process_id", &self.process_id)
            .field("secret_key_len", &self.secret_key.len())
            .finish()
    }
}

fn parse_backend_key_data<'a>(payload: &'a [u8]) -> Result<BackendKeyData<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let process_id = cursor.take_i32("BackendKeyData.process_id")?;
    let secret_key = cursor.remaining();
    if !(MIN_CANCEL_KEY_LEN..=MAX_CANCEL_KEY_LEN).contains(&secret_key.len()) {
        return Err(ProtocolError::InvalidField(
            "BackendKeyData secret key length must be within 4..=256 bytes",
        ));
    }
    Ok(BackendKeyData {
        process_id,
        secret_key,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct RawFieldSpan {
    pub(crate) start: u32,
    pub(crate) end: u32,
}

impl RawFieldSpan {
    pub(crate) const ABSENT: Self = Self {
        start: u32::MAX,
        end: 0,
    };

    #[inline]
    fn from_bounds(start: usize, end: usize) -> Option<Self> {
        if start > end {
            return None;
        }
        let start = u32::try_from(start).ok()?;
        let end = u32::try_from(end).ok().filter(|&e| e < u32::MAX)?;
        Some(Self { start, end })
    }

    #[inline]
    pub(crate) const fn is_present(self) -> bool {
        self.end >= self.start
    }

    #[inline]
    fn raw_slice(self, encoded: &[u8]) -> Option<&[u8]> {
        if !self.is_present() {
            return None;
        }
        let start = usize::try_from(self.start).ok()?;
        let end = usize::try_from(self.end).ok()?;
        encoded.get(start..end)
    }

    #[inline]
    fn extract_str(self, encoded: &[u8]) -> Option<&str> {
        std::str::from_utf8(self.raw_slice(encoded)?).ok()
    }
}

/// 已整帧校验的 `ErrorResponse` 或 `NoticeResponse` 诊断字段视图。
#[derive(Clone, Copy)]
pub struct ErrorResponse<'a> {
    encoded: &'a [u8],
    count: usize,
    v_span: RawFieldSpan,
    s_span: RawFieldSpan,
    c_span: RawFieldSpan,
    m_span: RawFieldSpan,
}

impl PartialEq for ErrorResponse<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.encoded == other.encoded
    }
}

impl Eq for ErrorResponse<'_> {}

impl std::hash::Hash for ErrorResponse<'_> {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.encoded.hash(state);
        self.count.hash(state);
    }
}

impl fmt::Debug for ErrorResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErrorResponse")
            .field("fields", &self.count)
            .field("payload_len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

impl<'a> ErrorResponse<'a> {
    /// 原始已校验字段字节（含结尾 `0x00` 终止符）。
    #[must_use]
    #[inline]
    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// 诊断字段条数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// 是否不含任何字段。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// 不可失败地按协议顺序遍历全部 `(tag, value)` 字段。
    #[must_use]
    #[inline]
    pub const fn fields(&self) -> ErrorFieldsIter<'a> {
        ErrorFieldsIter {
            bytes: self.encoded,
            remaining: self.count,
        }
    }

    /// 解析下一条未校验 UTF-8 的原始 `(标签, CStr)` 错误字段并推进扫描游标。
    #[inline]
    fn next_raw_field<'b>(bytes: &mut &'b [u8], remaining: &mut usize) -> Option<(u8, &'b CStr)> {
        if *remaining == 0 {
            return None;
        }
        let (&code, rest) = bytes.split_first()?;
        if code == 0 {
            return None;
        }
        let cstr = CStr::from_bytes_until_nul(rest).ok()?;
        *bytes = rest
            .get(cstr.to_bytes_with_nul().len()..)
            .unwrap_or_default();
        *remaining -= 1;
        Some((code, cstr))
    }

    #[inline]
    pub(crate) const fn preindexed_spans(
        &self,
    ) -> (RawFieldSpan, RawFieldSpan, RawFieldSpan, RawFieldSpan) {
        (self.v_span, self.s_span, self.c_span, self.m_span)
    }

    /// 按单字节标签读取首个匹配字段（`V`/`S`/`C`/`M` 直接命中预索引区间，其余跳过无关字段 UTF-8 校验）。
    #[must_use]
    pub fn field(&self, tag: u8) -> Option<&'a str> {
        match tag {
            b'V' => return self.v_span.extract_str(self.encoded),
            b'S' => return self.s_span.extract_str(self.encoded),
            b'C' => return self.c_span.extract_str(self.encoded),
            b'M' => return self.m_span.extract_str(self.encoded),
            _ => {}
        }
        let mut bytes = self.encoded;
        let mut remaining = self.count;
        while let Some((code, cstr)) = Self::next_raw_field(&mut bytes, &mut remaining) {
            if code == tag {
                return cstr.to_str().ok();
            }
        }
        None
    }

    /// 严重级别（优先 `V`，否则回退首个 `S`，O(1) 零重扫）。
    #[must_use]
    #[inline]
    pub fn severity(&self) -> &'a str {
        self.v_span
            .extract_str(self.encoded)
            .or_else(|| self.s_span.extract_str(self.encoded))
            .unwrap_or_default()
    }

    /// 本地化严重级别（字段 `S`）。
    #[must_use]
    #[inline]
    pub fn localized_severity(&self) -> &'a str {
        self.s_span.extract_str(self.encoded).unwrap_or_default()
    }

    /// 服务端五字符 SQLSTATE 错误码（字段 `C`）。
    #[must_use]
    #[inline]
    pub fn code(&self) -> &'a str {
        self.c_span.extract_str(self.encoded).unwrap_or_default()
    }

    /// 主要诊断消息文本（字段 `M`）。
    #[must_use]
    #[inline]
    pub fn message(&self) -> &'a str {
        self.m_span.extract_str(self.encoded).unwrap_or_default()
    }

    /// 是否为 `FATAL` 或 `PANIC` 级致命错误（O(1) 直接比对预索引字节区间）。
    #[must_use]
    #[inline]
    pub fn is_fatal(&self) -> bool {
        if let Some(v) = self.v_span.raw_slice(self.encoded) {
            return matches!(v, b"FATAL" | b"PANIC");
        }
        matches!(
            self.s_span.raw_slice(self.encoded),
            Some(b"FATAL" | b"PANIC")
        )
    }
}

/// [`ErrorResponse`] 的不可失败精确长度字段迭代器。
#[derive(Clone)]
pub struct ErrorFieldsIter<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for ErrorFieldsIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErrorFieldsIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for ErrorFieldsIter<'a> {
    type Item = (u8, &'a str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (&tag, rest) = self.bytes.split_first()?;
        if tag == 0 {
            self.remaining = 0;
            return None;
        }
        let cstr = CStr::from_bytes_until_nul(rest).ok()?;
        self.bytes = rest
            .get(cstr.to_bytes_with_nul().len()..)
            .unwrap_or_default();
        self.remaining = self.remaining.saturating_sub(1);
        Some((tag, cstr.to_str().unwrap_or_default()))
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        if n >= self.remaining {
            self.bytes = &[];
            self.remaining = 0;
            return None;
        }
        let mut cursor = self.bytes;
        for _ in 0..n {
            let Some((&tag, rest)) = cursor.split_first() else {
                self.bytes = &[];
                self.remaining = 0;
                return None;
            };
            if tag == 0 {
                self.bytes = &[];
                self.remaining = 0;
                return None;
            }
            let Ok(cstr) = CStr::from_bytes_until_nul(rest) else {
                self.bytes = &[];
                self.remaining = 0;
                return None;
            };
            cursor = rest
                .get(cstr.to_bytes_with_nul().len()..)
                .unwrap_or_default();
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

impl ExactSizeIterator for ErrorFieldsIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for ErrorFieldsIter<'_> {}

impl<'a> IntoIterator for ErrorResponse<'a> {
    type Item = (u8, &'a str);
    type IntoIter = ErrorFieldsIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.fields()
    }
}

impl<'a> IntoIterator for &ErrorResponse<'a> {
    type Item = (u8, &'a str);
    type IntoIter = ErrorFieldsIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.fields()
    }
}

/// 供 `DatabaseError` 迭代已校验诊断字节的 O(1) 内部入口。
#[inline]
pub(crate) const fn diagnostic_fields(encoded: &[u8], count: usize) -> ErrorFieldsIter<'_> {
    ErrorFieldsIter {
        bytes: encoded,
        remaining: count,
    }
}

fn parse_error_response<'a>(
    payload: &'a [u8],
    ctx: &'static str,
) -> Result<ErrorResponse<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let mut count = 0_usize;
    let mut v_span = RawFieldSpan::ABSENT;
    let mut s_span = RawFieldSpan::ABSENT;
    let mut c_span = RawFieldSpan::ABSENT;
    let mut m_span = RawFieldSpan::ABSENT;
    loop {
        let tag = cursor.take_u8(ctx)?;
        if tag == 0 {
            cursor.finish(ctx)?;
            return Ok(ErrorResponse {
                encoded: payload,
                count,
                v_span,
                s_span,
                c_span,
                m_span,
            });
        }
        let val_start = payload.len().saturating_sub(cursor.remaining().len());
        let text = cursor.take_cstr(ctx)?;
        let val_end = val_start.saturating_add(text.len());
        if let Some(span) = RawFieldSpan::from_bounds(val_start, val_end) {
            match tag {
                b'V' if !v_span.is_present() => v_span = span,
                b'S' if !s_span.is_present() => s_span = span,
                b'C' if !c_span.is_present() => c_span = span,
                b'M' if !m_span.is_present() => m_span = span,
                _ => {}
            }
        }
        count = count.checked_add(1).ok_or(ProtocolError::InvalidField(
            "diagnostic field count overflow",
        ))?;
    }
}

/// `RowDescription` 中的单列元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldDescription<'a> {
    /// 列名。
    pub name: &'a str,
    /// 来源表 OID（非表列时为 0）。
    pub table_oid: u32,
    /// 列属性编号（非表列时为 0）。
    pub column_attr: i16,
    /// 类型 OID。
    pub type_oid: Oid,
    /// 类型字节长度（变长为负）。
    pub type_size: i16,
    /// 类型修饰符 `atttypmod`。
    pub type_modifier: i32,
    /// 结果值传输格式。
    pub format: Format,
}

/// 已整帧校验的 `RowDescription` 视图。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RowDescription<'a> {
    fields_bytes: &'a [u8],
    count: usize,
}

impl fmt::Debug for RowDescription<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RowDescription")
            .field("columns", &self.count)
            .field("payload_len", &self.fields_bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> RowDescription<'a> {
    /// 列数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// 是否为空列描述。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// 原始列元数据载荷字节长度（用于 O(1) 估算总列名字节数）。
    #[inline]
    pub(crate) const fn fields_bytes_len(&self) -> usize {
        self.fields_bytes.len()
    }

    /// 不可失败地按列序迭代列元数据。
    #[must_use]
    #[inline]
    pub const fn iter(&self) -> RowDescriptionIter<'a> {
        RowDescriptionIter {
            bytes: self.fields_bytes,
            remaining: self.count,
        }
    }
}

/// [`RowDescription`] 的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct RowDescriptionIter<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for RowDescriptionIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RowDescriptionIter")
            .field("remaining", &self.remaining)
            .field("byte_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for RowDescriptionIter<'a> {
    type Item = FieldDescription<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let cstr = CStr::from_bytes_until_nul(self.bytes).ok()?;
        let rest = self.bytes.get(cstr.to_bytes_with_nul().len()..)?;
        let (&meta, next) = rest.split_first_chunk::<18>()?;
        self.bytes = next;
        self.remaining = self.remaining.saturating_sub(1);
        let table_oid = u32::from_be_bytes([meta[0], meta[1], meta[2], meta[3]]);
        let column_attr = i16::from_be_bytes([meta[4], meta[5]]);
        let type_oid = Oid(u32::from_be_bytes([meta[6], meta[7], meta[8], meta[9]]));
        let type_size = i16::from_be_bytes([meta[10], meta[11]]);
        let type_modifier = i32::from_be_bytes([meta[12], meta[13], meta[14], meta[15]]);
        let format_code = i16::from_be_bytes([meta[16], meta[17]]);
        let format = if format_code == 1 {
            Format::Binary
        } else {
            Format::Text
        };
        Some(FieldDescription {
            name: cstr.to_str().unwrap_or_default(),
            table_oid,
            column_attr,
            type_oid,
            type_size,
            type_modifier,
            format,
        })
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        if n >= self.remaining {
            self.bytes = &[];
            self.remaining = 0;
            return None;
        }
        let mut cursor = self.bytes;
        for _ in 0..n {
            let Ok(cstr) = CStr::from_bytes_until_nul(cursor) else {
                self.bytes = &[];
                self.remaining = 0;
                return None;
            };
            let Some(next) = cursor.get(cstr.to_bytes_with_nul().len().saturating_add(18)..) else {
                self.bytes = &[];
                self.remaining = 0;
                return None;
            };
            cursor = next;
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

impl ExactSizeIterator for RowDescriptionIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for RowDescriptionIter<'_> {}

impl<'a> IntoIterator for RowDescription<'a> {
    type Item = FieldDescription<'a>;
    type IntoIter = RowDescriptionIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &RowDescription<'a> {
    type Item = FieldDescription<'a>;
    type IntoIter = RowDescriptionIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub(crate) fn parse_row_description<'a>(
    payload: &'a [u8],
) -> Result<RowDescription<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let count = usize::from(cursor.take_u16("RowDescription.count")?);
    let fields_bytes = cursor.remaining();
    // 每列至少包含 1 字节空名称 NUL + 18 字节元数据，O(1) 提前拦截伪造大列数截断帧。
    if fields_bytes.len() < count.saturating_mul(19) {
        return Err(err_truncated("RowDescription.field_meta"));
    }
    for _ in 0..count {
        let _ = cursor.take_cstr("RowDescription.name")?;
        let (&meta, next) = cursor
            .bytes
            .split_first_chunk::<18>()
            .ok_or_else(|| err_truncated("RowDescription.field_meta"))?;
        cursor.bytes = next;
        let format = i16::from_be_bytes([meta[16], meta[17]]);
        let _ = parse_format_code(format)?;
    }
    cursor.finish("RowDescription")?;
    Ok(RowDescription {
        fields_bytes,
        count,
    })
}

/// 已整帧校验的 `ParameterDescription` 参数 OID 视图（16 字节紧凑布局）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParameterDescription<'a> {
    oid_bytes: &'a [u8],
}

impl fmt::Debug for ParameterDescription<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParameterDescription")
            .field("params", &self.len())
            .field("payload_len", &self.oid_bytes.len())
            .finish_non_exhaustive()
    }
}

/// 内部具名 `TrustedLen` 参数 OID 迭代器，避免不透明返回类型触发 `Arc::from_iter` 二次堆分配。
pub(crate) type ParamOidIter<'a> =
    std::iter::Map<std::iter::Copied<std::slice::Iter<'a, [u8; 4]>>, fn([u8; 4]) -> Oid>;

impl<'a> ParameterDescription<'a> {
    /// 参数个数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.oid_bytes.len() / 4
    }

    /// 是否无参数。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.oid_bytes.is_empty()
    }

    /// 不可失败地迭代全部参数类型 OID。
    #[must_use]
    #[inline]
    pub const fn iter(&self) -> ParameterDescriptionIter<'a> {
        ParameterDescriptionIter {
            oid_bytes: self.oid_bytes,
        }
    }

    /// 供内部构造 `Arc<[Oid]>` 使用的具体 `TrustedLen` 迭代器，免去临时 `Vec` 二次堆分配。
    #[inline]
    pub(crate) fn iter_trusted(&self) -> ParamOidIter<'a> {
        #[inline]
        const fn decode_oid(chunk: [u8; 4]) -> Oid {
            Oid(u32::from_be_bytes(chunk))
        }
        self.oid_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(decode_oid)
    }
}

/// [`ParameterDescription`] 的不可失败精确长度参数类型 OID 迭代器。
#[derive(Clone)]
pub struct ParameterDescriptionIter<'a> {
    oid_bytes: &'a [u8],
}

impl fmt::Debug for ParameterDescriptionIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParameterDescriptionIter")
            .field("remaining", &self.len())
            .field("byte_len", &self.oid_bytes.len())
            .finish_non_exhaustive()
    }
}

impl Iterator for ParameterDescriptionIter<'_> {
    type Item = Oid;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&chunk, rest) = self.oid_bytes.split_first_chunk::<4>()?;
        self.oid_bytes = rest;
        Some(Oid(u32::from_be_bytes(chunk)))
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(4) else {
            self.oid_bytes = &[];
            return None;
        };
        let Some(rest) = self.oid_bytes.get(skip_bytes..) else {
            self.oid_bytes = &[];
            return None;
        };
        self.oid_bytes = rest;
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.oid_bytes.len() / 4;
        (len, Some(len))
    }
}

impl DoubleEndedIterator for ParameterDescriptionIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let (rest, &chunk) = self.oid_bytes.split_last_chunk::<4>()?;
        self.oid_bytes = rest;
        Some(Oid(u32::from_be_bytes(chunk)))
    }

    #[inline]
    fn nth_back(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(4) else {
            self.oid_bytes = &[];
            return None;
        };
        let Some(keep_len) = self.oid_bytes.len().checked_sub(skip_bytes) else {
            self.oid_bytes = &[];
            return None;
        };
        let Some(rest) = self.oid_bytes.get(..keep_len) else {
            self.oid_bytes = &[];
            return None;
        };
        self.oid_bytes = rest;
        self.next_back()
    }
}

impl ExactSizeIterator for ParameterDescriptionIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.oid_bytes.len() / 4
    }
}

impl std::iter::FusedIterator for ParameterDescriptionIter<'_> {}

impl<'a> IntoIterator for ParameterDescription<'a> {
    type Item = Oid;
    type IntoIter = ParameterDescriptionIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &ParameterDescription<'a> {
    type Item = Oid;
    type IntoIter = ParameterDescriptionIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

fn parse_parameter_description<'a>(
    payload: &'a [u8],
) -> Result<ParameterDescription<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let count = usize::from(cursor.take_u16("ParameterDescription.count")?);
    let expected_len = count.checked_mul(4).ok_or(ProtocolError::InvalidField(
        "ParameterDescription length overflow",
    ))?;
    let oid_bytes = cursor.take_bytes(expected_len, "ParameterDescription.oids")?;
    cursor.finish("ParameterDescription")?;
    Ok(ParameterDescription { oid_bytes })
}

/// 已整帧校验的 `DataRow` 借用视图。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataRow<'a> {
    fields_bytes: &'a [u8],
    columns: usize,
}

impl fmt::Debug for DataRow<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataRow")
            .field("columns", &self.columns)
            .field("payload_len", &self.fields_bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> DataRow<'a> {
    /// 列数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.columns
    }

    /// 是否为零列数据行。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.columns == 0
    }

    /// 内部已校验字段区原始字节（不含 2 字节列数头）。
    #[inline]
    pub(crate) const fn fields_bytes(&self) -> &'a [u8] {
        self.fields_bytes
    }

    /// 不可失败地按列序迭代列字节（`None` 表示 SQL NULL）。
    #[must_use]
    #[inline]
    pub const fn iter(&self) -> DataRowIter<'a> {
        DataRowIter {
            bytes: self.fields_bytes,
            remaining: self.columns,
        }
    }
}

/// [`DataRow`] 的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct DataRowIter<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for DataRowIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataRowIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for DataRowIter<'a> {
    type Item = Option<&'a [u8]>;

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
            return Some(None);
        }
        let len = usize::try_from(len).ok()?;
        let (field, next) = rest.split_at_checked(len)?;
        self.bytes = next;
        Some(Some(field))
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
                continue;
            }
            let len = usize::try_from(len).ok()?;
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

impl ExactSizeIterator for DataRowIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for DataRowIter<'_> {}

impl<'a> IntoIterator for DataRow<'a> {
    type Item = Option<&'a [u8]>;
    type IntoIter = DataRowIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &DataRow<'a> {
    type Item = Option<&'a [u8]>;
    type IntoIter = DataRowIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[inline]
pub(crate) fn parse_data_row<'a>(payload: &'a [u8]) -> Result<DataRow<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let columns = usize::from(cursor.take_u16("DataRow.columns")?);
    let fields_bytes = cursor.remaining();
    if fields_bytes.len() < columns.saturating_mul(4) {
        return Err(err_truncated("DataRow.field_len"));
    }
    for _ in 0..columns {
        let len = cursor.take_i32("DataRow.field_len")?;
        let len = match usize::try_from(len) {
            Ok(n) => n,
            Err(_) if len == -1 => continue,
            Err(_) => return Err(err_invalid("invalid negative DataRow field length")),
        };
        cursor.skip_bytes(len, "DataRow.field")?;
    }
    cursor.finish("DataRow")?;
    Ok(DataRow {
        fields_bytes,
        columns,
    })
}

#[inline(always)]
fn validate_single_column_row(payload: &[u8]) -> Result<(&[u8], Option<&[u8]>), ProtocolError> {
    let (&[c0, c1], fields_bytes) = payload
        .split_first_chunk::<2>()
        .ok_or_else(|| err_truncated("scalar DataRow"))?;
    let (&[l0, l1, l2, l3], rest) = fields_bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| err_truncated("scalar DataRow"))?;
    if u16::from_be_bytes([c0, c1]) != 1 {
        return Err(err_invalid("scalar DataRow requires exactly 1 column"));
    }
    let len = i32::from_be_bytes([l0, l1, l2, l3]);
    let len = match usize::try_from(len) {
        Ok(n) => n,
        Err(_) if len == -1 => {
            if !rest.is_empty() {
                return Err(err_trailing("scalar DataRow NULL"));
            }
            return Ok((fields_bytes, None));
        }
        Err(_) => return Err(err_invalid("invalid negative scalar DataRow length")),
    };
    if rest.len() != len {
        return Err(if rest.len() < len {
            err_truncated("scalar DataRow value")
        } else {
            err_trailing("scalar DataRow value")
        });
    }
    Ok((fields_bytes, Some(rest)))
}

/// 单列标量快路径：零循环直接校验并借出唯一列值。
#[inline(always)]
pub(crate) fn parse_scalar_data_row(payload: &[u8]) -> Result<Option<&[u8]>, ProtocolError> {
    validate_single_column_row(payload).map(|(_, value)| value)
}

/// 单列 `DataRow` 快路径：一次校验并直接返回含 4 字节长度头的已校验 [`DataRow`]。
#[inline(always)]
pub(crate) fn parse_single_column_data_row(payload: &[u8]) -> Result<DataRow<'_>, ProtocolError> {
    let (fields_bytes, _) = validate_single_column_row(payload)?;
    Ok(DataRow {
        fields_bytes,
        columns: 1,
    })
}
/// `CopyInResponse` / `CopyOutResponse` 头信息。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CopyResponse<'a> {
    /// 整体传输格式（文本或二进制）。
    pub overall_format: Format,
    /// 列数。
    pub columns: usize,
    column_format_bytes: &'a [u8],
}

impl fmt::Debug for CopyResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyResponse")
            .field("overall_format", &self.overall_format)
            .field("columns", &self.columns)
            .field("payload_len", &self.column_format_bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> CopyResponse<'a> {
    /// 列数。
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.columns
    }

    /// 是否为零列 `COPY` 响应。
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.columns == 0
    }

    /// 不可失败地按列序迭代各列传输格式。
    #[must_use]
    #[inline]
    pub const fn column_formats(&self) -> CopyResponseIter<'a> {
        CopyResponseIter {
            format_bytes: self.column_format_bytes,
        }
    }
}

/// [`CopyResponse`] 各列传输格式的不可失败精确长度迭代器。
#[derive(Clone)]
pub struct CopyResponseIter<'a> {
    format_bytes: &'a [u8],
}

impl fmt::Debug for CopyResponseIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyResponseIter")
            .field("remaining", &self.len())
            .finish_non_exhaustive()
    }
}

impl Iterator for CopyResponseIter<'_> {
    type Item = Format;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&chunk, rest) = self.format_bytes.split_first_chunk::<2>()?;
        self.format_bytes = rest;
        Some(if i16::from_be_bytes(chunk) == 1 {
            Format::Binary
        } else {
            Format::Text
        })
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(2) else {
            self.format_bytes = &[];
            return None;
        };
        let Some(rest) = self.format_bytes.get(skip_bytes..) else {
            self.format_bytes = &[];
            return None;
        };
        self.format_bytes = rest;
        self.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.format_bytes.len() / 2;
        (len, Some(len))
    }
}

impl DoubleEndedIterator for CopyResponseIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let (rest, &chunk) = self.format_bytes.split_last_chunk::<2>()?;
        self.format_bytes = rest;
        Some(if i16::from_be_bytes(chunk) == 1 {
            Format::Binary
        } else {
            Format::Text
        })
    }

    #[inline]
    fn nth_back(&mut self, n: usize) -> Option<Self::Item> {
        let Some(skip_bytes) = n.checked_mul(2) else {
            self.format_bytes = &[];
            return None;
        };
        let Some(keep_len) = self.format_bytes.len().checked_sub(skip_bytes) else {
            self.format_bytes = &[];
            return None;
        };
        let Some(rest) = self.format_bytes.get(..keep_len) else {
            self.format_bytes = &[];
            return None;
        };
        self.format_bytes = rest;
        self.next_back()
    }
}

impl ExactSizeIterator for CopyResponseIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.format_bytes.len() / 2
    }
}

impl std::iter::FusedIterator for CopyResponseIter<'_> {}

impl<'a> IntoIterator for CopyResponse<'a> {
    type Item = Format;
    type IntoIter = CopyResponseIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.column_formats()
    }
}

impl<'a> IntoIterator for &CopyResponse<'a> {
    type Item = Format;
    type IntoIter = CopyResponseIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.column_formats()
    }
}

fn parse_copy_response<'a>(
    payload: &'a [u8],
    ctx: &'static str,
) -> Result<CopyResponse<'a>, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let overall_code = cursor.take_u8(ctx)?;
    let overall_format = parse_format_code(i16::from(overall_code))?;
    let columns = usize::from(cursor.take_u16(ctx)?);
    let bytes_len = columns.checked_mul(2).ok_or(ProtocolError::InvalidField(
        "CopyResponse column count overflow",
    ))?;
    let column_format_bytes = cursor.take_bytes(bytes_len, ctx)?;
    for chunk in column_format_bytes.as_chunks::<2>().0 {
        let format = parse_format_code(i16::from_be_bytes(*chunk))?;
        if overall_format == Format::Text && format != Format::Text {
            return Err(err_invalid("text COPY response contains a binary column"));
        }
    }
    cursor.finish(ctx)?;
    Ok(CopyResponse {
        overall_format,
        columns,
        column_format_bytes,
    })
}

/// 解析后的 `CommandComplete` 命令标签。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandTag<'a> {
    /// 插入行完成标签（`INSERT <oid> <rows>`）。
    Insert {
        /// 服务端报告的原始 OID 字段；PostgreSQL 19 固定返回 0。
        oid: u32,
        /// 受影响行数。
        rows: u64,
    },
    /// 查询或 `SELECT INTO` 完成标签及返回行数（`SELECT <rows>`）。
    Select(u64),
    /// 更新行完成标签及受影响行数（`UPDATE <rows>`）。
    Update(u64),
    /// 删除行完成标签及受影响行数（`DELETE <rows>`）。
    Delete(u64),
    /// 合并变更完成标签及受影响行数（`MERGE <rows>`）。
    Merge(u64),
    /// 游标移动完成标签及移动行数（`MOVE <rows>`）。
    Move(u64),
    /// 游标拉取完成标签及返回行数（`FETCH <rows>`）。
    Fetch(u64),
    /// 批量导入或导出完成标签及处理行数（`COPY <rows>`）。
    Copy(u64),
    /// 显式开启事务块完成标签（`BEGIN` 或 `START TRANSACTION`）。
    Begin,
    /// 提交当前事务完成标签（`COMMIT`）。
    Commit,
    /// 回滚当前事务或回滚至保存点完成标签（`ROLLBACK`）。
    Rollback,
    /// 建立事务保存点完成标签（`SAVEPOINT`）。
    Savepoint,
    /// 释放事务保存点完成标签（`RELEASE`）。
    Release,
    /// 注册异步通知通道监听完成标签（`LISTEN`）。
    Listen,
    /// 取消异步通知通道监听完成标签（`UNLISTEN`）。
    Unlisten,
    /// 释放单个或全部 SQL 预备语句完成标签（`DEALLOCATE` 或 `DEALLOCATE ALL`）。
    Deallocate {
        /// 是否为释放全部预备语句的 `DEALLOCATE ALL`。
        all: bool,
    },
    /// 清理会话级缓存资源完成标签及子命令名称（如 `DISCARD ALL`、`DISCARD PLANS`）。
    Discard(&'a str),
    /// 调用存储过程完成标签（`CALL`）。
    Call,
    /// 其他合法 SQL 命令完成标签原文（如 `CREATE TABLE`、`REPACK`、`WAIT`）。
    Other(&'a str),
}

impl CommandTag<'_> {
    pub(crate) fn invalidates_statements(&self) -> bool {
        matches!(self, Self::Deallocate { all: true })
            || matches!(self, Self::Discard(kind) if kind.eq_ignore_ascii_case("ALL"))
    }

    /// 返回命令报告的受影响行数（无行数语义的命令返回 `None`）。
    #[must_use]
    #[inline]
    pub const fn rows_affected(&self) -> Option<u64> {
        match *self {
            Self::Insert { rows, .. }
            | Self::Select(rows)
            | Self::Update(rows)
            | Self::Delete(rows)
            | Self::Merge(rows)
            | Self::Move(rows)
            | Self::Fetch(rows)
            | Self::Copy(rows) => Some(rows),
            _ => None,
        }
    }
}

/// 解析 PostgreSQL `CommandComplete` 标签字符串。
pub fn parse_command_tag(tag: &str) -> Result<CommandTag<'_>, ProtocolError> {
    if let Some((_, command)) = common_command_tag(tag) {
        return Ok(command);
    }
    if tag.contains('\0') {
        return Err(ProtocolError::InvalidField(
            "CommandComplete tag contains NUL",
        ));
    }
    parse_command_tag_general(tag)
}
#[inline]
fn parse_ascii_u64(s: &str, ctx: &'static str) -> Result<u64, ProtocolError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(ProtocolError::InvalidField(ctx));
    }
    let mut acc = 0_u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ProtocolError::InvalidField(ctx));
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(ProtocolError::InvalidField(ctx))?;
    }
    Ok(acc)
}

#[inline]
fn is_valid_deallocate_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if first == b'"' {
        if bytes.len() < 3 || bytes.last() != Some(&b'"') {
            return false;
        }
        let Some(inner) = bytes.get(1..bytes.len().saturating_sub(1)) else {
            return false;
        };
        let mut idx = 0_usize;
        while let Some(&b) = inner.get(idx) {
            if b == b'"' {
                if inner.get(idx.saturating_add(1)) != Some(&b'"') {
                    return false;
                }
                idx = idx.saturating_add(2);
            } else {
                idx = idx.saturating_add(1);
            }
        }
        return true;
    }
    (first.is_ascii_alphabetic() || first == b'_' || first >= 0x80)
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80)
}

#[inline]
fn parse_ascii_u32(s: &str, ctx: &'static str) -> Result<u32, ProtocolError> {
    let v = parse_ascii_u64(s, ctx)?;
    u32::try_from(v).map_err(|_| ProtocolError::InvalidField(ctx))
}

fn parse_command_tag_general(tag: &str) -> Result<CommandTag<'_>, ProtocolError> {
    if tag.is_empty() {
        return Err(ProtocolError::InvalidField("empty CommandComplete tag"));
    }
    if let Some((cmd, count_str)) = tag.split_once(' ') {
        match cmd {
            "INSERT" => {
                let (oid_str, rows_str) = count_str
                    .split_once(' ')
                    .ok_or(ProtocolError::InvalidField("malformed INSERT command tag"))?;
                let oid = parse_ascii_u32(oid_str, "invalid INSERT OID in command tag")?;
                let rows = parse_ascii_u64(rows_str, "invalid INSERT row count in command tag")?;
                return Ok(CommandTag::Insert { oid, rows });
            }
            "SELECT" => {
                let rows = parse_ascii_u64(count_str, "invalid SELECT row count")?;
                return Ok(CommandTag::Select(rows));
            }
            "UPDATE" => {
                let rows = parse_ascii_u64(count_str, "invalid UPDATE row count")?;
                return Ok(CommandTag::Update(rows));
            }
            "DELETE" => {
                let rows = parse_ascii_u64(count_str, "invalid DELETE row count")?;
                return Ok(CommandTag::Delete(rows));
            }
            "MERGE" => {
                let rows = parse_ascii_u64(count_str, "invalid MERGE row count")?;
                return Ok(CommandTag::Merge(rows));
            }
            "MOVE" => {
                let rows = parse_ascii_u64(count_str, "invalid MOVE row count")?;
                return Ok(CommandTag::Move(rows));
            }
            "FETCH" => {
                let rows = parse_ascii_u64(count_str, "invalid FETCH row count")?;
                return Ok(CommandTag::Fetch(rows));
            }
            "COPY" => {
                let rows = parse_ascii_u64(count_str, "invalid COPY row count")?;
                return Ok(CommandTag::Copy(rows));
            }
            "DISCARD" => {
                if count_str.eq_ignore_ascii_case("ALL")
                    || count_str.eq_ignore_ascii_case("PLANS")
                    || count_str.eq_ignore_ascii_case("SEQUENCES")
                    || count_str.eq_ignore_ascii_case("TEMP")
                    || count_str.eq_ignore_ascii_case("TEMPORARY")
                {
                    return Ok(CommandTag::Discard(count_str));
                }
                return Err(ProtocolError::InvalidField("malformed DISCARD command tag"));
            }
            "DEALLOCATE" => {
                if count_str.eq_ignore_ascii_case("ALL") {
                    return Ok(CommandTag::Deallocate { all: true });
                }
                if is_valid_deallocate_ident(count_str) {
                    return Ok(CommandTag::Deallocate { all: false });
                }
                return Err(ProtocolError::InvalidField(
                    "malformed DEALLOCATE command tag",
                ));
            }
            _ => {}
        }
    }
    if tag == "DISCARD" {
        return Err(ProtocolError::InvalidField("malformed DISCARD command tag"));
    }
    Ok(match tag {
        "START TRANSACTION" => CommandTag::Begin,
        "LISTEN" => CommandTag::Listen,
        "UNLISTEN" => CommandTag::Unlisten,
        "DEALLOCATE" => CommandTag::Deallocate { all: false },
        "CALL" => CommandTag::Call,
        _ => CommandTag::Other(tag),
    })
}

/// `CommandComplete` 单遍解析结果（保留常见 OLTP 标签零拷贝静态路径）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedCommandComplete<'a> {
    pub(crate) raw: &'a str,
    pub(crate) static_tag: Option<&'static str>,
    pub(crate) tag: CommandTag<'a>,
}

/// 常用命令标签的文本查找和带 NUL 线协议查找共用一份映射，帧解析直接匹配完整载荷。
macro_rules! common_commands {
    ($( $wire:ident: $text:literal => $command:expr ),+ $(,)?) => {
        #[inline]
        pub(crate) fn common_command_tag(tag: &str) -> Option<(&'static str, CommandTag<'static>)> {
            match tag {
                $($text => Some(($text, $command)),)+
                _ => None,
            }
        }

        #[inline]
        pub(crate) fn parse_command_complete(payload: &[u8]) -> Result<ParsedCommandComplete<'_>, ProtocolError> {
            $(const $wire: &[u8] = concat!($text, "\0").as_bytes();)+
            match payload {
                $($wire => Ok(ParsedCommandComplete {
                    raw: $text,
                    static_tag: Some($text),
                    tag: $command,
                }),)+
                _ => parse_command_complete_slow(payload),
            }
        }
    }
}

common_commands! {
    SELECT_ONE: "SELECT 1" => CommandTag::Select(1),
    SELECT_ZERO: "SELECT 0" => CommandTag::Select(0),
    UPDATE_ONE: "UPDATE 1" => CommandTag::Update(1),
    UPDATE_ZERO: "UPDATE 0" => CommandTag::Update(0),
    INSERT_ONE: "INSERT 0 1" => CommandTag::Insert { oid: 0, rows: 1 },
    INSERT_ZERO: "INSERT 0 0" => CommandTag::Insert { oid: 0, rows: 0 },
    DELETE_ONE: "DELETE 1" => CommandTag::Delete(1),
    DELETE_ZERO: "DELETE 0" => CommandTag::Delete(0),
    BEGIN: "BEGIN" => CommandTag::Begin,
    COMMIT: "COMMIT" => CommandTag::Commit,
    ROLLBACK: "ROLLBACK" => CommandTag::Rollback,
    SAVEPOINT: "SAVEPOINT" => CommandTag::Savepoint,
    RELEASE: "RELEASE" => CommandTag::Release,
}
#[inline]
fn parse_ascii_digits_bytes(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    let mut acc = 0_u64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

#[inline(never)]
fn parse_command_complete_slow(payload: &[u8]) -> Result<ParsedCommandComplete<'_>, ProtocolError> {
    if let Some((&0, raw_bytes)) = payload.split_last() {
        let fast_tag = if let Some(digits) = raw_bytes.strip_prefix(b"SELECT ") {
            parse_ascii_digits_bytes(digits).map(CommandTag::Select)
        } else if let Some(digits) = raw_bytes.strip_prefix(b"INSERT 0 ") {
            parse_ascii_digits_bytes(digits).map(|rows| CommandTag::Insert { oid: 0, rows })
        } else if let Some(digits) = raw_bytes.strip_prefix(b"UPDATE ") {
            parse_ascii_digits_bytes(digits).map(CommandTag::Update)
        } else if let Some(digits) = raw_bytes.strip_prefix(b"DELETE ") {
            parse_ascii_digits_bytes(digits).map(CommandTag::Delete)
        } else if let Some(digits) = raw_bytes.strip_prefix(b"COPY ") {
            parse_ascii_digits_bytes(digits).map(CommandTag::Copy)
        } else if let Some(digits) = raw_bytes.strip_prefix(b"MERGE ") {
            parse_ascii_digits_bytes(digits).map(CommandTag::Merge)
        } else if let Some(digits) = raw_bytes.strip_prefix(b"FETCH ") {
            parse_ascii_digits_bytes(digits).map(CommandTag::Fetch)
        } else if let Some(digits) = raw_bytes.strip_prefix(b"MOVE ") {
            parse_ascii_digits_bytes(digits).map(CommandTag::Move)
        } else {
            None
        };
        if let Some(tag) = fast_tag
            && let Ok(raw) = std::str::from_utf8(raw_bytes)
        {
            return Ok(ParsedCommandComplete {
                raw,
                static_tag: None,
                tag,
            });
        }
    }
    let mut cursor = Cursor::new(payload);
    let raw = cursor.take_cstr("CommandComplete")?;
    cursor.finish("CommandComplete")?;
    let tag = parse_command_tag_general(raw)?;
    Ok(ParsedCommandComplete {
        raw,
        static_tag: None,
        tag,
    })
}

/// 单遍解析 `ReadyForQuery` 帧载荷（1 字节事务状态指示符）。
#[inline]
pub(crate) fn parse_ready_for_query(payload: &[u8]) -> Result<TransactionStatus, ProtocolError> {
    if let [byte] = *payload {
        TransactionStatus::from_byte(byte)
    } else if payload.is_empty() {
        Err(err_truncated("ReadyForQuery"))
    } else {
        Err(err_trailing("ReadyForQuery"))
    }
}

/// 识别连续未读切片头部的完整 `ReadyForQuery(6B)` 帧并返回事务状态。
#[inline(always)]
pub(crate) fn match_fused_ready_for_query(unread: &[u8]) -> Option<TransactionStatus> {
    let (&[b'Z', 0, 0, 0, 5, st], _) = unread.split_first_chunk::<6>()? else {
        return None;
    };
    match st {
        b'I' => Some(TransactionStatus::Idle),
        b'T' => Some(TransactionStatus::InTransaction),
        b'E' => Some(TransactionStatus::FailedTransaction),
        _ => None,
    }
}

/// 识别并切分连续缓冲头部的完整单行 `SELECT 1` 独立同步响应序列：
/// `BindComplete(5B) + DataRow(5B + payload) + CommandComplete("SELECT 1\0", 14B) + ReadyForQuery(6B)`（共 `30 + payload.len()` 字节）。
#[inline(always)]
pub(crate) fn match_fused_select1_ready(
    unread: &[u8],
    max_row_payload: usize,
) -> Option<(&[u8], TransactionStatus, usize)> {
    let (&[b'2', 0, 0, 0, 4, b'D', d0, d1, d2, d3], after_tag) =
        unread.split_first_chunk::<10>()?
    else {
        return None;
    };
    let d_declared = u32::from_be_bytes([d0, d1, d2, d3]);
    let d_payload_len = usize::try_from(d_declared.checked_sub(4)?).ok()?;
    if d_payload_len > max_row_payload {
        return None;
    }
    let (d_payload, after_row) = after_tag.split_at_checked(d_payload_len)?;
    let (
        &[
            b'C',
            0,
            0,
            0,
            13,
            b'S',
            b'E',
            b'L',
            b'E',
            b'C',
            b'T',
            b' ',
            b'1',
            0,
            b'Z',
            0,
            0,
            0,
            5,
            st,
        ],
        _,
    ) = after_row.split_first_chunk::<20>()?
    else {
        return None;
    };
    let status = match st {
        b'I' => TransactionStatus::Idle,
        b'T' => TransactionStatus::InTransaction,
        b'E' => TransactionStatus::FailedTransaction,
        _ => return None,
    };
    Some((d_payload, status, 30 + d_payload_len))
}

/// 识别并切分连续缓冲头部的组模式单行 `SELECT 1` 成员响应序列：
/// `BindComplete(5B) + DataRow(5B + payload) + CommandComplete("SELECT 1\0", 14B)`（共 `24 + payload.len()` 字节）。
#[inline(always)]
pub(crate) fn match_fused_select1_group_member(
    unread: &[u8],
    max_row_payload: usize,
) -> Option<(&[u8], usize)> {
    let (&[b'2', 0, 0, 0, 4, b'D', d0, d1, d2, d3], after_tag) =
        unread.split_first_chunk::<10>()?
    else {
        return None;
    };
    let d_declared = u32::from_be_bytes([d0, d1, d2, d3]);
    let d_payload_len = usize::try_from(d_declared.checked_sub(4)?).ok()?;
    if d_payload_len > max_row_payload {
        return None;
    }
    let (d_payload, after_row) = after_tag.split_at_checked(d_payload_len)?;
    let (
        &[
            b'C',
            0,
            0,
            0,
            13,
            b'S',
            b'E',
            b'L',
            b'E',
            b'C',
            b'T',
            b' ',
            b'1',
            0,
        ],
        _,
    ) = after_row.split_first_chunk::<14>()?
    else {
        return None;
    };
    Some((d_payload, 24 + d_payload_len))
}

/// 识别并切分无结果行预备语句的完整 3 帧响应序列：
/// `BindComplete(5B) + CommandComplete(5B + payload) + ReadyForQuery(6B)`（共 `16 + payload.len()` 字节）。
#[inline(always)]
pub(crate) fn match_fused_exec_ready(
    unread: &[u8],
    max_cmd_payload: usize,
) -> Option<(&[u8], TransactionStatus, usize)> {
    let (&[b'2', 0, 0, 0, 4, b'C', c0, c1, c2, c3], after_c) = unread.split_first_chunk::<10>()?
    else {
        return None;
    };
    let c_declared = u32::from_be_bytes([c0, c1, c2, c3]);
    let c_payload_len = usize::try_from(c_declared.checked_sub(4)?).ok()?;
    if c_payload_len > max_cmd_payload {
        return None;
    }
    let (c_payload, after_cmd) = after_c.split_at_checked(c_payload_len)?;
    let status = match_fused_ready_for_query(after_cmd)?;
    Some((c_payload, status, 16 + c_payload_len))
}

/// 识别并切分组模式无结果行或零行预备语句的成员响应序列：
/// `BindComplete(5B) + CommandComplete(5B + payload)`（共 `10 + payload.len()` 字节）。
#[inline(always)]
pub(crate) fn match_fused_exec_group_member(
    unread: &[u8],
    max_cmd_payload: usize,
) -> Option<(&[u8], usize)> {
    let (&[b'2', 0, 0, 0, 4, b'C', c0, c1, c2, c3], after_c) = unread.split_first_chunk::<10>()?
    else {
        return None;
    };
    let c_declared = u32::from_be_bytes([c0, c1, c2, c3]);
    let c_payload_len = usize::try_from(c_declared.checked_sub(4)?).ok()?;
    if c_payload_len > max_cmd_payload {
        return None;
    }
    let (c_payload, _) = after_c.split_at_checked(c_payload_len)?;
    Some((c_payload, 10 + c_payload_len))
}

/// 识别并切分组模式单行返回查询或 `RETURNING` 语句的成员响应序列：
/// `BindComplete(5B) + DataRow(5B + d_payload) + CommandComplete(5B + c_payload)`（共 `15 + d_payload.len() + c_payload.len()` 字节）。
#[inline(always)]
pub(crate) fn match_fused_one_row_group_member(
    unread: &[u8],
    max_row_payload: usize,
    max_cmd_payload: usize,
) -> Option<(&[u8], &[u8], usize)> {
    let (&[b'2', 0, 0, 0, 4, b'D', d0, d1, d2, d3], after_d_hdr) =
        unread.split_first_chunk::<10>()?
    else {
        return None;
    };
    let d_declared = u32::from_be_bytes([d0, d1, d2, d3]);
    let d_payload_len = usize::try_from(d_declared.checked_sub(4)?).ok()?;
    if d_payload_len > max_row_payload {
        return None;
    }
    let (d_payload, after_row) = after_d_hdr.split_at_checked(d_payload_len)?;
    let (&[b'C', c0, c1, c2, c3], after_c_hdr) = after_row.split_first_chunk::<5>()? else {
        return None;
    };
    let c_declared = u32::from_be_bytes([c0, c1, c2, c3]);
    let c_payload_len = usize::try_from(c_declared.checked_sub(4)?).ok()?;
    if c_payload_len > max_cmd_payload {
        return None;
    }
    let (c_payload, _) = after_c_hdr.split_at_checked(c_payload_len)?;
    Some((d_payload, c_payload, 15 + d_payload_len + c_payload_len))
}

/// 识别并切分单行返回查询或 `RETURNING` 语句的完整 4 帧响应序列
/// （`BindComplete` + `DataRow` + 任意 `CommandComplete` + `ReadyForQuery`）。
#[inline(always)]
pub(crate) fn match_fused_one_row_ready(
    unread: &[u8],
    max_row_payload: usize,
    max_cmd_payload: usize,
) -> Option<(&[u8], &[u8], TransactionStatus, usize)> {
    let (&[b'2', 0, 0, 0, 4, b'D', d0, d1, d2, d3], after_d_hdr) =
        unread.split_first_chunk::<10>()?
    else {
        return None;
    };
    let d_declared = u32::from_be_bytes([d0, d1, d2, d3]);
    let d_payload_len = usize::try_from(d_declared.checked_sub(4)?).ok()?;
    if d_payload_len > max_row_payload {
        return None;
    }
    let (d_payload, after_row) = after_d_hdr.split_at_checked(d_payload_len)?;
    let (&[b'C', c0, c1, c2, c3], after_c_hdr) = after_row.split_first_chunk::<5>()? else {
        return None;
    };
    let c_declared = u32::from_be_bytes([c0, c1, c2, c3]);
    let c_payload_len = usize::try_from(c_declared.checked_sub(4)?).ok()?;
    if c_payload_len > max_cmd_payload {
        return None;
    }
    let (c_payload, after_cmd) = after_c_hdr.split_at_checked(c_payload_len)?;
    let status = match_fused_ready_for_query(after_cmd)?;
    Some((
        d_payload,
        c_payload,
        status,
        21 + d_payload_len + c_payload_len,
    ))
}

/// 识别并切分无行简单查询命令（如 `BEGIN`、`COMMIT`、`ROLLBACK`、DDL）的完整 2 帧响应序列
/// （`CommandComplete` + `ReadyForQuery`）。
#[inline(always)]
pub(crate) fn match_fused_simple_cmd_ready(
    unread: &[u8],
    max_cmd_payload: usize,
) -> Option<(&[u8], TransactionStatus, usize)> {
    let (&[b'C', c0, c1, c2, c3], after_c_hdr) = unread.split_first_chunk::<5>()? else {
        return None;
    };
    let c_declared = u32::from_be_bytes([c0, c1, c2, c3]);
    let c_payload_len = usize::try_from(c_declared.checked_sub(4)?).ok()?;
    if c_payload_len > max_cmd_payload {
        return None;
    }
    let (c_payload, after_cmd) = after_c_hdr.split_at_checked(c_payload_len)?;
    let status = match_fused_ready_for_query(after_cmd)?;
    Some((c_payload, status, 11 + c_payload_len))
}

/// 识别并切分单往返预备事务（`BEGIN` + 单行返回语句如 `UPDATE ... RETURNING` + `COMMIT` + `Sync`）
/// 的完整 8 帧成功响应序列（共 `54 + d_payload.len() + c_payload.len()` 字节）。
#[inline(always)]
pub(crate) fn match_fused_single_tx_one_row(
    unread: &[u8],
    max_row_payload: usize,
    max_cmd_payload: usize,
) -> Option<(&[u8], &[u8], usize)> {
    let (
        &[
            b'2',
            0,
            0,
            0,
            4,
            b'C',
            0,
            0,
            0,
            10,
            b'B',
            b'E',
            b'G',
            b'I',
            b'N',
            0,
            b'2',
            0,
            0,
            0,
            4,
            b'D',
            d0,
            d1,
            d2,
            d3,
        ],
        after_d_hdr,
    ) = unread.split_first_chunk::<26>()?
    else {
        return None;
    };
    let d_declared = u32::from_be_bytes([d0, d1, d2, d3]);
    let d_payload_len = usize::try_from(d_declared.checked_sub(4)?).ok()?;
    if d_payload_len > max_row_payload {
        return None;
    }
    let (d_payload, after_row) = after_d_hdr.split_at_checked(d_payload_len)?;
    let (&[b'C', c0, c1, c2, c3], after_c_hdr) = after_row.split_first_chunk::<5>()? else {
        return None;
    };
    let c_declared = u32::from_be_bytes([c0, c1, c2, c3]);
    let c_payload_len = usize::try_from(c_declared.checked_sub(4)?).ok()?;
    if c_payload_len > max_cmd_payload {
        return None;
    }
    let (c_payload, after_body) = after_c_hdr.split_at_checked(c_payload_len)?;
    let (
        &[
            b'2',
            0,
            0,
            0,
            4,
            b'C',
            0,
            0,
            0,
            11,
            b'C',
            b'O',
            b'M',
            b'M',
            b'I',
            b'T',
            0,
            b'Z',
            0,
            0,
            0,
            5,
            b'I',
        ],
        _,
    ) = after_body.split_first_chunk::<23>()?
    else {
        return None;
    };
    Some((d_payload, c_payload, 54 + d_payload_len + c_payload_len))
}

/// 识别并切分单往返预备事务（`BEGIN` + 无行 DML + `COMMIT` + `Sync`）的完整 7 帧成功响应序列（共 `49 + payload.len()` 字节）。
#[inline(always)]
pub(crate) fn match_fused_single_tx_exec(
    unread: &[u8],
    max_cmd_payload: usize,
) -> Option<(&[u8], usize)> {
    let (
        &[
            b'2',
            0,
            0,
            0,
            4,
            b'C',
            0,
            0,
            0,
            10,
            b'B',
            b'E',
            b'G',
            b'I',
            b'N',
            0,
            b'2',
            0,
            0,
            0,
            4,
            b'C',
            c0,
            c1,
            c2,
            c3,
        ],
        after_c,
    ) = unread.split_first_chunk::<26>()?
    else {
        return None;
    };
    let c_declared = u32::from_be_bytes([c0, c1, c2, c3]);
    let c_payload_len = usize::try_from(c_declared.checked_sub(4)?).ok()?;
    if c_payload_len > max_cmd_payload {
        return None;
    }
    let (c_payload, after_body) = after_c.split_at_checked(c_payload_len)?;
    let (
        &[
            b'2',
            0,
            0,
            0,
            4,
            b'C',
            0,
            0,
            0,
            11,
            b'C',
            b'O',
            b'M',
            b'M',
            b'I',
            b'T',
            0,
            b'Z',
            0,
            0,
            0,
            5,
            b'I',
        ],
        _,
    ) = after_body.split_first_chunk::<23>()?
    else {
        return None;
    };
    Some((c_payload, 49 + c_payload_len))
}

/// 建连、认证、查询、通知及单向 COPY 使用的 PostgreSQL 3.2 服务端消息，借用当前帧的载荷。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendMessage<'a> {
    /// 认证请求与挑战（`R`）。
    Authentication(Authentication<'a>),
    /// 后端取消密钥数据（`K`）。
    BackendKeyData(BackendKeyData<'a>),
    /// 绑定完成（`2`）。
    BindComplete,
    /// 关闭完成（`3`）。
    CloseComplete,
    /// 命令完成（`C`）。
    CommandComplete(&'a str),
    /// `COPY` 数据载荷（`d`）。
    CopyData(&'a [u8]),
    /// `COPY` 流结束（`c`）。
    CopyDone,
    /// `COPY IN` 响应（`G`）。
    CopyInResponse(CopyResponse<'a>),
    /// `COPY OUT` 响应（`H`）。
    CopyOutResponse(CopyResponse<'a>),
    /// 数据行（`D`）。
    DataRow(DataRow<'a>),
    /// 空查询响应（`I`）。
    EmptyQueryResponse,
    /// 服务端错误（`E`）。
    ErrorResponse(ErrorResponse<'a>),
    /// 协议版本协商响应（`v`）。
    NegotiateProtocolVersion(ProtocolNegotiation<'a>),
    /// 语句无结果行元数据（`n`）。
    NoData,
    /// 服务端通知/警告（`N`）。
    NoticeResponse(ErrorResponse<'a>),
    /// 异步 `LISTEN`/`NOTIFY` 通知（`A`）。
    NotificationResponse {
        /// 发送通知的后端进程号。
        process_id: i32,
        /// 通道名称。
        channel: &'a str,
        /// 通知载荷。
        payload: &'a str,
    },
    /// 参数类型描述（`t`）。
    ParameterDescription(ParameterDescription<'a>),
    /// 运行时会话参数状态变更（`S`）。
    ParameterStatus {
        /// 参数名（如 `server_version`、`in_hot_standby`、`TimeZone`）。
        name: &'a str,
        /// 参数值。
        value: &'a str,
    },
    /// 预备解析完成（`1`）。
    ParseComplete,
    /// 游标达到行数上限挂起（`s`）。
    PortalSuspended,
    /// 查询周期结束并报告事务状态（`Z`）。
    ReadyForQuery(TransactionStatus),
    /// 结果列元数据（`T`）。
    RowDescription(RowDescription<'a>),
}

impl fmt::Debug for BackendMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindComplete => f.write_str("BindComplete"),
            Self::CloseComplete => f.write_str("CloseComplete"),
            Self::CopyDone => f.write_str("CopyDone"),
            Self::EmptyQueryResponse => f.write_str("EmptyQueryResponse"),
            Self::NoData => f.write_str("NoData"),
            Self::ParseComplete => f.write_str("ParseComplete"),
            Self::PortalSuspended => f.write_str("PortalSuspended"),
            Self::Authentication(value) => f.debug_tuple("Authentication").field(value).finish(),
            Self::BackendKeyData(value) => f.debug_tuple("BackendKeyData").field(value).finish(),
            Self::CopyInResponse(value) => f.debug_tuple("CopyInResponse").field(value).finish(),
            Self::CopyOutResponse(value) => f.debug_tuple("CopyOutResponse").field(value).finish(),
            Self::DataRow(value) => f.debug_tuple("DataRow").field(value).finish(),
            Self::ErrorResponse(value) => f.debug_tuple("ErrorResponse").field(value).finish(),
            Self::NegotiateProtocolVersion(value) => f
                .debug_tuple("NegotiateProtocolVersion")
                .field(value)
                .finish(),
            Self::NoticeResponse(value) => f.debug_tuple("NoticeResponse").field(value).finish(),
            Self::ParameterDescription(value) => {
                f.debug_tuple("ParameterDescription").field(value).finish()
            }
            Self::ReadyForQuery(value) => f.debug_tuple("ReadyForQuery").field(value).finish(),
            Self::RowDescription(value) => f.debug_tuple("RowDescription").field(value).finish(),
            Self::CopyData(value) => f
                .debug_struct("CopyData")
                .field("payload_len", &value.len())
                .finish(),
            Self::CommandComplete(value) => f
                .debug_struct("CommandComplete")
                .field("payload_len", &value.len())
                .finish(),
            Self::NotificationResponse {
                process_id,
                payload,
                ..
            } => f
                .debug_struct("NotificationResponse")
                .field("process_id", process_id)
                .field("payload_len", &payload.len())
                .finish_non_exhaustive(),
            Self::ParameterStatus { name, value } => f
                .debug_struct("ParameterStatus")
                .field("name_len", &name.len())
                .field("value_len", &value.len())
                .finish_non_exhaustive(),
        }
    }
}

/// 将已定界的协议帧解析为结构化 [`BackendMessage`]。
pub fn parse_backend<'a>(frame: Frame<'a>) -> Result<BackendMessage<'a>, ProtocolError> {
    match frame.tag {
        b'R' => Ok(BackendMessage::Authentication(parse_authentication(
            frame.payload,
        )?)),
        b'K' => Ok(BackendMessage::BackendKeyData(parse_backend_key_data(
            frame.payload,
        )?)),
        b'2' => {
            Cursor::new(frame.payload).finish("BindComplete")?;
            Ok(BackendMessage::BindComplete)
        }
        b'3' => {
            Cursor::new(frame.payload).finish("CloseComplete")?;
            Ok(BackendMessage::CloseComplete)
        }
        b'C' => {
            let mut cursor = Cursor::new(frame.payload);
            let tag = cursor.take_cstr("CommandComplete")?;
            cursor.finish("CommandComplete")?;
            Ok(BackendMessage::CommandComplete(tag))
        }
        b'd' => Ok(BackendMessage::CopyData(frame.payload)),
        b'c' => {
            Cursor::new(frame.payload).finish("CopyDone")?;
            Ok(BackendMessage::CopyDone)
        }
        b'G' => Ok(BackendMessage::CopyInResponse(parse_copy_response(
            frame.payload,
            "CopyInResponse",
        )?)),
        b'H' => Ok(BackendMessage::CopyOutResponse(parse_copy_response(
            frame.payload,
            "CopyOutResponse",
        )?)),
        b'D' => Ok(BackendMessage::DataRow(parse_data_row(frame.payload)?)),
        b'I' => {
            Cursor::new(frame.payload).finish("EmptyQueryResponse")?;
            Ok(BackendMessage::EmptyQueryResponse)
        }
        b'E' => Ok(BackendMessage::ErrorResponse(parse_error_response(
            frame.payload,
            "ErrorResponse",
        )?)),
        b'v' => Ok(BackendMessage::NegotiateProtocolVersion(
            parse_negotiate_protocol_version(frame.payload)?,
        )),
        b'n' => {
            Cursor::new(frame.payload).finish("NoData")?;
            Ok(BackendMessage::NoData)
        }
        b'N' => Ok(BackendMessage::NoticeResponse(parse_error_response(
            frame.payload,
            "NoticeResponse",
        )?)),
        b'A' => {
            let mut cursor = Cursor::new(frame.payload);
            let process_id = cursor.take_i32("NotificationResponse.pid")?;
            let channel = cursor.take_cstr("NotificationResponse.channel")?;
            let payload = cursor.take_cstr("NotificationResponse.payload")?;
            cursor.finish("NotificationResponse")?;
            Ok(BackendMessage::NotificationResponse {
                process_id,
                channel,
                payload,
            })
        }
        b't' => Ok(BackendMessage::ParameterDescription(
            parse_parameter_description(frame.payload)?,
        )),
        b'S' => {
            let mut cursor = Cursor::new(frame.payload);
            let name = cursor.take_cstr("ParameterStatus.name")?;
            let value = cursor.take_cstr("ParameterStatus.value")?;
            cursor.finish("ParameterStatus")?;
            Ok(BackendMessage::ParameterStatus { name, value })
        }
        b'1' => {
            Cursor::new(frame.payload).finish("ParseComplete")?;
            Ok(BackendMessage::ParseComplete)
        }
        b's' => {
            Cursor::new(frame.payload).finish("PortalSuspended")?;
            Ok(BackendMessage::PortalSuspended)
        }
        b'Z' => Ok(BackendMessage::ReadyForQuery(parse_ready_for_query(
            frame.payload,
        )?)),
        b'T' => Ok(BackendMessage::RowDescription(parse_row_description(
            frame.payload,
        )?)),
        other => Err(ProtocolError::UnknownMessageTag(other)),
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;

    #[test]
    fn error_response_convenience_getters_and_view_into_iterators_work() {
        let err_frame = Frame {
            tag: b'E',
            payload: b"VERROR\0SFEHLER\0C23505\0Mduplicate key\0\0",
        };
        let BackendMessage::ErrorResponse(resp) = parse_backend(err_frame).unwrap() else {
            return;
        };
        assert_eq!(resp.severity(), "ERROR");
        assert_eq!(resp.localized_severity(), "FEHLER");
        assert_eq!(resp.code(), "23505");
        assert_eq!(resp.message(), "duplicate key");
        assert_eq!((&resp).into_iter().count(), 4);

        let sasl_frame = Frame {
            tag: b'R',
            payload: b"\0\0\0\x0aSCRAM-SHA-256\0SCRAM-SHA-256-PLUS\0\0",
        };
        if let BackendMessage::Authentication(Authentication::Sasl(mechs)) =
            parse_backend(sasl_frame).unwrap()
        {
            let collected: Vec<&str> = (&mechs).into_iter().collect();
            assert_eq!(collected, ["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"]);
        }

        let param_frame = Frame {
            tag: b't',
            payload: &[0, 2, 0, 0, 0, 23, 0, 0, 0, 25],
        };
        if let BackendMessage::ParameterDescription(pd) = parse_backend(param_frame).unwrap() {
            let oids: Vec<Oid> = (&pd).into_iter().collect();
            assert_eq!(oids, [Oid(23), Oid(25)]);
        }

        let row_desc =
            parse_row_description(b"\0\x01id\0\0\0\0\0\0\0\0\0\0\x17\0\x04\xff\xff\xff\xff\0\x01")
                .unwrap();
        let names: Vec<&str> = (&row_desc).into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["id"]);

        let row = parse_single_column_data_row(b"\0\x01\0\0\0\x02ok").unwrap();
        let cols: Vec<Option<&[u8]>> = (&row).into_iter().collect();
        assert_eq!(cols, [Some(b"ok".as_slice())]);
    }

    #[test]
    fn parse_command_tag_validates_discard_and_deallocate_suffixes() {
        assert_eq!(
            parse_command_tag("DEALLOCATE").unwrap(),
            CommandTag::Deallocate { all: false }
        );
        assert_eq!(
            parse_command_tag("DEALLOCATE ALL").unwrap(),
            CommandTag::Deallocate { all: true }
        );
        for good_dealloc in [
            "DEALLOCATE s1",
            "DEALLOCATE _stmt$9",
            "DEALLOCATE 语句_1",
            "DEALLOCATE s_查询",
            "DEALLOCATE \"my stmt\"",
            "DEALLOCATE \"123\"",
            "DEALLOCATE \"ALL\"",
            "DEALLOCATE \"\"\"\"",
            "DEALLOCATE \"a\"\"b\"",
            "DEALLOCATE \"中文 语句\"",
        ] {
            assert_eq!(
                parse_command_tag(good_dealloc).unwrap(),
                CommandTag::Deallocate { all: false },
                "{good_dealloc}"
            );
        }
        for bad in [
            "DEALLOCATE ",
            "DEALLOCATE 123",
            "DEALLOCATE $bad",
            "DEALLOCATE ALL extra",
            "DEALLOCATE \"\"",
            "DEALLOCATE \"unclosed",
            "DEALLOCATE \"\"\"",
            "DEALLOCATE \"a\"b\"",
            "DEALLOCATE \"a\" extra",
            "DEALLOCATE \"a\0b\"",
        ] {
            assert!(parse_command_tag(bad).is_err(), "{bad}");
        }

        let truncated_neg = Frame {
            tag: b'v',
            payload: &[0, 3, 0, 0, 0, 0, 0, 5, b'a', 0],
        };
        assert!(matches!(
            parse_backend(truncated_neg),
            Err(ProtocolError::Truncated("NegotiateProtocolVersion.option"))
        ));

        for good in [
            "DISCARD ALL",
            "DISCARD PLANS",
            "DISCARD SEQUENCES",
            "DISCARD TEMP",
            "DISCARD TEMPORARY",
        ] {
            assert!(matches!(
                parse_command_tag(good),
                Ok(CommandTag::Discard(_))
            ));
        }
        for bad in ["DISCARD", "DISCARD ", "DISCARD 1", "DISCARD ALL extra"] {
            assert!(parse_command_tag(bad).is_err(), "{bad}");
        }
        for nul_tag in ["CREATE TABLE\0foo", "VACUUM\0"] {
            assert_eq!(
                parse_command_tag(nul_tag),
                Err(ProtocolError::InvalidField(
                    "CommandComplete tag contains NUL"
                ))
            );
        }
    }
}
