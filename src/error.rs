//! 错误模型与本地错误处置策略。

use std::{collections::TryReserveError, fmt, io, sync::Arc};

/// 本地错误的处理策略。
///
/// 丢弃已提交操作不会自动排空、重试或回滚；调用方按请求选择等待清理、接管恢复或放弃连接。
///
/// - [`Self::DrainToReady`]：返回错误前排空服务端已接纳的协议响应，尽量保持连接可复用。
/// - [`Self::RecoverExplicitly`]：立即返回错误，由调用方后续显式恢复连接。
/// - [`Self::Discard`]：不做协议排空，最快结束错误路径，但连接不可复用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OnError {
    /// 返回本地错误前清理已接纳的协议工作，清理期间不调用应用回调。
    DrainToReady,
    /// 立即返回本地错误，由调用方显式调用恢复入口处理剩余协议响应。
    RecoverExplicitly,
    /// 请求一旦交给传输即标记连接不可复用，跳过排空等待。
    Discard,
}

/// 可失败的字符串克隆辅助：按精确长度预留后再写入，避免在受限内存下不可控中止。
#[inline]
pub(crate) fn try_clone_str(s: &str) -> Result<String, TryReserveError> {
    let mut out = String::new();
    if !s.is_empty() {
        out.try_reserve_exact(s.len())?;
        out.push_str(s);
    }
    Ok(out)
}

/// 服务端错误中高频字段的预索引字节区间，避免每次访问线性扫描全部字段。
#[derive(Clone, Copy, PartialEq, Eq)]
struct FieldRange {
    start: u32,
    end: u32,
}

impl FieldRange {
    #[inline]
    const fn from_raw_span(span: crate::wire::RawFieldSpan) -> Self {
        Self {
            start: span.start,
            end: span.end,
        }
    }

    #[inline]
    fn is_present(self) -> bool {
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
    fn extract(self, encoded: &[u8]) -> Option<&str> {
        std::str::from_utf8(self.raw_slice(encoded)?).ok()
    }
}

/// 单次堆分配内联保存的原始错误帧上限（196 字节使含 `Arc` 计数头的整块严格落入 256 B 分配槽，覆盖常规 PostgreSQL 错误）。
const INLINE_ERROR_BYTES: usize = 196;

enum ErrorPayload {
    Inline {
        len: u16,
        buf: [u8; INLINE_ERROR_BYTES],
    },
    Heap(Box<[u8]>),
}

impl ErrorPayload {
    #[inline]
    fn from_slice(raw: &[u8]) -> Self {
        if let Some(len) = u16::try_from(raw.len())
            .ok()
            .filter(|_| raw.len() <= INLINE_ERROR_BYTES)
        {
            let mut buf = [0_u8; INLINE_ERROR_BYTES];
            if let Some(dst) = buf.get_mut(..raw.len()) {
                dst.copy_from_slice(raw);
            }
            Self::Inline { len, buf }
        } else {
            Self::Heap(Box::from(raw))
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, buf } => buf.get(..usize::from(*len)).unwrap_or_default(),
            Self::Heap(boxed) => boxed,
        }
    }
}

struct DatabaseErrorInner {
    field_count: u32,
    severity: FieldRange,
    localized_severity: FieldRange,
    code: FieldRange,
    message: FieldRange,
    payload: ErrorPayload,
}

const _: () = assert!(size_of::<DatabaseErrorInner>() <= 240);

/// 从完整协议帧解析的 PostgreSQL 服务端错误。
///
/// 整体由引用计数瘦指针持有，移动与克隆均为 O(1) 零堆分配；196 字节以内的常见错误内联于同一堆块，
/// 构造仅需单次堆分配。`Display` 与字段访问器可能包含 SQL 片段或业务数据，应用应按自身日志脱敏策略输出。
#[derive(Clone)]
pub struct DatabaseError(Arc<DatabaseErrorInner>);

impl PartialEq for DatabaseError {
    fn eq(&self, other: &Self) -> bool {
        self.0.field_count == other.0.field_count && self.encoded_fields() == other.encoded_fields()
    }
}

impl Eq for DatabaseError {}

impl std::hash::Hash for DatabaseError {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.field_count.hash(state);
        self.encoded_fields().hash(state);
    }
}

impl<'a> From<crate::wire::ErrorResponse<'a>> for DatabaseError {
    #[cold]
    #[inline]
    fn from(response: crate::wire::ErrorResponse<'a>) -> Self {
        Self::from_response(response)
    }
}

impl DatabaseError {
    #[cold]
    pub(crate) fn from_response(response: crate::wire::ErrorResponse<'_>) -> Self {
        let field_count = u32::try_from(response.len()).unwrap_or(0);
        let raw = response.encoded();
        let (v, s, c, m) = response.preindexed_spans();

        Self(Arc::new(DatabaseErrorInner {
            field_count,
            severity: FieldRange::from_raw_span(v),
            localized_severity: FieldRange::from_raw_span(s),
            code: FieldRange::from_raw_span(c),
            message: FieldRange::from_raw_span(m),
            payload: ErrorPayload::from_slice(raw),
        }))
    }

    #[inline]
    fn encoded_fields(&self) -> &[u8] {
        self.0.payload.as_slice()
    }

    /// 按协议顺序遍历全部错误字段，包括扩展字段（O(1) 构造精确长度熔断迭代器）。
    #[must_use]
    #[inline]
    pub fn fields(&self) -> crate::protocol::ErrorFieldsIter<'_> {
        crate::wire::diagnostic_fields(
            self.encoded_fields(),
            usize::try_from(self.0.field_count).unwrap_or(0),
        )
    }

    /// 按单字节字段标签读取首个匹配的字段值（`V`/`S`/`C`/`M` 恒 O(1)，其余单遍扫描仅校验命中字段 UTF-8）。
    #[must_use]
    pub fn field(&self, tag: u8) -> Option<&str> {
        let fields = self.encoded_fields();
        match tag {
            b'V' => self.0.severity.extract(fields),
            b'S' => self.0.localized_severity.extract(fields),
            b'C' => self.0.code.extract(fields),
            b'M' => self.0.message.extract(fields),
            _ => {
                let mut bytes = fields;
                while let Some((&code, rest)) = bytes.split_first() {
                    if code == 0 {
                        break;
                    }
                    let cstr = std::ffi::CStr::from_bytes_until_nul(rest).ok()?;
                    if code == tag {
                        return cstr.to_str().ok();
                    }
                    bytes = rest.get(cstr.to_bytes_with_nul().len()..)?;
                }
                None
            }
        }
    }

    /// 优先返回未本地化的严重级别（字段 `V`），缺失时回退本地化严重级别（字段 `S`）。
    #[must_use]
    #[inline]
    pub fn severity(&self) -> &str {
        self.0
            .severity
            .extract(self.encoded_fields())
            .unwrap_or_else(|| self.localized_severity())
    }

    /// 本地化严重级别（字段 `S`）。
    #[must_use]
    #[inline]
    pub fn localized_severity(&self) -> &str {
        self.0
            .localized_severity
            .extract(self.encoded_fields())
            .unwrap_or_default()
    }

    /// 服务端返回的五字符 SQLSTATE（字段 `C`）。
    #[must_use]
    #[inline]
    pub fn code(&self) -> &str {
        self.0
            .code
            .extract(self.encoded_fields())
            .unwrap_or_default()
    }

    /// 主要错误消息（字段 `M`）。
    #[must_use]
    #[inline]
    pub fn message(&self) -> &str {
        self.0
            .message
            .extract(self.encoded_fields())
            .unwrap_or_default()
    }

    /// 是否为服务端致命错误（`FATAL` 或 `PANIC`），此类错误代表连接已被服务端终止。
    #[must_use]
    #[inline]
    pub fn is_fatal(&self) -> bool {
        let encoded = self.encoded_fields();
        let raw = self
            .0
            .severity
            .raw_slice(encoded)
            .or_else(|| self.0.localized_severity.raw_slice(encoded))
            .unwrap_or_default();
        matches!(raw, b"FATAL" | b"PANIC")
    }

    /// 详细说明（字段 `D`）。
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.field(b'D')
    }

    /// 修复提示（字段 `H`）。
    #[must_use]
    pub fn hint(&self) -> Option<&str> {
        self.field(b'H')
    }

    /// 原 SQL 字符位置，从 1 开始（字段 `P`）。
    #[must_use]
    pub fn position(&self) -> Option<usize> {
        self.field(b'P')?.parse().ok()
    }

    /// 内部查询字符位置，从 1 开始（字段 `p`）。
    #[must_use]
    pub fn internal_position(&self) -> Option<usize> {
        self.field(b'p')?.parse().ok()
    }

    /// 内部生成的查询文本（字段 `q`）。
    #[must_use]
    pub fn internal_query(&self) -> Option<&str> {
        self.field(b'q')
    }

    /// 调用栈上下文（字段 `W`）。
    #[must_use]
    pub fn context(&self) -> Option<&str> {
        self.field(b'W')
    }

    /// 涉及的模式名（字段 `s`）。
    #[must_use]
    pub fn schema(&self) -> Option<&str> {
        self.field(b's')
    }

    /// 涉及的表名（字段 `t`）。
    #[must_use]
    pub fn table(&self) -> Option<&str> {
        self.field(b't')
    }

    /// 涉及的列名（字段 `c`）。
    #[must_use]
    pub fn column(&self) -> Option<&str> {
        self.field(b'c')
    }

    /// 涉及的数据类型名（字段 `d`）。
    #[must_use]
    pub fn datatype(&self) -> Option<&str> {
        self.field(b'd')
    }

    /// 涉及的约束名（字段 `n`）。
    #[must_use]
    pub fn constraint(&self) -> Option<&str> {
        self.field(b'n')
    }

    /// 服务端源码文件名（字段 `F`）。
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        self.field(b'F')
    }

    /// 服务端源码行号（字段 `L`）。
    #[must_use]
    pub fn line(&self) -> Option<u32> {
        self.field(b'L')?.parse().ok()
    }

    /// 服务端源码例程名（字段 `R`）。
    #[must_use]
    pub fn routine(&self) -> Option<&str> {
        self.field(b'R')
    }
}

impl fmt::Debug for DatabaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut error = f.debug_struct("DatabaseError");
        let severity = self.severity();
        if matches!(
            severity,
            "ERROR" | "FATAL" | "PANIC" | "WARNING" | "NOTICE" | "INFO" | "LOG" | "DEBUG"
        ) {
            error.field("severity", &severity);
        }
        let code = self.code();
        if code.len() == 5
            && code
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        {
            error.field("code", &code);
        }
        error.finish_non_exhaustive()
    }
}

impl fmt::Display for DatabaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.severity(),
            self.code(),
            self.message()
        )
    }
}

impl std::error::Error for DatabaseError {}

/// 客户端统一错误类型，涵盖传输、协议、服务端诊断、编解码、认证、限额与生命周期错误。
///
/// 连接是否可继续复用始终以 [`crate::Executor::reuse_state`] 的结果为准。
pub enum Error {
    /// 底层套接字或 TLS 读写失败。
    Io(io::Error),
    /// 服务端字节流违反 PostgreSQL 3.2 协议，或本地协议状态矛盾；连接不可复用。
    Protocol(Box<crate::wire::ProtocolError>),
    /// 服务端返回 `ErrorResponse`。
    Database(DatabaseError),
    /// 参数编码或结果列解码失败。
    Codec(Box<crate::types::CodecError>),
    /// 启动握手或认证失败，包含认证阶段的 I/O 错误。
    Authentication(io::Error),
    /// 调用参数或前置状态不满足契约，通常在发出网络数据前返回。
    InvalidInput(&'static str),
    /// 绑定参数声明的 OID 与服务端参数类型不一致。
    ParameterType {
        /// SQL 占位符位置，从 1 开始。
        position: usize,
        /// 服务端为该位置声明的 OID。
        expected: crate::types::Oid,
        /// 调用方提供的参数 OID。
        actual: crate::types::Oid,
    },
    /// 当前平台、传输或协议策略不支持该能力。
    Unsupported(&'static str),
    /// 超过显式配置的资源限额（帧大小、请求字节、行数、元数据或诊断字节）。
    Limit(&'static str),
    /// 服务端诊断载荷超过预算，连接已不可复用。
    DiagnosticLimit {
        /// 诊断帧的载荷字节数。
        bytes: u32,
        /// 配置的诊断字节上限。
        limit: u32,
        /// 服务端错误是否为 `FATAL` 或 `PANIC`。
        fatal: bool,
    },
    /// 当前执行线程所属 Compio runtime 与连接、池或租约的归属不一致。
    WrongRuntime,
    /// 有界结构预留内存失败。
    Allocation(TryReserveError),
    /// 连接上仍有未完成的协议操作，未先完成或恢复前不能发起新请求。
    Busy,
    /// 连接已损坏、关闭或被标记为不可复用。
    Broken,
    /// 原操作失败且随后的错误清理同样失败。
    Cleanup {
        /// 触发清理的原始错误。
        primary: Box<Error>,
        /// 清理排空过程产生的次生错误。
        cleanup: Box<Error>,
    },
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => f.debug_tuple("Io").field(&err.kind()).finish(),
            Self::Authentication(err) => {
                f.debug_tuple("Authentication").field(&err.kind()).finish()
            }
            Self::Protocol(err) => f.debug_tuple("Protocol").field(err).finish(),
            Self::Database(err) => f.debug_tuple("Database").field(err).finish(),
            Self::Codec(err) => f.debug_tuple("Codec").field(err).finish(),
            Self::InvalidInput(reason) => f.debug_tuple("InvalidInput").field(reason).finish(),
            Self::ParameterType {
                position,
                expected,
                actual,
            } => f
                .debug_struct("ParameterType")
                .field("position", position)
                .field("expected", expected)
                .field("actual", actual)
                .finish(),
            Self::Unsupported(reason) => f.debug_tuple("Unsupported").field(reason).finish(),
            Self::Limit(reason) => f.debug_tuple("Limit").field(reason).finish(),
            Self::DiagnosticLimit {
                bytes,
                limit,
                fatal,
            } => f
                .debug_struct("DiagnosticLimit")
                .field("bytes", bytes)
                .field("limit", limit)
                .field("fatal", fatal)
                .finish(),
            Self::WrongRuntime => f.write_str("WrongRuntime"),
            Self::Allocation(err) => f.debug_tuple("Allocation").field(err).finish(),
            Self::Busy => f.write_str("Busy"),
            Self::Broken => f.write_str("Broken"),
            Self::Cleanup { primary, cleanup } => f
                .debug_struct("Cleanup")
                .field("primary", primary)
                .field("cleanup", cleanup)
                .finish(),
        }
    }
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Error>() == 24);
    assert!(size_of::<Result<(), Error>>() == 24);
    assert!(size_of::<Option<Error>>() == 24);
};

impl Error {
    /// 冷路径外置构造装箱协议错误，保持热路径状态机指令紧凑。
    #[cold]
    #[inline(never)]
    pub(crate) fn protocol(error: crate::wire::ProtocolError) -> Self {
        Self::Protocol(Box::new(error))
    }

    /// 当错误为 [`Error::Database`] 或 [`Error::Cleanup`] 内包含服务端错误时返回 [`DatabaseError`] 引用。
    #[must_use]
    #[inline]
    pub fn as_database(&self) -> Option<&DatabaseError> {
        match self {
            Self::Database(error) => Some(error),
            Self::Cleanup { primary, cleanup } => {
                primary.as_database().or_else(|| cleanup.as_database())
            }
            _ => None,
        }
    }

    /// 当错误包含服务端 [`DatabaseError`] 时返回其 5 字符 SQLSTATE 代码。
    #[must_use]
    #[inline]
    pub fn sqlstate(&self) -> Option<&str> {
        self.as_database().map(DatabaseError::code)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "database transport failed: {error}"),
            Self::Protocol(error) => write!(f, "invalid PostgreSQL message: {error}"),
            Self::Database(error) => error.fmt(f),
            Self::Codec(error) => error.fmt(f),
            Self::Authentication(error) => write!(f, "database authentication failed: {error}"),
            Self::InvalidInput(message) => write!(f, "invalid database request: {message}"),
            Self::ParameterType {
                position,
                expected,
                actual,
            } => write!(
                f,
                "parameter ${position} expects OID {}, received OID {}",
                expected.0, actual.0
            ),
            Self::Unsupported(message) => write!(f, "unsupported database capability: {message}"),
            Self::Limit(message) => write!(f, "database resource limit exceeded: {message}"),
            Self::DiagnosticLimit {
                bytes,
                limit,
                fatal,
            } => write!(
                f,
                "server diagnostic is {bytes} bytes (limit {limit}, fatal: {fatal}); connection cannot be reused"
            ),
            Self::WrongRuntime => {
                f.write_str("the connection, pool, or lease belongs to another Compio runtime")
            }
            Self::Allocation(error) => write!(f, "cannot reserve memory: {error}"),
            Self::Busy => f.write_str("the connection still owns an unfinished request"),
            Self::Broken => f.write_str("the connection cannot be reused"),
            Self::Cleanup { primary, cleanup } => {
                write!(f, "{primary}; cleanup also failed: {cleanup}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Protocol(error) => Some(error.as_ref()),
            Self::Database(error) => Some(error),
            Self::Codec(error) => Some(error.as_ref()),
            Self::Authentication(error) => Some(error),
            Self::Allocation(error) => Some(error),
            Self::Cleanup { primary, .. } => Some(primary.as_ref()),
            _ => None,
        }
    }
}

impl From<crate::types::CodecError> for Error {
    #[cold]
    #[inline(never)]
    fn from(error: crate::types::CodecError) -> Self {
        Self::Codec(Box::new(error))
    }
}

impl From<io::Error> for Error {
    #[cold]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<TryReserveError> for Error {
    #[cold]
    fn from(error: TryReserveError) -> Self {
        Self::Allocation(error)
    }
}

impl From<DatabaseError> for Error {
    #[cold]
    #[inline]
    fn from(error: DatabaseError) -> Self {
        Self::Database(error)
    }
}

impl From<crate::wire::ProtocolError> for Error {
    #[cold]
    #[inline(never)]
    fn from(error: crate::wire::ProtocolError) -> Self {
        Self::Protocol(Box::new(error))
    }
}

impl From<!> for Error {
    #[inline]
    fn from(never: !) -> Self {
        match never {}
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;
    use crate::wire::{BackendMessage, Frame, parse_backend};

    fn sample_database_error(code: &[u8]) -> DatabaseError {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"VERROR\0SERROR\0C");
        payload.extend_from_slice(code);
        payload.extend_from_slice(b"\0Mboom\0\0");
        match parse_backend(Frame {
            tag: b'E',
            payload: &payload,
        })
        .unwrap()
        {
            BackendMessage::ErrorResponse(resp) => Some(DatabaseError::from_response(resp)),
            _ => None,
        }
        .unwrap()
    }

    #[test]
    fn from_database_error_and_as_database_unwrap_cleanup_chain() {
        let db1 = sample_database_error(b"23505");
        let err: Error = db1.clone().into();
        assert_eq!(err.as_database(), Some(&db1));

        let primary_cleanup = Error::Cleanup {
            primary: Box::new(Error::from(db1.clone())),
            cleanup: Box::new(Error::Broken),
        };
        assert_eq!(primary_cleanup.as_database(), Some(&db1));

        let db2 = sample_database_error(b"40001");
        let secondary_cleanup = Error::Cleanup {
            primary: Box::new(Error::Limit("exceeded")),
            cleanup: Box::new(Error::from(db2.clone())),
        };
        assert_eq!(secondary_cleanup.as_database(), Some(&db2));
    }
}
