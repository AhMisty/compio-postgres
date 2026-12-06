//! `COPY IN` / `COPY OUT` 流式批量传输引擎。
//!
//! 设计特点：
//! - `COPY IN` 写入遇到背压时同时消费服务端异步消息。
//! - `send_batch` 直接在 `TxRing::staging` 中零中间堆分配批量写出 `CopyData` 帧。
//! - `CopyDataBuffer` 实现 [`std::io::Write`]，允许调用方直接向预留 5 字节帧头的自有缓冲写入载荷后零拷贝移交。
//! - `COPY OUT` 回调交付由 `DropGuard` 保护，回调发生 panic 展开时自动标记连接损坏以防重放同一块。

use std::{fmt, io, ops::Deref, pin::Pin, task::Poll};

use futures_core::Stream;

use crate::{
    Error, OnError, QueryOptions,
    client::{
        boundary::{
            CopyResponse, ManagementDrain, ProtocolCore, drain_management_to_ready,
            flush_trailing_sends, flush_trailing_sends_with_error, management_cleanup,
            yield_on_transport,
        },
        query::QueryCancelGuard,
        statement::{PreparedStatement, StatementRegistry},
    },
    config::{CopyInLimits, CopyOutLimits, QueryLimits},
    error::DatabaseError,
    scheduler::{ExecutionQuantum, ExecutionScheduling, spend_buffered_frame},
    transport::{CopyFlush, DrainAction, WireTransport},
    types::Format,
    wire::{
        BackendMessage, CommandTag, ProtocolError, encode_copy_data, encode_copy_data_batch,
        encode_copy_done, encode_copy_fail, encode_sync, match_fused_simple_cmd_ready,
        parse_backend, parse_command_complete, parse_command_tag,
    },
};

const INLINE_COPY_COLUMN_FORMATS: usize = 32;

#[derive(Clone)]
enum CopyColumnFormatsRepr {
    Inline {
        buf: [Format; INLINE_COPY_COLUMN_FORMATS],
        len: u8,
    },
    Heap(Box<[Format]>),
}

/// `COPY` 各列格式紧凑容器：不超过 32 列直接内联在栈上（零堆分配），超过 32 列平滑溢出到堆切片。
#[derive(Clone)]
pub struct CopyColumnFormats(CopyColumnFormatsRepr);

impl CopyColumnFormats {
    /// 空列格式列表（零堆分配）。
    pub const EMPTY: Self = Self(CopyColumnFormatsRepr::Inline {
        buf: [Format::Text; INLINE_COPY_COLUMN_FORMATS],
        len: 0,
    });

    /// 构造空列格式列表（零堆分配）。
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self::EMPTY
    }

    /// 借用底层列格式切片。
    #[must_use]
    #[inline]
    pub fn as_slice(&self) -> &[Format] {
        match &self.0 {
            CopyColumnFormatsRepr::Inline { buf, len } => {
                buf.get(..usize::from(*len)).unwrap_or_default()
            }
            CopyColumnFormatsRepr::Heap(slice) => slice,
        }
    }

    /// 返回列数。
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        match &self.0 {
            CopyColumnFormatsRepr::Inline { len, .. } => usize::from(*len),
            CopyColumnFormatsRepr::Heap(slice) => slice.len(),
        }
    }

    /// 是否不包含任何列格式。
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 返回按列顺序遍历的切片迭代器。
    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, Format> {
        self.as_slice().iter()
    }

    /// 按已知长度直接构造：32 列以内零堆分配，超出时精准预留一次堆切片。
    pub(crate) fn from_exact_iter<I>(count: usize, iter: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = Format>,
    {
        if count <= INLINE_COPY_COLUMN_FORMATS {
            let mut buf = [Format::Text; INLINE_COPY_COLUMN_FORMATS];
            let mut len = 0_usize;
            for fmt in iter {
                if let Some(slot) = buf.get_mut(len) {
                    *slot = fmt;
                    len += 1;
                }
            }
            let len_u8 = u8::try_from(len).unwrap_or(0);
            return Ok(Self(CopyColumnFormatsRepr::Inline { buf, len: len_u8 }));
        }
        let mut cols = Vec::new();
        cols.try_reserve_exact(count)?;
        cols.extend(iter);
        Ok(Self(CopyColumnFormatsRepr::Heap(cols.into_boxed_slice())))
    }
}

impl std::hash::Hash for CopyColumnFormats {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl Deref for CopyColumnFormats {
    type Target = [Format];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[Format]> for CopyColumnFormats {
    #[inline]
    fn as_ref(&self) -> &[Format] {
        self.as_slice()
    }
}

impl std::borrow::Borrow<[Format]> for CopyColumnFormats {
    #[inline]
    fn borrow(&self) -> &[Format] {
        self.as_slice()
    }
}

impl fmt::Debug for CopyColumnFormats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

impl PartialEq for CopyColumnFormats {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for CopyColumnFormats {}

impl PartialEq<[Format]> for CopyColumnFormats {
    #[inline]
    fn eq(&self, other: &[Format]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[Format]> for CopyColumnFormats {
    #[inline]
    fn eq(&self, other: &&[Format]) -> bool {
        self.as_slice() == *other
    }
}

impl<const N: usize> PartialEq<[Format; N]> for CopyColumnFormats {
    #[inline]
    fn eq(&self, other: &[Format; N]) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<Vec<Format>> for CopyColumnFormats {
    #[inline]
    fn eq(&self, other: &Vec<Format>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl From<&[Format]> for CopyColumnFormats {
    fn from(slice: &[Format]) -> Self {
        if slice.len() <= INLINE_COPY_COLUMN_FORMATS
            && let Ok(len) = u8::try_from(slice.len())
        {
            let mut buf = [Format::Text; INLINE_COPY_COLUMN_FORMATS];
            if let Some(dst) = buf.get_mut(..slice.len()) {
                dst.copy_from_slice(slice);
            }
            return Self(CopyColumnFormatsRepr::Inline { buf, len });
        }
        Self(CopyColumnFormatsRepr::Heap(Box::from(slice)))
    }
}

impl From<Vec<Format>> for CopyColumnFormats {
    fn from(vec: Vec<Format>) -> Self {
        if vec.len() <= INLINE_COPY_COLUMN_FORMATS {
            return Self::from(vec.as_slice());
        }
        Self(CopyColumnFormatsRepr::Heap(vec.into_boxed_slice()))
    }
}

impl From<Box<[Format]>> for CopyColumnFormats {
    fn from(boxed: Box<[Format]>) -> Self {
        if boxed.len() <= INLINE_COPY_COLUMN_FORMATS {
            return Self::from(boxed.as_ref());
        }
        Self(CopyColumnFormatsRepr::Heap(boxed))
    }
}

impl<'a> IntoIterator for &'a CopyColumnFormats {
    type Item = &'a Format;
    type IntoIter = std::slice::Iter<'a, Format>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// `COPY` 启动后服务端通告的格式元数据。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CopyInfo {
    /// 整体传输格式（文本或二进制）。
    pub overall_format: Format,
    /// 各列格式列表（32 列以内零堆分配内联存储）。
    pub column_formats: CopyColumnFormats,
}

/// `COPY` 正常结束后的完成摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CopyCompletion {
    /// 服务端报告导入或导出的行数。
    pub rows: u64,
    /// 实际发送或接收的 `CopyData` 载荷总字节数。
    pub bytes: usize,
}

/// 预留 5 字节 `CopyData` 协议帧头的零拷贝写缓冲，实现 [`std::io::Write`]。
///
/// 写入完毕后可通过 [`CopyIn::send_buffer`] 原地零拷贝发送并自动回收底层缓冲，或通过 [`CopyIn::send_owned`] 按值移交发送环。
pub struct CopyDataBuffer {
    buf: Vec<u8>,
    max_payload_bytes: usize,
}

impl fmt::Debug for CopyDataBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyDataBuffer")
            .field("payload_len", &self.len())
            .field("max_payload_bytes", &self.max_payload_bytes())
            .finish_non_exhaustive()
    }
}

impl CopyDataBuffer {
    /// 按载荷最大字节上限构造缓冲（仅预留必要头部与容量，绝不提前零填充载荷区）。
    pub fn new(max_payload_bytes: usize) -> Result<Self, Error> {
        Self::with_capacity(max_payload_bytes, max_payload_bytes)
    }

    /// 按指定初始预留载荷容量与最大载荷上限构造缓冲（初始容量不超过 `max_payload_bytes`，零提前零填充）。
    pub fn with_capacity(
        initial_payload_capacity: usize,
        max_payload_bytes: usize,
    ) -> Result<Self, Error> {
        if initial_payload_capacity > max_payload_bytes {
            return Err(Error::InvalidInput(
                "CopyDataBuffer initial_payload_capacity exceeds max_payload_bytes",
            ));
        }
        let _ = max_payload_bytes
            .checked_add(5)
            .ok_or_else(|| Error::Limit("CopyDataBuffer capacity overflow"))?;
        let _ = i32::try_from(max_payload_bytes.saturating_add(4))
            .map_err(|_| Error::Limit("CopyDataBuffer exceeds i32::MAX frame limit"))?;
        let reserve = initial_payload_capacity
            .checked_add(5)
            .ok_or_else(|| Error::Limit("CopyDataBuffer capacity overflow"))?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(reserve)?;
        buf.extend_from_slice(&[b'd', 0, 0, 0, 4]);
        Ok(Self {
            buf,
            max_payload_bytes,
        })
    }

    /// 当前已写入载荷字节数。
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len().saturating_sub(5)
    }

    /// 载荷是否为空。
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 允许写入的最大载荷字节数。
    #[must_use]
    #[inline]
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    /// 清空已写载荷并保留容量以供复用。
    #[inline]
    pub fn clear(&mut self) {
        if self.buf.len() >= 5 {
            self.buf.truncate(5);
        } else {
            self.buf.clear();
        }
    }

    /// 追加载荷切片，超限时返回 [`Error::Limit`]。
    #[inline]
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let next = self
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| Error::Limit("CopyDataBuffer length overflow"))?;
        if next > self.max_payload_bytes {
            return Err(Error::Limit("CopyDataBuffer payload exceeds limit"));
        }
        if self.buf.len() < 5 {
            self.buf.clear();
            let needed = bytes
                .len()
                .checked_add(5)
                .ok_or_else(|| Error::Limit("CopyDataBuffer capacity overflow"))?;
            self.buf.try_reserve(needed)?;
            self.buf.extend_from_slice(&[b'd', 0, 0, 0, 4]);
        } else {
            let target_total = next
                .checked_add(5)
                .ok_or_else(|| Error::Limit("CopyDataBuffer capacity overflow"))?;
            if self.buf.capacity() < target_total {
                self.buf.try_reserve(target_total - self.buf.len())?;
            }
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// 回填 5 字节 `CopyData` 帧头。
    fn write_wire_header(buf: &mut [u8]) -> Result<(), Error> {
        let payload_len = buf.len().saturating_sub(5);
        let declared = payload_len
            .checked_add(4)
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| Error::Limit("CopyData frame length overflow"))?;
        if let Some(hdr) = buf.get_mut(0..5) {
            let [l0, l1, l2, l3] = declared.to_be_bytes();
            hdr.copy_from_slice(&[b'd', l0, l1, l2, l3]);
            Ok(())
        } else {
            Err(Error::InvalidInput(
                "CopyDataBuffer missing 5-byte frame header",
            ))
        }
    }

    /// 回填 5 字节 `CopyData` 帧头并交出底层完整帧 `Vec<u8>`。
    fn into_wire_packet(mut self) -> Result<Vec<u8>, Error> {
        Self::write_wire_header(&mut self.buf)?;
        Ok(self.buf)
    }
}

impl io::Write for CopyDataBuffer {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.extend_from_slice(data)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        Ok(data.len())
    }

    #[inline]
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.extend_from_slice(data)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 计算单次 `TxRing` 尾缓冲预算 `avail_wire` 内可连续打包的最大 `CopyData` 窗口：
/// 返回 `(载荷总字节数, 含 5 字节帧头的线字节总数, 消费切片长度)`。
fn plan_copy_data_window(
    cursor: &[u8],
    max_chunk_payload: usize,
    avail_wire: usize,
) -> Result<(usize, usize, usize), Error> {
    if avail_wire < 6 {
        return Err(Error::Limit("COPY IN max_request_len is too small"));
    }
    let max_chunk_wire = max_chunk_payload
        .checked_add(5)
        .ok_or_else(|| Error::Limit("COPY IN frame length overflow"))?;
    let full_in_cursor = cursor.len() / max_chunk_payload;
    let max_full_frames = avail_wire / max_chunk_wire;
    if full_in_cursor < max_full_frames {
        let rem = cursor.len() % max_chunk_payload;
        let full_wire = full_in_cursor.saturating_mul(max_chunk_wire);
        if rem == 0 {
            return Ok((cursor.len(), full_wire, cursor.len()));
        }
        let rem_wire = rem.saturating_add(5);
        if full_wire.saturating_add(rem_wire) <= avail_wire {
            let total_wire = full_wire.saturating_add(rem_wire);
            return Ok((cursor.len(), total_wire, cursor.len()));
        }
        if full_in_cursor > 0 {
            let take = full_in_cursor.saturating_mul(max_chunk_payload);
            return Ok((take, full_wire, take));
        }
        let take = avail_wire.saturating_sub(5).min(cursor.len());
        return Ok((take, take.saturating_add(5), take));
    }
    if max_full_frames > 0 {
        let take = max_full_frames.saturating_mul(max_chunk_payload);
        let wire = max_full_frames.saturating_mul(max_chunk_wire);
        return Ok((take, wire, take));
    }
    let take = avail_wire.saturating_sub(5).min(cursor.len());
    Ok((take, take.saturating_add(5), take))
}

/// 单次预留并将切片按 `max_chunk_payload` 连续编码为多条 `CopyData` 线帧，异常时回滚输出长度。
fn encode_chunked_copy_data(
    out: &mut Vec<u8>,
    payload: &[u8],
    max_chunk_payload: usize,
    reserve_wire: usize,
    max_bytes: usize,
) -> Result<(), Error> {
    let target_end = out
        .len()
        .checked_add(reserve_wire)
        .ok_or_else(|| Error::Limit("COPY IN batch length overflow"))?;
    if target_end > max_bytes {
        return Err(Error::Limit("COPY IN batch exceeds max_request_len"));
    }
    if out.capacity() < target_end {
        out.try_reserve(target_end.saturating_sub(out.len()))?;
    }
    let start = out.len();
    let mut guard = std::mem::DropGuard::new(out, |buf| buf.truncate(start));
    for chunk in payload.chunks(max_chunk_payload) {
        encode_copy_data(&mut guard, chunk, max_bytes)?;
    }
    let _ = std::mem::DropGuard::dismiss(guard);
    Ok(())
}

/// 将聚集直写发生部分写出后尚未发出的尾部字节（跳过前 `skip_bytes`）追加至 `out`。
#[cold]
fn stage_unwritten_vectored(
    out: &mut Vec<u8>,
    segments: &[&[u8]],
    mut skip_bytes: usize,
    remaining_wire: usize,
    max_bytes: usize,
) -> Result<(), Error> {
    let target_end = out
        .len()
        .checked_add(remaining_wire)
        .ok_or_else(|| Error::Limit("COPY IN batch length overflow"))?;
    if target_end > max_bytes {
        return Err(Error::Limit("COPY IN batch exceeds max_request_len"));
    }
    if out.capacity() < target_end {
        out.try_reserve(target_end.saturating_sub(out.len()))?;
    }
    for &seg in segments {
        if skip_bytes >= seg.len() {
            skip_bytes -= seg.len();
            continue;
        }
        if let Some(tail) = seg.get(skip_bytes..) {
            out.extend_from_slice(tail);
        }
        skip_bytes = 0;
    }
    Ok(())
}

enum DirectCopySend {
    NotAttempted,
    SentAll,
    PartialStaged,
}

/// 活跃的 `COPY ... FROM STDIN` 写入句柄。
#[derive(Debug)]
pub struct CopyIn<'c, T: WireTransport> {
    transport: &'c mut T,
    core: &'c mut ProtocolCore,
    info: CopyInfo,
    limits: CopyInLimits,
    query_limits: QueryLimits,
    scheduling: ExecutionScheduling,
    on_error: OnError,
    bytes_sent: usize,
    controls: usize,
    read_pending: bool,
    extended_protocol: bool,
    finished: bool,
}

enum UploadFrameStep {
    Consumed(usize),
    NonFatalError(DatabaseError),
}

async fn start_copy_handshake<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    sql: &str,
    expect_in: bool,
    options: QueryOptions,
    quantum: &mut ExecutionQuantum,
) -> Result<(CopyInfo, usize), Error> {
    core.submit_simple_query(transport.as_transport_mut(), registry, sql)?;
    drive_copy_handshake(
        transport, core, registry, expect_in, false, options, quantum,
    )
    .await
}

async fn start_prepared_copy_handshake<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    stmt: &PreparedStatement,
    expect_in: bool,
    options: QueryOptions,
    quantum: &mut ExecutionQuantum,
) -> Result<(CopyInfo, usize), Error> {
    core.sync_statements(registry);
    registry.check_owner(stmt)?;
    if stmt.has_rows() {
        return Err(Error::InvalidInput(
            "COPY prepared statement cannot have result columns",
        ));
    }
    {
        let tr = transport.as_transport_mut();
        let raw_max = tr.max_request_len();
        tr.discard_staged();
        let enc_res = {
            let (stage, read_offset) = tr.stage_with_read_offset();
            let max_req = read_offset.saturating_add(raw_max);
            stmt.validate_and_encode(stage, &[], true, max_req)
        }
        .and_then(|()| tr.commit_staged().map(|_| ()));
        if let Err(err) = enc_res {
            tr.discard_staged();
            return Err(err);
        }
        tr.clear_optimistic_recv();
        core.published_prepared_copy();
    }
    drive_copy_handshake(transport, core, registry, expect_in, true, options, quantum).await
}

const fn copy_direction_mismatch_error(extended_protocol: bool, expect_in: bool) -> Error {
    Error::InvalidInput(match (extended_protocol, expect_in) {
        (false, true) => "SQL did not start COPY FROM STDIN",
        (false, false) => "SQL did not start COPY TO STDOUT",
        (true, true) => "prepared statement did not start COPY FROM STDIN",
        (true, false) => "prepared statement did not start COPY TO STDOUT",
    })
}

async fn drive_copy_handshake<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    expect_in: bool,
    extended_protocol: bool,
    options: QueryOptions,
    quantum: &mut ExecutionQuantum,
) -> Result<(CopyInfo, usize), Error> {
    let mut core = QueryCancelGuard::new(core, options.limits, options.on_error);
    let max_control_messages = options.limits.max_control_messages;
    let mut controls = 0;
    let mut copy_info: Option<CopyInfo> = None;
    let mut db_error: Option<DatabaseError> = None;
    let mut saw_command_complete = false;

    enum HandshakeMismatch {
        Drainable { row_columns: Option<usize> },
        Unrecoverable,
    }

    while copy_info.is_none() && core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            yield_on_transport(quantum, transport, &mut core).await?;
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await
            .inspect_err(|_| core.mark_broken())?;
        quantum.refill_if(suspended);
        while copy_info.is_none() && core.remaining_boundaries > 0 && !quantum.is_exhausted() {
            let tr = transport.as_transport_mut();
            let had_db_error = db_error.is_some();
            let tag;
            let mut mismatch: Option<HandshakeMismatch> = None;
            let frame_len = {
                let Some(frame) = tr.try_current_frame()? else {
                    break;
                };
                tag = frame.tag;
                if saw_command_complete && matches!(tag, b'G' | b'H') {
                    if let Err(err) = parse_backend(frame) {
                        core.mark_broken();
                        tr.break_connection();
                        return Err(Error::protocol(err));
                    }
                    core.mark_discard_only();
                    tr.break_connection();
                    core.disarm();
                    return Err(copy_direction_mismatch_error(extended_protocol, expect_in));
                }
                if let Err(err) = core.check_query_response(tag) {
                    tr.break_connection();
                    return Err(err);
                }
                let frame_len = frame.payload.len().saturating_add(5);
                let msg = match parse_backend(frame) {
                    Ok(m) => m,
                    Err(err) => {
                        core.mark_broken();
                        tr.break_connection();
                        return Err(Error::protocol(err));
                    }
                };
                let handled_async = match core.handle_async_message(&msg) {
                    Ok(handled) => handled,
                    Err(err) => {
                        if core.broken {
                            tr.break_connection();
                        }
                        return Err(err);
                    }
                };
                if !handled_async {
                    let resp_opt = match msg {
                        BackendMessage::BindComplete if extended_protocol => None,
                        BackendMessage::CommandComplete(cmd_tag) => {
                            let parsed_tag = match parse_command_tag(cmd_tag) {
                                Ok(t) => t,
                                Err(err) => {
                                    core.mark_broken();
                                    tr.break_connection();
                                    return Err(Error::protocol(err));
                                }
                            };
                            if parsed_tag.invalidates_statements() {
                                registry.clear_all();
                            }
                            saw_command_complete = true;
                            None
                        }
                        BackendMessage::EmptyQueryResponse => None,
                        BackendMessage::CopyInResponse(resp) if expect_in => Some(resp),
                        BackendMessage::CopyOutResponse(resp) if !expect_in => Some(resp),
                        BackendMessage::RowDescription(desc) => {
                            mismatch = Some(HandshakeMismatch::Drainable {
                                row_columns: Some(desc.len()),
                            });
                            None
                        }
                        BackendMessage::CopyOutResponse(_) if expect_in => {
                            core.expect_copy_response(CopyResponse::Data);
                            mismatch = Some(HandshakeMismatch::Drainable { row_columns: None });
                            None
                        }
                        BackendMessage::CopyInResponse(_) if !expect_in => {
                            mismatch = Some(HandshakeMismatch::Unrecoverable);
                            None
                        }
                        BackendMessage::ErrorResponse(err) => {
                            let dbe = DatabaseError::from_response(err);
                            if dbe.is_fatal() {
                                core.mark_broken();
                                tr.break_connection();
                                return Err(Error::Database(dbe));
                            }
                            let _ = db_error.get_or_insert(dbe);
                            None
                        }
                        BackendMessage::ReadyForQuery(status) => {
                            core.observe_ready(status);
                            core.remaining_boundaries = core.remaining_boundaries.saturating_sub(1);
                            None
                        }
                        _ => {
                            core.mark_broken();
                            tr.break_connection();
                            return Err(Error::protocol(ProtocolError::InvalidField(
                                "unexpected backend message during COPY handshake",
                            )));
                        }
                    };
                    if let Some(resp) = resp_opt {
                        let column_formats = match CopyColumnFormats::from_exact_iter(
                            resp.columns,
                            resp.column_formats(),
                        ) {
                            Ok(formats) => formats,
                            Err(err) => {
                                core.mark_broken();
                                tr.break_connection();
                                return Err(err);
                            }
                        };
                        copy_info = Some(CopyInfo {
                            overall_format: resp.overall_format,
                            column_formats,
                        });
                    }
                }
                frame_len
            };
            if matches!(mismatch, Some(HandshakeMismatch::Unrecoverable)) {
                core.mark_discard_only();
                transport.as_transport_mut().break_connection();
                core.disarm();
                return Err(copy_direction_mismatch_error(extended_protocol, expect_in));
            }
            transport.as_transport_mut().consume_frame()?;
            quantum.spend_bytes(frame_len);
            core.charge_control_limit(max_control_messages, &mut controls, tag, had_db_error)?;
            if let Some(HandshakeMismatch::Drainable { row_columns }) = mismatch {
                let primary = copy_direction_mismatch_error(extended_protocol, expect_in);
                match options.on_error {
                    OnError::Discard => {
                        core.mark_discard_only();
                        core.disarm();
                        return Err(primary);
                    }
                    OnError::RecoverExplicitly => {
                        core.record_recovery_limits(options.limits);
                        core.disarm();
                        return Err(primary);
                    }
                    OnError::DrainToReady => {
                        if row_columns.is_some_and(|cols| cols > options.limits.max_columns) {
                            core.mark_discard_only();
                            core.disarm();
                            return Err(management_cleanup(
                                primary,
                                Error::Limit("recovery exceeded max_columns"),
                            ));
                        }
                        let management = ManagementDrain {
                            limit: max_control_messages,
                            spent: controls,
                            seen_nonfatal_error: db_error.is_some(),
                        };
                        if let Err(cleanup) = drain_management_to_ready(
                            transport,
                            &mut core,
                            options.limits,
                            quantum,
                            None,
                            management,
                        )
                        .await
                        {
                            core.mark_discard_only();
                            core.disarm();
                            return Err(management_cleanup(primary, cleanup));
                        }
                        core.disarm();
                        return Err(primary);
                    }
                }
            }
        }
    }

    if let Some(dbe) = db_error {
        return Err(
            flush_trailing_sends_with_error(transport, &mut core, Error::Database(dbe)).await,
        );
    }
    let Some(info) = copy_info else {
        let err = copy_direction_mismatch_error(extended_protocol, expect_in);
        return Err(flush_trailing_sends_with_error(transport, &mut core, err).await);
    };
    core.disarm();
    Ok((info, controls))
}

impl<'c, T: WireTransport> CopyIn<'c, T> {
    pub(crate) async fn start<const PREVALIDATED: bool>(
        transport: &'c mut T,
        core: &'c mut ProtocolCore,
        registry: &mut StatementRegistry,
        sql: &str,
        limits: CopyInLimits,
        options: QueryOptions,
    ) -> Result<Self, Error> {
        transport.as_transport().check_owner()?;
        let tr = transport.as_transport();
        // 先检查连接是否损坏/不可复用，再检查是否有在途操作占用连接。
        if core.broken || core.discard_only || tr.is_broken() {
            return Err(Error::Broken);
        }
        if core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        limits.validate()?;
        if !PREVALIDATED {
            options.validate()?;
        }

        let mut quantum = ExecutionQuantum::new(options.scheduling);
        let (info, controls) =
            start_copy_handshake(transport, core, registry, sql, true, options, &mut quantum)
                .await?;
        transport.as_transport_mut().clear_optimistic_recv();
        core.exclusive_exchange = true;
        core.expect_copy_response(CopyResponse::Command);
        Ok(Self {
            transport,
            core,
            info,
            limits,
            query_limits: options.limits,
            scheduling: options.scheduling,
            on_error: options.on_error,
            bytes_sent: 0,
            controls,
            read_pending: false,
            extended_protocol: false,
            finished: false,
        })
    }

    pub(crate) async fn start_prepared<const PREVALIDATED: bool>(
        transport: &'c mut T,
        core: &'c mut ProtocolCore,
        registry: &mut StatementRegistry,
        stmt: &PreparedStatement,
        limits: CopyInLimits,
        options: QueryOptions,
    ) -> Result<Self, Error> {
        transport.as_transport().check_owner()?;
        let tr = transport.as_transport();
        if core.broken || core.discard_only || tr.is_broken() {
            return Err(Error::Broken);
        }
        if core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        limits.validate()?;
        if !PREVALIDATED {
            options.validate()?;
        }

        let mut quantum = ExecutionQuantum::new(options.scheduling);
        let (info, controls) = start_prepared_copy_handshake(
            transport,
            core,
            registry,
            stmt,
            true,
            options,
            &mut quantum,
        )
        .await?;
        transport.as_transport_mut().clear_optimistic_recv();
        core.exclusive_exchange = true;
        core.expect_copy_response(CopyResponse::Command);
        Ok(Self {
            transport,
            core,
            info,
            limits,
            query_limits: options.limits,
            scheduling: options.scheduling,
            on_error: options.on_error,
            bytes_sent: 0,
            controls,
            read_pending: false,
            extended_protocol: true,
            finished: false,
        })
    }

    /// 服务端返回的 COPY 格式信息。
    #[must_use]
    #[inline]
    pub fn info(&self) -> &CopyInfo {
        &self.info
    }

    /// 返回当前 `COPY IN` 流是否已结束。
    #[must_use]
    #[inline]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// 同步消费上传期收到的带外消息（通知、参数状态、告警），零堆分配、零 `Future` 装箱；
    /// 仅当服务端返回非致命 `ErrorResponse` 且需排空或入队 `Sync` 时转交冷异步恢复分支。
    #[cold]
    fn try_consume_upload_frame(&mut self) -> Result<UploadFrameStep, Error> {
        let tr = self.transport.as_transport_mut();
        let frame = match tr.try_current_frame() {
            Ok(Some(frame)) => frame,
            Ok(None) => return Err(Error::InvalidInput("missing COPY IN response")),
            Err(err) => {
                self.core.mark_broken();
                tr.break_connection();
                self.core.exclusive_exchange = false;
                self.finished = true;
                return Err(err);
            }
        };
        let len = frame.payload.len().saturating_add(5);
        let msg = match parse_backend(frame) {
            Ok(msg) => msg,
            Err(err) => {
                self.core.mark_broken();
                self.core.exclusive_exchange = false;
                self.finished = true;
                tr.break_connection();
                return Err(Error::protocol(err));
            }
        };
        let tag = frame.tag;
        let handled_async = match self.core.handle_async_message(&msg) {
            Ok(handled) => handled,
            Err(err) => {
                if self.core.broken {
                    self.core.exclusive_exchange = false;
                    self.finished = true;
                    tr.break_connection();
                } else if self.core.discard_only {
                    self.core.exclusive_exchange = false;
                    self.finished = true;
                }
                return Err(err);
            }
        };
        if handled_async {
            tr.consume_frame()?;
            if let Err(err) = self.core.charge_control_limit(
                self.query_limits.max_control_messages,
                &mut self.controls,
                tag,
                false,
            ) {
                self.core.exclusive_exchange = false;
                self.finished = true;
                return Err(err);
            }
            return Ok(UploadFrameStep::Consumed(len));
        }
        let BackendMessage::ErrorResponse(response) = msg else {
            self.core.mark_broken();
            self.core.exclusive_exchange = false;
            self.finished = true;
            tr.break_connection();
            return Err(Error::protocol(ProtocolError::InvalidField(
                "unexpected response while sending COPY data",
            )));
        };
        let error = DatabaseError::from_response(response);
        tr.consume_frame()?;
        tr.discard_staged();
        if error.is_fatal() {
            self.core.mark_broken();
            tr.break_connection();
            self.core.exclusive_exchange = false;
            self.finished = true;
            return Err(Error::Database(error));
        }
        if self.on_error == OnError::Discard {
            self.core.mark_discard_only();
            self.core.exclusive_exchange = false;
            self.finished = true;
            return Err(Error::Database(error));
        }
        if !self.extended_protocol && self.on_error == OnError::RecoverExplicitly {
            self.core.expect_copy_response(CopyResponse::Ready);
            self.core.record_recovery_limits(self.query_limits);
            self.core.exclusive_exchange = false;
            self.finished = true;
            return Err(Error::Database(error));
        }
        Ok(UploadFrameStep::NonFatalError(error))
    }

    /// 服务端在上传中途返回非致命 `ErrorResponse` 后的冷路径恢复处理。
    #[cold]
    async fn recover_upload_error(&mut self, error: DatabaseError) -> Error {
        if !self.extended_protocol && self.on_error != OnError::DrainToReady {
            match self.on_error {
                OnError::RecoverExplicitly => {
                    self.core.expect_copy_response(CopyResponse::Ready);
                    self.core.record_recovery_limits(self.query_limits);
                }
                OnError::Discard => {
                    self.core.mark_discard_only();
                }
                OnError::DrainToReady => {}
            }
            self.core.exclusive_exchange = false;
            self.finished = true;
            return Error::Database(error);
        }
        Box::pin(self.recover_upload_error_async(error)).await
    }

    #[cold]
    async fn recover_upload_error_async(&mut self, error: DatabaseError) -> Error {
        let query_limits = self.query_limits;
        let scheduling = self.scheduling;
        let mut guard = std::mem::DropGuard::new(self, |this| {
            this.core.exclusive_exchange = false;
            this.core.mark_discard_only();
            this.finished = true;
        });
        if guard.extended_protocol {
            // 扩展协议进入 CopyGetData 后已忽略启动包的 Sync；服务端遇到非致命错误后进入 ignore_till_sync，须补发 Sync 触发 ReadyForQuery。
            let max_req = guard.transport.as_transport().max_request_len();
            if guard.transport.as_transport().has_committed_tail()
                && guard
                    .transport
                    .as_transport_mut()
                    .tx_mut()
                    .seal_committed_tail()
                    .is_err()
                && let Err(cleanup) = guard
                    .transport
                    .as_transport_mut()
                    .flush_sends_after_owner_check()
                    .await
            {
                return management_cleanup(Error::Database(error), cleanup);
            }
            let stage_res = {
                let tr = guard.transport.as_transport_mut();
                tr.discard_staged();
                let (stage, read_offset) = tr.stage_with_read_offset();
                let stage_max = read_offset.saturating_add(max_req);
                encode_sync(stage, stage_max)
            };
            if let Err(cleanup) = stage_res {
                return management_cleanup(Error::Database(error), cleanup);
            }
            let commit_res = match guard.transport.as_transport_mut().commit_staged() {
                Ok(_) => Ok(()),
                Err(Error::Busy) => match guard
                    .transport
                    .as_transport_mut()
                    .flush_sends_after_owner_check()
                    .await
                {
                    Ok(()) => guard
                        .transport
                        .as_transport_mut()
                        .commit_staged()
                        .map(|_| ()),
                    Err(cleanup) => Err(cleanup),
                },
                Err(cleanup) => Err(cleanup),
            };
            if let Err(cleanup) = commit_res {
                guard.transport.as_transport_mut().discard_staged();
                return management_cleanup(Error::Database(error), cleanup);
            }
            guard.transport.as_transport_mut().clear_optimistic_recv();
        }
        guard.core.expect_copy_response(CopyResponse::Ready);
        if guard.on_error == OnError::RecoverExplicitly {
            guard.core.record_recovery_limits(query_limits);
            let this = std::mem::DropGuard::dismiss(guard);
            this.core.exclusive_exchange = false;
            this.finished = true;
            return Error::Database(error);
        }
        let mut quantum = ExecutionQuantum::new(scheduling);
        let management = ManagementDrain {
            limit: query_limits.max_control_messages,
            spent: guard.controls,
            seen_nonfatal_error: true,
        };
        let drain_res = {
            let this = &mut **guard;
            drain_management_to_ready(
                this.transport,
                this.core,
                query_limits,
                &mut quantum,
                None,
                management,
            )
            .await
        };
        if let Err(cleanup) = drain_res {
            return management_cleanup(Error::Database(error), cleanup);
        }
        let this = std::mem::DropGuard::dismiss(guard);
        this.core.exclusive_exchange = false;
        this.finished = true;
        Error::Database(error)
    }

    async fn flush_upload(&mut self) -> Result<bool, Error> {
        let mut quantum = ExecutionQuantum::new(self.scheduling);
        let mut any_suspended = false;
        loop {
            let (progress, resumed) = {
                let tr = self.transport.as_transport_mut();
                let mut resumed = false;
                std::future::poll_fn(|cx| {
                    if resumed && let Err(err) = tr.owner().check() {
                        self.core.mark_broken();
                        tr.break_connection();
                        self.core.exclusive_exchange = false;
                        self.finished = true;
                        return Poll::Ready(Err(err));
                    }
                    match tr.poll_copy_in_flush(cx, &mut self.read_pending) {
                        Poll::Pending => {
                            resumed = true;
                            Poll::Pending
                        }
                        Poll::Ready(Ok(step)) => Poll::Ready(Ok((step, resumed))),
                        Poll::Ready(Err(err)) => {
                            self.core.mark_broken();
                            tr.break_connection();
                            self.core.exclusive_exchange = false;
                            self.finished = true;
                            Poll::Ready(Err(err))
                        }
                    }
                })
                .await?
            };
            any_suspended |= resumed;
            if matches!(progress, CopyFlush::Sent) {
                return Ok(any_suspended);
            }
            quantum.refill_if(resumed);
            match self.try_consume_upload_frame()? {
                UploadFrameStep::Consumed(bytes) => quantum.spend_bytes(bytes),
                UploadFrameStep::NonFatalError(error) => {
                    return Err(self.recover_upload_error(error).await);
                }
            }
            if quantum.is_exhausted() {
                any_suspended = true;
                if let Err(err) = yield_on_transport(&mut quantum, self.transport, self.core).await
                {
                    self.core.exclusive_exchange = false;
                    self.finished = true;
                    return Err(err);
                }
            }
        }
    }

    /// 尾缓冲封存后再编码下一条消息；遇到背压时同时推进接收。
    async fn ensure_clean_tail_for_encode(&mut self) -> Result<bool, Error> {
        let tr = self.transport.as_transport_mut();
        if tr.has_committed_tail() && tr.tx_mut().seal_committed_tail().is_err() {
            return self.flush_upload().await;
        }
        Ok(false)
    }

    async fn commit_staged(&mut self) -> Result<bool, Error> {
        if let Err(err) = self.transport.as_transport_mut().commit_staged() {
            if !matches!(err, Error::Busy) {
                return Err(err);
            }
            let suspended = self.flush_upload().await?;
            let _ = self.transport.as_transport_mut().commit_staged()?;
            return Ok(suspended);
        }
        Ok(false)
    }

    /// 已提交的数据即使在刷写期间取消 Future 也归发送队列所有，finish 会继续发送它。
    async fn flush_committed(&mut self, bytes: usize) -> Result<bool, Error> {
        self.bytes_sent = self.bytes_sent.saturating_add(bytes);
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::copy_in(bytes);
        self.flush_upload().await
    }

    /// 在发送环完全空闲且最多 8 块 `CopyData` 不超限时，直接从调用方切片向底层套接字发起聚集非阻塞写出（零用户态拷贝）。
    #[inline]
    fn try_direct_vectored_chunks(
        &mut self,
        chunks: &[&[u8]],
        trailer: &[u8],
        limit: usize,
        max_req: usize,
    ) -> Result<DirectCopySend, Error> {
        if chunks.is_empty()
            || chunks.len() > 8
            || self.read_pending
            || self.transport.as_transport().has_unsent()
            || self.transport.as_transport().has_buffered_rx()
        {
            return Ok(DirectCopySend::NotAttempted);
        }
        let mut hdrs = [[0_u8; 5]; 8];
        let mut total_payload = 0_usize;
        let mut total_wire = 0_usize;
        for (idx, &chunk) in chunks.iter().enumerate() {
            let Some(frame_wire) = chunk.len().checked_add(5) else {
                return Ok(DirectCopySend::NotAttempted);
            };
            if frame_wire > limit {
                return Ok(DirectCopySend::NotAttempted);
            }
            let Some(declared) = chunk
                .len()
                .checked_add(4)
                .and_then(|n| i32::try_from(n).ok())
            else {
                return Ok(DirectCopySend::NotAttempted);
            };
            let Some(next_wire) = total_wire.checked_add(frame_wire) else {
                return Ok(DirectCopySend::NotAttempted);
            };
            total_wire = next_wire;
            total_payload = total_payload.saturating_add(chunk.len());
            let [l0, l1, l2, l3] = declared.to_be_bytes();
            if let Some(hdr) = hdrs.get_mut(idx) {
                *hdr = [b'd', l0, l1, l2, l3];
            }
        }
        let Some(total_wire) = total_wire.checked_add(trailer.len()) else {
            return Ok(DirectCopySend::NotAttempted);
        };
        if total_wire > max_req {
            return Ok(DirectCopySend::NotAttempted);
        }

        let mut iovecs = [io::IoSlice::new(&[]); 17];
        let mut segments: [&[u8]; 17] = [&[]; 17];
        let mut seg_idx = 0_usize;
        for (idx, &chunk) in chunks.iter().enumerate() {
            let Some(hdr) = hdrs.get(idx) else {
                return Ok(DirectCopySend::NotAttempted);
            };
            if let (Some(iov_h), Some(seg_h)) = (iovecs.get_mut(seg_idx), segments.get_mut(seg_idx))
            {
                *iov_h = io::IoSlice::new(hdr);
                *seg_h = hdr;
            }
            seg_idx += 1;
            if let (Some(iov_p), Some(seg_p)) = (iovecs.get_mut(seg_idx), segments.get_mut(seg_idx))
            {
                *iov_p = io::IoSlice::new(chunk);
                *seg_p = chunk;
            }
            seg_idx += 1;
        }
        if !trailer.is_empty() {
            if let (Some(iov_t), Some(seg_t)) = (iovecs.get_mut(seg_idx), segments.get_mut(seg_idx))
            {
                *iov_t = io::IoSlice::new(trailer);
                *seg_t = trailer;
            }
            seg_idx += 1;
        }
        let iov_slice = iovecs.get(..seg_idx).unwrap_or_default();
        let written = match self
            .transport
            .as_transport_mut()
            .try_send_vectored_direct(iov_slice)
        {
            Ok(None | Some(0)) => return Ok(DirectCopySend::NotAttempted),
            Ok(Some(n)) => n,
            Err(err) => {
                self.core.mark_broken();
                self.transport.as_transport_mut().break_connection();
                self.core.exclusive_exchange = false;
                self.finished = true;
                return Err(err);
            }
        };
        if written >= total_wire {
            self.bytes_sent = self.bytes_sent.saturating_add(total_payload);
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::copy_in(total_payload);
            return Ok(DirectCopySend::SentAll);
        }
        let remaining_wire = total_wire - written;
        let seg_slice = segments.get(..seg_idx).unwrap_or_default();
        let stage_res = {
            let tr = self.transport.as_transport_mut();
            tr.discard_staged();
            let (stage, read_offset) = tr.stage_with_read_offset();
            let stage_max = read_offset.saturating_add(max_req);
            stage_unwritten_vectored(stage, seg_slice, written, remaining_wire, stage_max)
                .and_then(|()| tr.commit_staged().map(|_| ()))
        };
        if let Err(err) = stage_res {
            let tr = self.transport.as_transport_mut();
            tr.discard_staged();
            self.core.mark_broken();
            tr.break_connection();
            self.core.exclusive_exchange = false;
            self.finished = true;
            return Err(err);
        }
        self.bytes_sent = self.bytes_sent.saturating_add(total_payload);
        #[cfg(feature = "diagnostics")]
        crate::diagnostics::copy_in(total_payload);
        Ok(DirectCopySend::PartialStaged)
    }

    #[inline]
    fn try_direct_vectored_split_payload(
        &mut self,
        payload: &[u8],
        max_chunk_payload: usize,
        trailer: &[u8],
        limit: usize,
        max_req: usize,
    ) -> Result<DirectCopySend, Error> {
        if payload.len() > max_chunk_payload.saturating_mul(8) {
            return Ok(DirectCopySend::NotAttempted);
        }
        let mut chunks: [&[u8]; 8] = [&[]; 8];
        let mut count = 0_usize;
        let mut rest = payload;
        while !rest.is_empty() {
            let take = rest.len().min(max_chunk_payload);
            let (head, tail) = rest.split_at_checked(take).unwrap_or((rest, &[]));
            let Some(slot) = chunks.get_mut(count) else {
                return Ok(DirectCopySend::NotAttempted);
            };
            *slot = head;
            count += 1;
            rest = tail;
        }
        let slice = chunks.get(..count).unwrap_or_default();
        self.try_direct_vectored_chunks(slice, trailer, limit, max_req)
    }

    /// 发送单块 `CopyData` 载荷。遇到写背压时会同时处理服务端通知与错误。
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        if payload.is_empty() {
            return Ok(());
        }
        let max_req = self.transport.as_transport().max_request_len();
        let limit = self.limits.max_packet_bytes.min(max_req);
        if payload.len().checked_add(5).is_some_and(|w| w <= limit) {
            match self.try_direct_vectored_chunks(&[payload], &[], limit, max_req)? {
                DirectCopySend::SentAll => return Ok(()),
                DirectCopySend::PartialStaged => {
                    let _ = self.flush_upload().await?;
                    return Ok(());
                }
                DirectCopySend::NotAttempted => {}
            }
        }
        let _ = self.ensure_clean_tail_for_encode().await?;
        {
            let tr = self.transport.as_transport_mut();
            tr.discard_staged();
            let (stage, read_offset) = tr.stage_with_read_offset();
            let stage_limit = read_offset.saturating_add(limit);
            encode_copy_data(stage, payload, stage_limit)?;
        }
        let _ = self.commit_staged().await?;
        let _ = self.flush_committed(payload.len()).await?;
        Ok(())
    }

    /// 自动按连接与 [`CopyInLimits`] 帧长上限对任意长度载荷切片分片并流式发送，返回发送总载荷字节数。
    pub async fn send_all(&mut self, payload: &[u8]) -> Result<usize, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        if payload.is_empty() {
            return Ok(0);
        }
        let max_req = self.transport.as_transport().max_request_len();
        let limit = self.limits.max_packet_bytes.min(max_req);
        let max_chunk_payload = limit
            .checked_sub(5)
            .filter(|&n| n > 0)
            .ok_or_else(|| Error::Limit("COPY IN max_packet_bytes is too small"))?;
        match self.try_direct_vectored_split_payload(
            payload,
            max_chunk_payload,
            &[],
            limit,
            max_req,
        )? {
            DirectCopySend::SentAll => return Ok(payload.len()),
            DirectCopySend::PartialStaged => {
                let _ = self.flush_upload().await?;
                return Ok(payload.len());
            }
            DirectCopySend::NotAttempted => {}
        }
        let mut quantum = ExecutionQuantum::new(self.scheduling);
        let mut cursor = payload;
        while !cursor.is_empty() {
            if quantum.is_exhausted()
                && let Err(err) = yield_on_transport(&mut quantum, self.transport, self.core).await
            {
                self.core.exclusive_exchange = false;
                self.finished = true;
                return Err(err);
            }
            let mut suspended = self.ensure_clean_tail_for_encode().await?;
            let (window_payload, window_wire, consumed) = {
                let tr = self.transport.as_transport_mut();
                tr.discard_staged();
                let (stage, read_offset) = tr.stage_with_read_offset();
                let avail_wire = max_req.saturating_sub(stage.len().saturating_sub(read_offset));
                let (win_payload, win_wire, take_bytes) =
                    plan_copy_data_window(cursor, max_chunk_payload, avail_wire)?;
                let stage_max = read_offset.saturating_add(max_req);
                let slice = cursor.get(..take_bytes).unwrap_or_default();
                if let Err(err) =
                    encode_chunked_copy_data(stage, slice, max_chunk_payload, win_wire, stage_max)
                {
                    tr.discard_staged();
                    return Err(err);
                }
                (win_payload, win_wire, take_bytes)
            };
            cursor = cursor.get(consumed..).unwrap_or_default();
            suspended |= self.commit_staged().await?;
            self.bytes_sent = self.bytes_sent.saturating_add(window_payload);
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::copy_in(window_payload);
            if cursor.is_empty()
                || self
                    .transport
                    .as_transport_mut()
                    .tx_mut()
                    .seal_committed_tail()
                    .is_err()
            {
                suspended |= self.flush_upload().await?;
            }
            if suspended {
                quantum.refill_if(true);
            } else {
                quantum.spend_bytes(window_wire);
            }
        }
        Ok(payload.len())
    }

    /// 零中间堆分配批量发送多个 `CopyData` 载荷分片。
    pub async fn send_batch<B: AsRef<[u8]>>(&mut self, chunks: &[B]) -> Result<usize, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        if chunks.len() > self.limits.max_chunks {
            return Err(Error::Limit("COPY IN batch exceeds max_chunks"));
        }
        if chunks.is_empty() {
            return Ok(0);
        }
        let max_req = self.transport.as_transport().max_request_len();
        let limit = self.limits.max_packet_bytes.min(max_req);
        if chunks.len() <= 8 {
            let mut non_empty: [&[u8]; 8] = [&[]; 8];
            let mut count = 0_usize;
            for chunk in chunks {
                let s = chunk.as_ref();
                if !s.is_empty() {
                    if let Some(slot) = non_empty.get_mut(count) {
                        *slot = s;
                    }
                    count += 1;
                }
            }
            if count == 0 {
                return Ok(0);
            }
            let slice = non_empty.get(..count).unwrap_or_default();
            let total_payload: usize = slice.iter().map(|s| s.len()).sum();
            // 仅当整批总重不超过单包预算 limit 时直接聚集写出（保持与 encode_copy_data_batch 单包限额一致）。
            if total_payload
                .checked_add(count.saturating_mul(5))
                .is_some_and(|w| w <= limit)
            {
                match self.try_direct_vectored_chunks(slice, &[], limit, max_req)? {
                    DirectCopySend::SentAll => return Ok(total_payload),
                    DirectCopySend::PartialStaged => {
                        let _ = self.flush_upload().await?;
                        return Ok(total_payload);
                    }
                    DirectCopySend::NotAttempted => {}
                }
            }
        }
        let _ = self.ensure_clean_tail_for_encode().await?;
        let payload_bytes = {
            let tr = self.transport.as_transport_mut();
            tr.discard_staged();
            let (stage, read_offset) = tr.stage_with_read_offset();
            let stage_limit = read_offset.saturating_add(limit);
            encode_copy_data_batch(stage, chunks, stage_limit)?
        };
        let _ = self.commit_staged().await?;
        let _ = self.flush_committed(payload_bytes).await?;
        Ok(payload_bytes)
    }

    /// 零拷贝移交调用方预填的 [`CopyDataBuffer`]（直接转移所有权至 `TxRing`）。
    pub async fn send_owned(&mut self, buffer: CopyDataBuffer) -> Result<usize, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        let payload_len = buffer.len();
        if payload_len == 0 {
            return Ok(0);
        }
        let limit = self
            .limits
            .max_packet_bytes
            .min(self.transport.as_transport().max_request_len());
        if payload_len.saturating_add(5) > limit {
            return Err(Error::Limit("CopyDataBuffer exceeds max_packet_bytes"));
        }
        let packet = buffer.into_wire_packet()?;
        let tr = self.transport.as_transport_mut();
        tr.discard_staged();
        if !tr.has_ready_slot() {
            let _ = self.flush_upload().await?;
        }
        self.transport.as_transport_mut().commit_owned(packet)?;
        let _ = self.flush_committed(payload_len).await?;
        Ok(payload_len)
    }

    /// 零拷贝发送并原地回收复用 [`CopyDataBuffer`]（稳态零堆分配、零载荷拷贝且取消安全）。
    pub async fn send_buffer(&mut self, buffer: &mut CopyDataBuffer) -> Result<usize, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        let payload_len = buffer.len();
        if payload_len == 0 {
            return Ok(0);
        }
        let limit = self
            .limits
            .max_packet_bytes
            .min(self.transport.as_transport().max_request_len());
        if payload_len.saturating_add(5) > limit {
            return Err(Error::Limit("CopyDataBuffer exceeds max_packet_bytes"));
        }
        CopyDataBuffer::write_wire_header(&mut buffer.buf)?;
        self.transport.as_transport_mut().discard_staged();
        if !self.transport.as_transport().has_ready_slot() {
            let _ = self.flush_upload().await?;
            self.transport.as_transport_mut().discard_staged();
        }
        if self.transport.as_transport().has_committed_tail() {
            self.transport
                .as_transport_mut()
                .tx_mut()
                .seal_committed_tail()?;
        }
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        let packet = std::mem::take(&mut buffer.buf);
        if let Err(err) = self.transport.as_transport_mut().commit_owned(packet) {
            self.core.mark_discard_only();
            return Err(err);
        }
        let _ = self.flush_committed(payload_len).await?;
        if let Some(mut spare) = self
            .transport
            .as_transport_mut()
            .tx_mut()
            .reclaim_spare_or_idle_tail()
        {
            spare.clear();
            if spare.capacity() >= 5 || spare.try_reserve(5).is_ok() {
                spare.extend_from_slice(&[b'd', 0, 0, 0, 4]);
                buffer.buf = spare;
            }
        }
        Ok(payload_len)
    }

    /// 连续消费异步 [`Stream`] 并推送至服务端，返回发送总载荷字节数。
    ///
    /// 采用单状态机全双工并发轮询：在驱动底层发送环异步写出的同时持续拉取上游流并在 `max_packet_bytes`
    /// 预算内零拷贝合包，结合 `ExecutionQuantum` 协作让渡，避免长流独占单线程工作器。
    pub async fn send_stream<S, B, E>(&mut self, mut stream: Pin<&mut S>) -> Result<usize, Error>
    where
        S: Stream<Item = Result<B, E>>,
        B: AsRef<[u8]>,
        E: Into<Error>,
    {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        let limit = self
            .limits
            .max_packet_bytes
            .min(self.transport.as_transport().max_request_len());
        let mut total = 0_usize;
        let mut staged_payload = 0_usize;
        let mut stream_eof = false;
        let mut pending_chunk: Option<B> = None;
        let mut deferred_error: Option<Error> = None;
        let mut quantum = ExecutionQuantum::new(self.scheduling);
        let mut need_owner_check = false;

        enum DuplexStep {
            Frame,
            Yield,
            Done,
        }

        loop {
            let step = std::future::poll_fn(|cx| {
                let tr = self.transport.as_transport_mut();
                if self.core.broken || self.core.discard_only || tr.is_broken() {
                    return Poll::Ready(Err(Error::Broken));
                }
                if need_owner_check {
                    if let Err(err) = tr.owner().check() {
                        self.core.mark_broken();
                        tr.break_connection();
                        self.core.exclusive_exchange = false;
                        self.finished = true;
                        return Poll::Ready(Err(err));
                    }
                    need_owner_check = false;
                    quantum.refill_if(true);
                }

                let mut stream_pending = false;
                let mut tx_pending = false;

                loop {
                    // 0. 若因发送环满槽而挂起了延迟错误，须先将已消费的前序合法分片提交进发送环，绝不静默丢弃。
                    if deferred_error.is_some() {
                        if staged_payload > 0 {
                            match tr.commit_staged() {
                                Ok(_) => {
                                    self.bytes_sent =
                                        self.bytes_sent.saturating_add(staged_payload);
                                    #[cfg(feature = "diagnostics")]
                                    crate::diagnostics::copy_in(staged_payload);
                                    staged_payload = 0;
                                    if let Some(err) = deferred_error.take() {
                                        return Poll::Ready(Err(err));
                                    }
                                }
                                Err(Error::Busy) => {}
                                Err(err) => {
                                    tr.discard_staged();
                                    return Poll::Ready(Err(err));
                                }
                            }
                        } else if let Some(err) = deferred_error.take() {
                            return Poll::Ready(Err(err));
                        }
                    }

                    // 1. 优先把此前因单包预算或发送环满槽而挂起的块写入新尾缓冲。
                    if pending_chunk.is_some() {
                        if staged_payload > 0 {
                            match tr.commit_staged() {
                                Ok(_) => {
                                    self.bytes_sent =
                                        self.bytes_sent.saturating_add(staged_payload);
                                    #[cfg(feature = "diagnostics")]
                                    crate::diagnostics::copy_in(staged_payload);
                                    staged_payload = 0;
                                }
                                Err(Error::Busy) => {}
                                Err(err) => {
                                    tr.discard_staged();
                                    return Poll::Ready(Err(err));
                                }
                            }
                        }
                        if staged_payload == 0 {
                            let can_stage = if tr.has_committed_tail() {
                                tr.tx_mut().seal_committed_tail().is_ok()
                            } else {
                                true
                            };
                            if can_stage && let Some(chunk) = pending_chunk.take() {
                                let slice = chunk.as_ref();
                                tr.discard_staged();
                                let (stage, read_offset) = tr.stage_with_read_offset();
                                let stage_limit = read_offset.saturating_add(limit);
                                if let Err(err) = encode_copy_data(stage, slice, stage_limit) {
                                    tr.discard_staged();
                                    return Poll::Ready(Err(err));
                                }
                                staged_payload = slice.len();
                                total = total.saturating_add(slice.len());
                                quantum.spend_bytes(slice.len().saturating_add(5));
                            }
                        }
                    }

                    // 2. 在未到 EOF、无挂起块、无延迟错误且额度未耗尽时，并发拉取上游分片打包进尾缓冲。
                    if !stream_eof
                        && !stream_pending
                        && pending_chunk.is_none()
                        && deferred_error.is_none()
                        && !quantum.is_exhausted()
                    {
                        match stream.as_mut().poll_next(cx) {
                            Poll::Ready(Some(Ok(chunk))) => {
                                let slice = chunk.as_ref();
                                if slice.is_empty() {
                                    // 即刻就绪的空分片也消耗一次上游轮询，须计入协作预算。
                                    quantum.spend_bytes(1);
                                    continue;
                                }
                                if slice.len().saturating_add(5) > limit {
                                    // 保留本批次此前已成功编码的前序分片，避免因后续分片超限静默丢弃前序已消费数据。
                                    let err =
                                        Error::Limit("COPY data chunk exceeds max_packet_bytes");
                                    if staged_payload > 0 {
                                        match tr.commit_staged() {
                                            Ok(_) => {
                                                self.bytes_sent =
                                                    self.bytes_sent.saturating_add(staged_payload);
                                                #[cfg(feature = "diagnostics")]
                                                crate::diagnostics::copy_in(staged_payload);
                                                staged_payload = 0;
                                                return Poll::Ready(Err(err));
                                            }
                                            Err(Error::Busy) => {
                                                // 发送环满槽：挂起错误并先推进在途刷出，空出槽位后提交前序分片再报错。
                                                deferred_error = Some(err);
                                            }
                                            Err(commit_err) => {
                                                tr.discard_staged();
                                                return Poll::Ready(Err(commit_err));
                                            }
                                        }
                                    } else {
                                        return Poll::Ready(Err(err));
                                    }
                                    continue;
                                }
                                if staged_payload == 0 {
                                    tr.discard_staged();
                                }
                                let enc_res = {
                                    let (stage, read_offset) = tr.stage_with_read_offset();
                                    let stage_limit = read_offset.saturating_add(limit);
                                    encode_copy_data(stage, slice, stage_limit)
                                };
                                match enc_res {
                                    Ok(()) => {
                                        staged_payload = staged_payload.saturating_add(slice.len());
                                        total = total.saturating_add(slice.len());
                                        quantum.spend_bytes(slice.len().saturating_add(5));
                                        // 尾缓冲已有可发整包或空闲槽时顺手推进在途发送，保持全双工管道满载。
                                        if !tx_pending && tr.has_unsent() {
                                            match tr.poll_copy_in_flush(cx, &mut self.read_pending)
                                            {
                                                Poll::Ready(Ok(CopyFlush::Frame)) => {
                                                    return Poll::Ready(Ok(DuplexStep::Frame));
                                                }
                                                Poll::Ready(Ok(CopyFlush::Sent)) => {}
                                                Poll::Ready(Err(err)) => {
                                                    self.core.mark_broken();
                                                    tr.break_connection();
                                                    self.core.exclusive_exchange = false;
                                                    self.finished = true;
                                                    return Poll::Ready(Err(err));
                                                }
                                                Poll::Pending => {
                                                    tx_pending = true;
                                                }
                                            }
                                        }
                                        continue;
                                    }
                                    Err(Error::Limit(_))
                                        if staged_payload > 0 || tr.has_committed_tail() =>
                                    {
                                        pending_chunk = Some(chunk);
                                        if staged_payload > 0 {
                                            if tr.commit_staged().is_ok() {
                                                self.bytes_sent =
                                                    self.bytes_sent.saturating_add(staged_payload);
                                                #[cfg(feature = "diagnostics")]
                                                crate::diagnostics::copy_in(staged_payload);
                                                staged_payload = 0;
                                                drop(tr.tx_mut().seal_committed_tail());
                                            }
                                        } else {
                                            drop(tr.tx_mut().seal_committed_tail());
                                        }
                                    }
                                    Err(err) => {
                                        if staged_payload > 0 {
                                            match tr.commit_staged() {
                                                Ok(_) => {
                                                    self.bytes_sent = self
                                                        .bytes_sent
                                                        .saturating_add(staged_payload);
                                                    #[cfg(feature = "diagnostics")]
                                                    crate::diagnostics::copy_in(staged_payload);
                                                    staged_payload = 0;
                                                    return Poll::Ready(Err(err));
                                                }
                                                Err(Error::Busy) => {
                                                    deferred_error = Some(err);
                                                }
                                                Err(commit_err) => {
                                                    tr.discard_staged();
                                                    return Poll::Ready(Err(commit_err));
                                                }
                                            }
                                        } else {
                                            tr.discard_staged();
                                            return Poll::Ready(Err(err));
                                        }
                                    }
                                }
                            }
                            Poll::Ready(Some(Err(err))) => {
                                let err = err.into();
                                if staged_payload > 0 {
                                    match tr.commit_staged() {
                                        Ok(_) => {
                                            self.bytes_sent =
                                                self.bytes_sent.saturating_add(staged_payload);
                                            #[cfg(feature = "diagnostics")]
                                            crate::diagnostics::copy_in(staged_payload);
                                            staged_payload = 0;
                                            return Poll::Ready(Err(err));
                                        }
                                        Err(Error::Busy) => {
                                            deferred_error = Some(err);
                                        }
                                        Err(commit_err) => {
                                            tr.discard_staged();
                                            return Poll::Ready(Err(commit_err));
                                        }
                                    }
                                } else {
                                    return Poll::Ready(Err(err));
                                }
                            }
                            Poll::Ready(None) => {
                                stream_eof = true;
                            }
                            Poll::Pending => {
                                stream_pending = true;
                            }
                        }
                    }

                    // 3. 上游暂歇、已到 EOF、存在延迟错误或额度用尽前，将已暂存字节提交进发送环以立即刷出。
                    if staged_payload > 0
                        && (stream_pending
                            || stream_eof
                            || pending_chunk.is_some()
                            || deferred_error.is_some()
                            || quantum.is_exhausted())
                    {
                        match tr.commit_staged() {
                            Ok(_) => {
                                self.bytes_sent = self.bytes_sent.saturating_add(staged_payload);
                                #[cfg(feature = "diagnostics")]
                                crate::diagnostics::copy_in(staged_payload);
                                staged_payload = 0;
                                if let Some(err) = deferred_error.take() {
                                    return Poll::Ready(Err(err));
                                }
                            }
                            Err(Error::Busy) => {}
                            Err(err) => {
                                tr.discard_staged();
                                return Poll::Ready(Err(err));
                            }
                        }
                    }

                    // 4. 全双工推进发送环写出。
                    if !tx_pending && tr.has_unsent() {
                        match tr.poll_copy_in_flush(cx, &mut self.read_pending) {
                            Poll::Ready(Ok(CopyFlush::Frame)) => {
                                return Poll::Ready(Ok(DuplexStep::Frame));
                            }
                            Poll::Ready(Ok(CopyFlush::Sent)) => {
                                // 发送完成腾出槽位：若有待编码块、延迟错误或未提交尾部则立即续跑。
                                if pending_chunk.is_some()
                                    || deferred_error.is_some()
                                    || (staged_payload > 0
                                        && (stream_eof || stream_pending || quantum.is_exhausted()))
                                {
                                    continue;
                                }
                            }
                            Poll::Ready(Err(err)) => {
                                self.core.mark_broken();
                                tr.break_connection();
                                self.core.exclusive_exchange = false;
                                self.finished = true;
                                return Poll::Ready(Err(err));
                            }
                            Poll::Pending => {
                                tx_pending = true;
                            }
                        }
                    }

                    if stream_eof && staged_payload == 0 && !tr.has_unsent() {
                        return Poll::Ready(Ok(DuplexStep::Done));
                    }

                    // 仍有待处理挂起块且发送环已有空位，继续在本次 poll 内消化。
                    if pending_chunk.is_some()
                        && staged_payload == 0
                        && (!tr.has_committed_tail() || tr.has_ready_slot())
                        && !quantum.is_exhausted()
                    {
                        continue;
                    }

                    if quantum.is_exhausted() && !stream_pending && !tx_pending {
                        return Poll::Ready(Ok(DuplexStep::Yield));
                    }

                    // 上游也可能长期等待。此时同时登记服务端输入，正常约束错误无需等下一块或 EOF。
                    if stream_pending && !tx_pending && !tr.has_unsent() {
                        match tr.poll_next_frame_inner(cx) {
                            Poll::Ready(Err(err)) => {
                                self.core.mark_broken();
                                tr.break_connection();
                                self.core.exclusive_exchange = false;
                                self.finished = true;
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(())) => {
                                self.read_pending = false;
                                return Poll::Ready(Ok(DuplexStep::Frame));
                            }
                            Poll::Pending => {
                                self.read_pending = true;
                            }
                        }
                    }

                    need_owner_check = true;
                    return Poll::Pending;
                }
            })
            .await?;

            match step {
                DuplexStep::Done => return Ok(total),
                DuplexStep::Frame => {
                    match self.try_consume_upload_frame()? {
                        UploadFrameStep::Consumed(bytes) => quantum.spend_bytes(bytes),
                        UploadFrameStep::NonFatalError(error) => {
                            return Err(self.recover_upload_error(error).await);
                        }
                    }
                    if quantum.is_exhausted()
                        && let Err(err) =
                            yield_on_transport(&mut quantum, self.transport, self.core).await
                    {
                        self.core.exclusive_exchange = false;
                        self.finished = true;
                        return Err(err);
                    }
                }
                DuplexStep::Yield => {
                    if let Err(err) =
                        yield_on_transport(&mut quantum, self.transport, self.core).await
                    {
                        self.core.exclusive_exchange = false;
                        self.finished = true;
                        return Err(err);
                    }
                    need_owner_check = false;
                }
            }
        }
    }

    /// 发送任意长度末尾载荷并将末帧 `CopyData` 与 `CopyDone` 合并提交后等待服务端确认，免去尾包单独系统调用。
    pub async fn send_and_finish(mut self, payload: &[u8]) -> Result<CopyCompletion, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.finished = true;
            self.core.exclusive_exchange = false;
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        if payload.is_empty() {
            return self.finish().await;
        }
        let max_req = self.transport.as_transport().max_request_len();
        let limit = self.limits.max_packet_bytes.min(max_req);
        let max_chunk_payload = limit
            .checked_sub(5)
            .filter(|&n| n > 0)
            .ok_or_else(|| Error::Limit("COPY IN max_packet_bytes is too small"))?;
        let done_wire = if self.extended_protocol {
            10_usize
        } else {
            5_usize
        };
        let trailer: &[u8] = if self.extended_protocol {
            b"c\0\0\0\x04S\0\0\0\x04"
        } else {
            b"c\0\0\0\x04"
        };
        match self.try_direct_vectored_split_payload(
            payload,
            max_chunk_payload,
            trailer,
            limit,
            max_req,
        )? {
            DirectCopySend::SentAll | DirectCopySend::PartialStaged => {
                return self.await_copy_done_response().await;
            }
            DirectCopySend::NotAttempted => {}
        }
        let mut quantum = ExecutionQuantum::new(self.scheduling);
        let mut cursor = payload;
        while !cursor.is_empty() {
            if quantum.is_exhausted() {
                yield_on_transport(&mut quantum, self.transport, self.core).await?;
            }
            let mut suspended = self.ensure_clean_tail_for_encode().await?;
            let (window_payload, window_wire, consumed, appended_done) = {
                let tr = self.transport.as_transport_mut();
                tr.discard_staged();
                let (stage, read_offset) = tr.stage_with_read_offset();
                let avail_wire = max_req.saturating_sub(stage.len().saturating_sub(read_offset));
                let (win_payload, win_wire, take_bytes) =
                    plan_copy_data_window(cursor, max_chunk_payload, avail_wire)?;
                let is_last = take_bytes == cursor.len();
                let with_done = is_last && win_wire.saturating_add(done_wire) <= avail_wire;
                let reserve_wire = if with_done {
                    win_wire.saturating_add(done_wire)
                } else {
                    win_wire
                };
                let stage_max = read_offset.saturating_add(max_req);
                let slice = cursor.get(..take_bytes).unwrap_or_default();
                let enc_res = encode_chunked_copy_data(
                    stage,
                    slice,
                    max_chunk_payload,
                    reserve_wire,
                    stage_max,
                )
                .and_then(|()| {
                    if with_done {
                        encode_copy_done(stage, stage_max)?;
                        if self.extended_protocol {
                            encode_sync(stage, stage_max)?;
                        }
                    }
                    Ok(())
                });
                if let Err(err) = enc_res {
                    tr.discard_staged();
                    return Err(err);
                }
                (win_payload, reserve_wire, take_bytes, with_done)
            };
            cursor = cursor.get(consumed..).unwrap_or_default();
            suspended |= self.commit_staged().await?;
            self.bytes_sent = self.bytes_sent.saturating_add(window_payload);
            #[cfg(feature = "diagnostics")]
            crate::diagnostics::copy_in(window_payload);
            if appended_done {
                return self.await_copy_done_response().await;
            }
            if !cursor.is_empty()
                && self
                    .transport
                    .as_transport_mut()
                    .tx_mut()
                    .seal_committed_tail()
                    .is_err()
            {
                suspended |= self.flush_upload().await?;
            }
            if suspended {
                quantum.refill_if(true);
            } else {
                quantum.spend_bytes(window_wire);
            }
        }
        self.finish().await
    }

    /// 发送 `CopyDone` 并等待服务端确认 `CommandComplete` 与 `ReadyForQuery`。
    pub async fn finish(mut self) -> Result<CopyCompletion, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.finished = true;
            self.core.exclusive_exchange = false;
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        let max_req = self.transport.as_transport().max_request_len();
        let _ = self.ensure_clean_tail_for_encode().await?;
        {
            let tr = self.transport.as_transport_mut();
            tr.discard_staged();
            let enc_res = {
                let (stage, read_offset) = tr.stage_with_read_offset();
                let stage_max = read_offset.saturating_add(max_req);
                encode_copy_done(stage, stage_max).and_then(|()| {
                    if self.extended_protocol {
                        encode_sync(stage, stage_max)
                    } else {
                        Ok(())
                    }
                })
            };
            if let Err(err) = enc_res {
                tr.discard_staged();
                return Err(err);
            }
        }
        let _ = self.commit_staged().await?;
        self.await_copy_done_response().await
    }

    async fn await_copy_done_response(mut self) -> Result<CopyCompletion, Error> {
        self.transport.as_transport_mut().clear_optimistic_recv();
        let mut quantum = ExecutionQuantum::new(self.scheduling);
        self.core.expect_copy_response(CopyResponse::Command);
        let mut copy_rows = None;
        let mut db_error: Option<DatabaseError> = None;

        while self.core.remaining_boundaries > 0 {
            if quantum.is_exhausted() {
                yield_on_transport(&mut quantum, self.transport, self.core).await?;
            }
            let suspended = self
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| self.core.mark_broken())?;
            quantum.refill_if(suspended);
            let init_coop_bytes = quantum.remaining_bytes();
            if self.core.remaining_boundaries == 1
                && self.core.is_expecting_copy_command()
                && copy_rows.is_none()
                && db_error.is_none()
                && self.controls < self.query_limits.max_control_messages
            {
                let mut fused_done = false;
                let fast_res = self.transport.as_transport_mut().drain_unread_prefix(
                    |unread, max_frame_len| {
                        let Some((c_payload, status, consumed)) =
                            match_fused_simple_cmd_ready(unread, max_frame_len.saturating_sub(5))
                        else {
                            return (0, false);
                        };
                        if consumed > init_coop_bytes {
                            return (0, false);
                        }
                        let Ok(cc) = parse_command_complete(c_payload) else {
                            return (0, false);
                        };
                        let CommandTag::Copy(rows) = cc.tag else {
                            return (0, false);
                        };
                        copy_rows = Some(rows);
                        self.controls += 1;
                        self.core.finish_fused_copy_ready(status);
                        #[cfg(feature = "diagnostics")]
                        crate::diagnostics::frames(2);
                        fused_done = true;
                        (consumed, true)
                    },
                );
                if let Err(err) = fast_res {
                    self.core.mark_broken();
                    self.core.exclusive_exchange = false;
                    self.finished = true;
                    return Err(err);
                }
                if fused_done {
                    break;
                }
            }
            while self.core.remaining_boundaries > 0 && !quantum.is_exhausted() {
                let tr = self.transport.as_transport_mut();
                let had_db_error = db_error.is_some();
                let tag;
                let frame_len = {
                    let Some(frame) = tr.try_current_frame()? else {
                        break;
                    };
                    tag = frame.tag;
                    let frame_len = frame.payload.len().saturating_add(5);
                    let msg = match parse_backend(frame) {
                        Ok(m) => m,
                        Err(err) => {
                            self.core.mark_broken();
                            self.core.exclusive_exchange = false;
                            self.finished = true;
                            tr.break_connection();
                            return Err(Error::protocol(err));
                        }
                    };
                    let handled_async = match self.core.handle_async_message(&msg) {
                        Ok(handled) => handled,
                        Err(err) => {
                            if self.core.broken {
                                self.core.exclusive_exchange = false;
                                self.finished = true;
                                tr.break_connection();
                            } else if self.core.discard_only {
                                self.core.exclusive_exchange = false;
                                self.finished = true;
                            }
                            return Err(err);
                        }
                    };
                    if !handled_async {
                        match self.core.observe_copy_message(&msg) {
                            Ok(Some(rows)) => copy_rows = Some(rows),
                            Ok(None) => {}
                            Err(err) => {
                                self.core.mark_broken();
                                self.core.exclusive_exchange = false;
                                self.finished = true;
                                tr.break_connection();
                                return Err(Error::protocol(err));
                            }
                        }
                        match msg {
                            BackendMessage::CommandComplete(_) => {}
                            BackendMessage::ErrorResponse(err) => {
                                let dbe = DatabaseError::from_response(err);
                                if dbe.is_fatal() {
                                    self.core.mark_broken();
                                    self.core.exclusive_exchange = false;
                                    self.finished = true;
                                    tr.break_connection();
                                    return Err(Error::Database(dbe));
                                }
                                let _ = db_error.get_or_insert(dbe);
                            }
                            BackendMessage::ReadyForQuery(status) => {
                                self.core.observe_ready(status);
                                self.core.remaining_boundaries =
                                    self.core.remaining_boundaries.saturating_sub(1);
                            }
                            _ => {
                                self.core.mark_broken();
                                self.core.exclusive_exchange = false;
                                self.finished = true;
                                tr.break_connection();
                                return Err(Error::protocol(ProtocolError::InvalidField(
                                    "unexpected message during COPY IN finish",
                                )));
                            }
                        }
                    }
                    frame_len
                };
                self.transport.as_transport_mut().consume_frame()?;
                quantum.spend_bytes(frame_len);
                if let Err(err) = self.core.charge_control_limit(
                    self.query_limits.max_control_messages,
                    &mut self.controls,
                    tag,
                    had_db_error,
                ) {
                    self.core.exclusive_exchange = false;
                    self.finished = true;
                    return Err(err);
                }
            }
        }

        // 服务端提前拒绝 COPY（如数据约束违例）时，发送环或底层套接字中可能仍残留未发完的 CopyData/CopyDone；
        // 对称于 drain_responses，在释放独占态前显式刷空发送侧，确保非致命错误后连接回到干净 ProtocolIdle。
        if self.transport.as_transport().has_unsent()
            && let Err(cleanup) = self
                .transport
                .as_transport_mut()
                .flush_sends_after_owner_check()
                .await
        {
            self.core.exclusive_exchange = false;
            self.finished = true;
            self.core.mark_discard_only();
            return Err(match db_error {
                Some(dbe) => management_cleanup(Error::Database(dbe), cleanup),
                None => cleanup,
            });
        }

        self.core.exclusive_exchange = false;
        self.finished = true;
        if let Some(dbe) = db_error {
            return Err(Error::Database(dbe));
        }
        let Some(rows) = copy_rows else {
            self.core.mark_broken();
            self.transport.as_transport_mut().break_connection();
            return Err(Error::protocol(ProtocolError::InvalidField(
                "missing COPY command completion",
            )));
        };
        Ok(CopyCompletion {
            rows,
            bytes: self.bytes_sent,
        })
    }

    /// 显式中止 `COPY IN`（发送 `CopyFail` 并排空服务端的错误响应，使连接回归可用）。
    pub async fn abort(mut self, reason: &str) -> Result<(), Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.finished = true;
            self.core.exclusive_exchange = false;
            return Err(Error::Broken);
        }
        if self.finished {
            return Err(Error::InvalidInput("COPY IN stream is already finished"));
        }
        let max_req = self.transport.as_transport().max_request_len();
        let _ = self.ensure_clean_tail_for_encode().await?;
        {
            let tr = self.transport.as_transport_mut();
            tr.discard_staged();
            let enc_res = {
                let (stage, read_offset) = tr.stage_with_read_offset();
                let stage_max = read_offset.saturating_add(max_req);
                encode_copy_fail(stage, reason, stage_max).and_then(|()| {
                    if self.extended_protocol {
                        encode_sync(stage, stage_max)
                    } else {
                        Ok(())
                    }
                })
            };
            if let Err(err) = enc_res {
                tr.discard_staged();
                return Err(err);
            }
        }
        let _ = self.commit_staged().await?;
        self.transport.as_transport_mut().clear_optimistic_recv();
        self.core.expect_copy_response(CopyResponse::Abort);
        let mut quantum = ExecutionQuantum::new(self.scheduling);
        // CopyFail 正常返回 ErrorResponse(57014) 作为中止确认帧，计入本次 COPY 的控制预算。
        let management = ManagementDrain {
            limit: self.query_limits.max_control_messages,
            spent: self.controls,
            seen_nonfatal_error: true,
        };
        drain_management_to_ready(
            self.transport,
            self.core,
            self.query_limits,
            &mut quantum,
            None,
            management,
        )
        .await?;
        self.core.exclusive_exchange = false;
        self.finished = true;
        Ok(())
    }
}

impl<T: WireTransport> Drop for CopyIn<'_, T> {
    fn drop(&mut self) {
        if !self.finished {
            // 未完结被丢弃时同步复位 exclusive_exchange 并标记 DiscardOnly，保持复用状态机一致。
            self.core.exclusive_exchange = false;
            self.core.mark_discard_only();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyOutPhase {
    Active,
    /// `OnError::RecoverExplicitly` 遇到本地限额/回调错误后挂起：可调用 [`Self::finish`]，或丢弃后通过 [`Connection::recover_to_ready`] 排空。
    RecoverableHalted,
    Finished,
}

/// 活跃的 `COPY ... TO STDOUT` 读取句柄。
#[derive(Debug)]
pub struct CopyOut<'c, T: WireTransport> {
    transport: &'c mut T,
    core: &'c mut ProtocolCore,
    info: CopyInfo,
    limits: CopyOutLimits,
    // 保留尚可排空的数据预算。取消等待后 finish 可从原额度继续。
    recovery_limits: QueryLimits,
    quantum: ExecutionQuantum,
    on_error: OnError,
    pending_frame_to_consume: bool,
    bytes_received: usize,
    controls: usize,
    copy_rows: Option<u64>,
    db_error: Option<DatabaseError>,
    phase: CopyOutPhase,
}

/// 发送与接收均以完整 `CopyData` 帧核对单包预算，总量只累计载荷。
fn copy_out_bytes(
    limits: CopyOutLimits,
    current: usize,
    payload_len: usize,
) -> Result<usize, Error> {
    if payload_len
        .checked_add(5)
        .is_none_or(|frame| frame > limits.max_packet_bytes)
    {
        return Err(Error::Limit("COPY OUT exceeded max_packet_bytes"));
    }
    current
        .checked_add(payload_len)
        .filter(|&total| total <= limits.max_total_bytes)
        .ok_or_else(|| Error::Limit("COPY OUT exceeded max_total_bytes"))
}

#[cold]
#[inline(never)]
const fn copy_out_limit_error(max_payload: usize, payload_len: usize) -> Error {
    if payload_len > max_payload {
        Error::Limit("COPY OUT exceeded max_packet_bytes")
    } else {
        Error::Limit("COPY OUT exceeded max_total_bytes")
    }
}

impl<'c, T: WireTransport> CopyOut<'c, T> {
    pub(crate) async fn start<const PREVALIDATED: bool>(
        transport: &'c mut T,
        core: &'c mut ProtocolCore,
        registry: &mut StatementRegistry,
        sql: &str,
        limits: CopyOutLimits,
        options: QueryOptions,
    ) -> Result<Self, Error> {
        transport.as_transport().check_owner()?;
        let tr = transport.as_transport();
        if core.broken || core.discard_only || tr.is_broken() {
            return Err(Error::Broken);
        }
        if core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        limits.validate()?;
        if !PREVALIDATED {
            options.validate()?;
        }

        let mut quantum = ExecutionQuantum::new(options.scheduling);
        let (info, controls) =
            start_copy_handshake(transport, core, registry, sql, false, options, &mut quantum)
                .await?;
        transport.as_transport_mut().promote_rx_window();
        core.exclusive_exchange = true;
        core.expect_copy_response(CopyResponse::Data);
        Ok(Self {
            transport,
            core,
            info,
            limits,
            recovery_limits: options.limits,
            quantum,
            on_error: options.on_error,
            pending_frame_to_consume: false,
            bytes_received: 0,
            controls,
            copy_rows: None,
            db_error: None,
            phase: CopyOutPhase::Active,
        })
    }

    pub(crate) async fn start_prepared<const PREVALIDATED: bool>(
        transport: &'c mut T,
        core: &'c mut ProtocolCore,
        registry: &mut StatementRegistry,
        stmt: &PreparedStatement,
        limits: CopyOutLimits,
        options: QueryOptions,
    ) -> Result<Self, Error> {
        transport.as_transport().check_owner()?;
        let tr = transport.as_transport();
        if core.broken || core.discard_only || tr.is_broken() {
            return Err(Error::Broken);
        }
        if core.has_pending_exchange() {
            return Err(Error::Busy);
        }
        limits.validate()?;
        if !PREVALIDATED {
            options.validate()?;
        }

        let mut quantum = ExecutionQuantum::new(options.scheduling);
        let (info, controls) = start_prepared_copy_handshake(
            transport,
            core,
            registry,
            stmt,
            false,
            options,
            &mut quantum,
        )
        .await?;
        transport.as_transport_mut().promote_rx_window();
        core.exclusive_exchange = true;
        core.expect_copy_response(CopyResponse::Data);
        Ok(Self {
            transport,
            core,
            info,
            limits,
            recovery_limits: options.limits,
            quantum,
            on_error: options.on_error,
            pending_frame_to_consume: false,
            bytes_received: 0,
            controls,
            copy_rows: None,
            db_error: None,
            phase: CopyOutPhase::Active,
        })
    }

    /// 服务端返回的 COPY 格式信息。
    #[must_use]
    #[inline]
    pub fn info(&self) -> &CopyInfo {
        &self.info
    }

    /// 返回当前 `COPY OUT` 流是否已结束。
    #[must_use]
    #[inline]
    pub const fn is_finished(&self) -> bool {
        matches!(self.phase, CopyOutPhase::Finished)
    }

    /// 按 `self.on_error` 处置 `COPY OUT` 本地错误（限额溢出或回调错误），保持连接复用语义对称。
    #[cold]
    async fn handle_local_error(&mut self, primary: Error) -> Error {
        self.core.exclusive_exchange = false;
        if self.core.remaining_boundaries == 0 {
            self.phase = CopyOutPhase::Finished;
            if !self.transport.as_transport().has_unsent() {
                return primary;
            }
            return Box::pin(flush_trailing_sends_with_error(
                self.transport,
                self.core,
                primary,
            ))
            .await;
        }
        // 活动命令已停止交付，后续控制帧按独立的排空限额累计。
        self.controls = 0;
        match self.on_error {
            OnError::RecoverExplicitly => {
                // 保持 remaining_boundaries > 0 且不置 Finished，既防止后续 next_chunk 误报 EOF，
                // 又允许丢弃后由连接 recover_to_ready() 或显式调用 finish() 排空至 ReadyForQuery。
                self.core.record_recovery_limits(self.recovery_limits);
                self.phase = CopyOutPhase::RecoverableHalted;
                primary
            }
            OnError::Discard => {
                self.phase = CopyOutPhase::Finished;
                self.core.mark_discard_only();
                primary
            }
            OnError::DrainToReady => Box::pin(self.drain_local_error_to_ready(primary)).await,
        }
    }

    #[cold]
    async fn drain_local_error_to_ready(&mut self, primary: Error) -> Error {
        // 排空期间取消 next_chunk 后，finish 继续等待当前 COPY 的 ReadyForQuery。
        self.phase = CopyOutPhase::RecoverableHalted;
        let err = match self.drain_after_error().await {
            Ok(()) => primary,
            Err(cleanup) => {
                self.phase = CopyOutPhase::Finished;
                self.core.mark_discard_only();
                Error::Cleanup {
                    primary: Box::new(primary),
                    cleanup: Box::new(cleanup),
                }
            }
        };
        flush_trailing_sends_with_error(self.transport, self.core, err).await
    }

    /// 处理当前缓冲头部的一条非 `CopyData` 控制帧并推进协议状态，绝不误吞后续 `CopyData`。
    fn consume_control_frame(&mut self) -> Result<(u8, bool), Error> {
        let was_active = self.phase == CopyOutPhase::Active;
        let had_db_error = self.db_error.is_some();
        let (frame_len, tag) = {
            let frame = match self.transport.as_transport_mut().try_current_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => return Err(Error::InvalidInput("missing control frame in COPY OUT")),
                Err(err) => {
                    self.core.mark_broken();
                    self.core.exclusive_exchange = false;
                    self.phase = CopyOutPhase::Finished;
                    return Err(err);
                }
            };
            let frame_len = frame.payload.len().saturating_add(5);
            let msg = match parse_backend(frame) {
                Ok(m) => m,
                Err(err) => {
                    self.core.mark_broken();
                    self.core.exclusive_exchange = false;
                    self.phase = CopyOutPhase::Finished;
                    self.transport.as_transport_mut().break_connection();
                    return Err(Error::protocol(err));
                }
            };
            let handled_async = match self.core.handle_async_message(&msg) {
                Ok(handled) => handled,
                Err(err) => {
                    if self.core.broken {
                        self.core.exclusive_exchange = false;
                        self.phase = CopyOutPhase::Finished;
                        self.transport.as_transport_mut().break_connection();
                    } else if self.core.discard_only {
                        self.core.exclusive_exchange = false;
                        self.phase = CopyOutPhase::Finished;
                    }
                    return Err(err);
                }
            };
            if !handled_async {
                match self.core.observe_copy_message(&msg) {
                    Ok(Some(rows)) => self.copy_rows = Some(rows),
                    Ok(None) => {}
                    Err(err) => {
                        self.core.mark_broken();
                        self.core.exclusive_exchange = false;
                        self.phase = CopyOutPhase::Finished;
                        self.transport.as_transport_mut().break_connection();
                        return Err(Error::protocol(err));
                    }
                }
                match msg {
                    BackendMessage::CopyDone | BackendMessage::CommandComplete(_) => {}
                    BackendMessage::ErrorResponse(err) => {
                        let dbe = DatabaseError::from_response(err);
                        if dbe.is_fatal() {
                            self.core.mark_broken();
                            self.core.exclusive_exchange = false;
                            self.phase = CopyOutPhase::Finished;
                            self.transport.as_transport_mut().break_connection();
                            return Err(Error::Database(dbe));
                        }
                        let _ = self.db_error.get_or_insert(dbe);
                    }
                    BackendMessage::ReadyForQuery(status) => {
                        self.core.observe_ready(status);
                        self.core.remaining_boundaries =
                            self.core.remaining_boundaries.saturating_sub(1);
                    }
                    _ => {
                        self.core.mark_broken();
                        self.core.exclusive_exchange = false;
                        self.phase = CopyOutPhase::Finished;
                        self.transport.as_transport_mut().break_connection();
                        return Err(Error::protocol(ProtocolError::InvalidField(
                            "unexpected message during COPY OUT",
                        )));
                    }
                }
            }
            (frame_len, frame.tag)
        };
        if let Err(err) = self.transport.as_transport_mut().consume_frame() {
            self.core.mark_broken();
            self.core.exclusive_exchange = false;
            self.phase = CopyOutPhase::Finished;
            return Err(err);
        }
        self.quantum.spend_bytes(frame_len);
        if self.core.remaining_boundaries == 0 {
            self.core.exclusive_exchange = false;
            self.core.clear_recovery_limits();
            self.phase = CopyOutPhase::Finished;
        }
        if was_active
            && let Err(err) = self.core.charge_control_limit(
                self.recovery_limits.max_control_messages,
                &mut self.controls,
                tag,
                had_db_error,
            )
        {
            self.core.exclusive_exchange = false;
            self.phase = CopyOutPhase::Finished;
            return Err(err);
        }
        Ok((tag, had_db_error))
    }

    /// 零拷贝借用下一条 `CopyData` 载荷切片；流结束返回 `Ok(None)`。
    pub async fn next_chunk(&mut self) -> Result<Option<&[u8]>, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.core.exclusive_exchange = false;
            self.phase = CopyOutPhase::Finished;
            return Err(Error::Broken);
        }
        match self.phase {
            CopyOutPhase::Finished => return Ok(None),
            CopyOutPhase::RecoverableHalted => return Err(Error::Busy),
            CopyOutPhase::Active => {}
        }
        if self.pending_frame_to_consume {
            self.pending_frame_to_consume = false;
            if let Err(err) = self.transport.as_transport_mut().consume_frame() {
                self.core.mark_broken();
                self.core.exclusive_exchange = false;
                self.phase = CopyOutPhase::Finished;
                return Err(err);
            }
        }

        while self.core.remaining_boundaries > 0 {
            if self.quantum.is_exhausted()
                && let Err(err) =
                    yield_on_transport(&mut self.quantum, self.transport, self.core).await
            {
                self.core.exclusive_exchange = false;
                self.phase = CopyOutPhase::Finished;
                return Err(err);
            }

            enum ChunkCheck {
                NeedMore,
                Data(usize),
                Control,
            }

            let check = match self.transport.as_transport_mut().try_current_frame() {
                Ok(None) => ChunkCheck::NeedMore,
                Ok(Some(frame)) if frame.tag == b'd' => ChunkCheck::Data(frame.payload.len()),
                Ok(Some(_)) => ChunkCheck::Control,
                Err(err) => {
                    self.core.mark_broken();
                    self.core.exclusive_exchange = false;
                    self.phase = CopyOutPhase::Finished;
                    return Err(err);
                }
            };

            match check {
                ChunkCheck::NeedMore => {
                    let suspended = match self
                        .transport
                        .as_transport_mut()
                        .next_frame_after_owner_check()
                        .await
                    {
                        Ok(s) => s,
                        Err(err) => {
                            self.core.mark_broken();
                            self.core.exclusive_exchange = false;
                            self.phase = CopyOutPhase::Finished;
                            return Err(err);
                        }
                    };
                    self.quantum.refill_if(suspended);
                }
                ChunkCheck::Data(payload_len) => {
                    if let Err(err) = self.core.check_copy_data() {
                        self.core.mark_broken();
                        self.transport.as_transport_mut().break_connection();
                        self.core.exclusive_exchange = false;
                        self.phase = CopyOutPhase::Finished;
                        return Err(Error::protocol(err));
                    }
                    let next_bytes =
                        match copy_out_bytes(self.limits, self.bytes_received, payload_len) {
                            Ok(total) => total,
                            Err(error) => {
                                if let Err(consume_err) =
                                    self.transport.as_transport_mut().consume_frame()
                                {
                                    self.core.mark_broken();
                                    self.core.exclusive_exchange = false;
                                    self.phase = CopyOutPhase::Finished;
                                    return Err(consume_err);
                                }
                                return Err(self.handle_local_error(error).await);
                            }
                        };
                    self.bytes_received = next_bytes;
                    self.pending_frame_to_consume = true;
                    self.quantum.spend_bytes(payload_len.saturating_add(5));
                    #[cfg(feature = "diagnostics")]
                    crate::diagnostics::copy_out_chunk(payload_len);
                    let payload = self
                        .transport
                        .as_transport()
                        .current_frame_payload_cached(0)
                        .ok_or_else(|| Error::InvalidInput("missing CopyData frame"))?;
                    return Ok(Some(payload));
                }
                ChunkCheck::Control => {
                    self.consume_control_frame()?;
                }
            }
        }

        self.core.exclusive_exchange = false;
        self.core.clear_recovery_limits();
        self.phase = CopyOutPhase::Finished;
        flush_trailing_sends(self.transport, self.core, self.db_error.clone()).await?;
        Ok(None)
    }

    /// 组装已结束 `COPY OUT` 的完成摘要并刷空可能挂起的控制写（如 TLS 1.3 `KeyUpdate` 回复）。
    async fn finish_completion(mut self) -> Result<CopyCompletion, Error> {
        self.core.exclusive_exchange = false;
        self.core.clear_recovery_limits();
        self.phase = CopyOutPhase::Finished;
        flush_trailing_sends(self.transport, self.core, self.db_error.take()).await?;
        let Some(rows) = self.copy_rows else {
            self.core.mark_broken();
            self.transport.as_transport_mut().break_connection();
            return Err(Error::protocol(ProtocolError::InvalidField(
                "missing COPY command completion",
            )));
        };
        Ok(CopyCompletion {
            rows,
            bytes: self.bytes_received,
        })
    }

    /// 带 `DropGuard` 展开保护与紧致内层排空循环的零拷贝回调消费，严格遵循 [`OnError`] 恢复策略。
    pub async fn for_each_chunk<F>(self, sink: F) -> Result<CopyCompletion, Error>
    where
        F: FnMut(&[u8]) -> Result<(), Error>,
    {
        self.read_remaining::<true, _>(sink).await
    }

    async fn read_remaining<const DELIVER: bool, F>(
        mut self,
        mut sink: F,
    ) -> Result<CopyCompletion, Error>
    where
        F: FnMut(&[u8]) -> Result<(), Error>,
    {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.core.exclusive_exchange = false;
            self.phase = CopyOutPhase::Finished;
            return Err(Error::Broken);
        }
        if self.phase == CopyOutPhase::RecoverableHalted {
            return Err(Error::Busy);
        }
        if self.pending_frame_to_consume {
            self.transport.as_transport_mut().consume_frame()?;
            self.pending_frame_to_consume = false;
        }
        let limits = self.limits;
        let delivered_before = self.bytes_received;
        while self.phase == CopyOutPhase::Active {
            if self.quantum.is_exhausted() {
                yield_on_transport(&mut self.quantum, self.transport, self.core).await?;
            }
            let suspended = self
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| self.core.mark_broken())?;
            self.quantum.refill_if(suspended);

            while self.phase == CopyOutPhase::Active && !self.quantum.is_exhausted() {
                let mut local_err: Option<Error> = None;
                let mut protocol_err: Option<Error> = None;
                let mut need_control = false;
                // 在排空循环外一次性完成状态校验并将字节上限与协作额度驻留至寄存器，
                // 把 24M+ 行/秒 `CopyData` 热循环的逐行开销压降至单次无符号比较与减法。
                let mut copy_data_err = self.core.check_copy_data().err();
                let max_payload = limits.max_packet_bytes.saturating_sub(5);
                let mut remaining_bytes =
                    limits.max_total_bytes.saturating_sub(self.bytes_received);
                let mut coop_bytes = self.quantum.remaining_bytes();
                let can_fuse_trailer = self.core.remaining_boundaries == 1
                    && self.db_error.is_none()
                    && self.controls.saturating_add(2) <= self.recovery_limits.max_control_messages;
                let drain_res = {
                    let core_guard =
                        std::mem::DropGuard::new(&mut *self.core, ProtocolCore::mark_broken);
                    let mut fast_stopped = false;
                    let mut fused_copy_done: Option<(u64, crate::wire::TransactionStatus)> = None;
                    if copy_data_err.is_none() {
                        let before_rem = remaining_bytes;
                        let fast_res = self.transport.as_transport_mut().drain_unread_prefix(
                            |unread, driver_max_frame| {
                                let eff_max_payload =
                                    max_payload.min(driver_max_frame.saturating_sub(5));
                                let mut cursor = unread;
                                let mut consumed = 0_usize;
                                #[cfg(feature = "diagnostics")]
                                let mut chunks = 0_usize;
                                #[cfg(feature = "diagnostics")]
                                let mut trailer_frames = 0_usize;
                                let mut stop_now = false;
                                while let Some((&[b'd', l0, l1, l2, l3], after_hdr)) =
                                    cursor.split_first_chunk::<5>()
                                {
                                    let body = u32::from_be_bytes([l0, l1, l2, l3]);
                                    let Some(payload_u32) = body.checked_sub(4) else {
                                        break;
                                    };
                                    let Ok(payload_len) = usize::try_from(payload_u32) else {
                                        break;
                                    };
                                    if payload_len > eff_max_payload
                                        || payload_len > remaining_bytes
                                    {
                                        break;
                                    }
                                    let Some((payload, rest)) =
                                        after_hdr.split_at_checked(payload_len)
                                    else {
                                        break;
                                    };
                                    let wire_len = payload_len + 5;
                                    if DELIVER && let Err(err) = sink(payload) {
                                        local_err = Some(err);
                                        consumed += wire_len;
                                        #[cfg(feature = "diagnostics")]
                                        {
                                            crate::diagnostics::frame();
                                        }
                                        stop_now = true;
                                        break;
                                    }
                                    remaining_bytes -= payload_len;
                                    consumed += wire_len;
                                    #[cfg(feature = "diagnostics")]
                                    {
                                        chunks += 1;
                                    }
                                    cursor = rest;
                                    if spend_buffered_frame(&mut coop_bytes, payload_len) {
                                        stop_now = true;
                                        break;
                                    }
                                }
                                if !stop_now
                                    && can_fuse_trailer
                                    && let Some(after_done) = cursor.strip_prefix(b"c\0\0\0\x04")
                                    && let Some((c_payload, status, cmd_ready_len)) =
                                        match_fused_simple_cmd_ready(
                                            after_done,
                                            driver_max_frame.saturating_sub(5),
                                        )
                                {
                                    let trailer_wire = 5 + cmd_ready_len;
                                    if trailer_wire <= coop_bytes
                                        && let Ok(cc) = parse_command_complete(c_payload)
                                        && let CommandTag::Copy(rows) = cc.tag
                                    {
                                        consumed += trailer_wire;
                                        if coop_bytes != usize::MAX {
                                            coop_bytes -= trailer_wire;
                                        }
                                        #[cfg(feature = "diagnostics")]
                                        {
                                            trailer_frames = 3;
                                        }
                                        fused_copy_done = Some((rows, status));
                                        stop_now = true;
                                    }
                                }
                                #[cfg(feature = "diagnostics")]
                                {
                                    let total_frames = chunks + trailer_frames;
                                    if total_frames > 0 {
                                        crate::diagnostics::frames(total_frames);
                                    }
                                    if chunks > 0 && DELIVER {
                                        crate::diagnostics::copy_out_chunks(
                                            chunks,
                                            before_rem.saturating_sub(remaining_bytes),
                                        );
                                    }
                                }
                                let _ = before_rem;
                                (consumed, stop_now)
                            },
                        );
                        match fast_res {
                            Ok(stopped) => fast_stopped = stopped,
                            Err(err) => {
                                let _ = std::mem::DropGuard::dismiss(core_guard);
                                self.bytes_received =
                                    limits.max_total_bytes.saturating_sub(remaining_bytes);
                                self.quantum.set_remaining_bytes(coop_bytes);
                                self.core.mark_broken();
                                self.core.exclusive_exchange = false;
                                self.phase = CopyOutPhase::Finished;
                                return Err(err);
                            }
                        }
                    }
                    let res = if fast_stopped {
                        Ok(())
                    } else {
                        self.transport
                            .as_transport_mut()
                            .drain_buffered_frames(|frame| {
                                if frame.tag != b'd' {
                                    need_control = true;
                                    return DrainAction::KeepAndStop;
                                }
                                if let Some(err) = copy_data_err.take() {
                                    protocol_err = Some(Error::protocol(err));
                                    return DrainAction::ConsumeAndStop;
                                }
                                let payload_len = frame.payload.len();
                                if payload_len > max_payload.min(remaining_bytes) {
                                    local_err =
                                        Some(copy_out_limit_error(max_payload, payload_len));
                                    return DrainAction::ConsumeAndStop;
                                }
                                if DELIVER && let Err(err) = sink(frame.payload) {
                                    local_err = Some(err);
                                    return DrainAction::ConsumeAndStop;
                                }
                                remaining_bytes -= payload_len;
                                #[cfg(feature = "diagnostics")]
                                if DELIVER {
                                    crate::diagnostics::copy_out_chunk(payload_len);
                                }
                                if spend_buffered_frame(&mut coop_bytes, payload_len) {
                                    DrainAction::ConsumeAndStop
                                } else {
                                    DrainAction::Continue
                                }
                            })
                    };
                    let _ = std::mem::DropGuard::dismiss(core_guard);
                    if let Some((rows, status)) = fused_copy_done {
                        self.controls += 2;
                        self.copy_rows = Some(rows);
                        self.core.finish_fused_copy_ready(status);
                        self.core.exclusive_exchange = false;
                        self.core.clear_recovery_limits();
                        self.phase = CopyOutPhase::Finished;
                    }
                    res
                };
                self.bytes_received = limits.max_total_bytes.saturating_sub(remaining_bytes);
                self.quantum.set_remaining_bytes(coop_bytes);
                if let Err(err) = drain_res {
                    self.core.mark_broken();
                    self.core.exclusive_exchange = false;
                    self.phase = CopyOutPhase::Finished;
                    return Err(err);
                }
                if let Some(err) = protocol_err {
                    self.core.mark_broken();
                    self.transport.as_transport_mut().break_connection();
                    self.core.exclusive_exchange = false;
                    self.phase = CopyOutPhase::Finished;
                    return Err(err);
                }
                if let Some(err) = local_err {
                    return Err(self.handle_local_error(err).await);
                }
                if need_control {
                    self.consume_control_frame()?;
                } else {
                    break;
                }
            }
        }
        if !DELIVER {
            self.bytes_received = delivered_before;
        }
        self.finish_completion().await
    }

    /// 将全部 `COPY OUT` 载荷收集至调用方提供的连续字节向量（先清空 `out`，保留已分配容量复用）。
    pub async fn collect_into(self, out: &mut Vec<u8>) -> Result<CopyCompletion, Error> {
        self.transport.as_transport().check_owner()?;
        out.clear();
        let res = self
            .for_each_chunk(|chunk| {
                out.try_reserve(chunk.len())?;
                out.extend_from_slice(chunk);
                Ok(())
            })
            .await;
        if res.is_err() {
            out.clear();
        }
        res
    }

    /// 收集全部 `COPY OUT` 载荷至单个连续字节向量。
    pub async fn collect(self) -> Result<(Vec<u8>, CopyCompletion), Error> {
        let mut out = Vec::new();
        let completion = self.collect_into(&mut out).await?;
        Ok((out, completion))
    }

    /// 显式完结 `COPY OUT` 并返回 [`CopyCompletion`]。
    /// 活跃时仍按本次的单包和总载荷上限检查剩余数据，完成摘要的字节数仅计已交付给调用方的部分。
    /// 此前已报告本地错误时，按本次下载的排空预算继续。每个数据帧计一行，超过恢复限额的连接只能丢弃。
    pub async fn finish(mut self) -> Result<CopyCompletion, Error> {
        self.transport.as_transport().check_owner()?;
        if self.core.broken || self.core.discard_only || self.transport.as_transport().is_broken() {
            self.core.exclusive_exchange = false;
            self.phase = CopyOutPhase::Finished;
            return Err(Error::Broken);
        }
        if self.phase == CopyOutPhase::Active {
            return self.read_remaining::<false, _>(|_| Ok(())).await;
        }
        if self.pending_frame_to_consume {
            self.transport.as_transport_mut().consume_frame()?;
            self.pending_frame_to_consume = false;
        }
        if self.phase == CopyOutPhase::RecoverableHalted {
            self.drain_after_error().await?;
        }
        self.finish_completion().await
    }

    async fn drain_after_error(&mut self) -> Result<(), Error> {
        while self.core.remaining_boundaries > 0 {
            if self.quantum.is_exhausted() {
                yield_on_transport(&mut self.quantum, self.transport, self.core).await?;
            }
            let suspended = self
                .transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| self.core.mark_broken())?;
            self.quantum.refill_if(suspended);
            while self.core.remaining_boundaries > 0 && !self.quantum.is_exhausted() {
                let mut protocol_err: Option<Error> = None;
                let mut limit_err: Option<&'static str> = None;
                let mut need_control = false;
                let mut coop_bytes = self.quantum.remaining_bytes();
                let drain_res = self
                    .transport
                    .as_transport_mut()
                    .drain_buffered_frames(|frame| {
                        if frame.tag != b'd' {
                            need_control = true;
                            return DrainAction::KeepAndStop;
                        }
                        if let Err(err) = self.core.check_copy_data() {
                            protocol_err = Some(Error::protocol(err));
                            return DrainAction::ConsumeAndStop;
                        }
                        let payload_len = frame.payload.len();
                        let quantum_exhausted = spend_buffered_frame(&mut coop_bytes, payload_len);
                        if self.recovery_limits.max_rows == 0 {
                            limit_err = Some("recovery exceeded max_rows");
                            return DrainAction::ConsumeAndStop;
                        }
                        if payload_len > self.recovery_limits.max_row_bytes {
                            limit_err = Some("recovery exceeded max_row_bytes");
                            return DrainAction::ConsumeAndStop;
                        }
                        self.recovery_limits.max_rows -= 1;
                        self.recovery_limits.max_row_bytes -= payload_len;
                        if quantum_exhausted {
                            DrainAction::ConsumeAndStop
                        } else {
                            DrainAction::Continue
                        }
                    });
                self.quantum.set_remaining_bytes(coop_bytes);
                if let Err(err) = drain_res {
                    self.core.mark_broken();
                    self.core.exclusive_exchange = false;
                    self.phase = CopyOutPhase::Finished;
                    return Err(err);
                }
                if let Some(err) = protocol_err {
                    self.core.mark_broken();
                    self.transport.as_transport_mut().break_connection();
                    self.core.exclusive_exchange = false;
                    self.phase = CopyOutPhase::Finished;
                    return Err(err);
                }
                if let Some(msg) = limit_err {
                    self.core.mark_discard_only();
                    return Err(Error::Limit(msg));
                }
                if need_control {
                    let (tag, had_db_error) = self.consume_control_frame()?;
                    if !(tag == b'E' && !had_db_error)
                        && let Some(err) =
                            self.recovery_limits.count_control(&mut self.controls, tag)
                    {
                        self.core.mark_discard_only();
                        return Err(err);
                    }
                } else {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl<T: WireTransport> Drop for CopyOut<'_, T> {
    fn drop(&mut self) {
        if self.pending_frame_to_consume {
            drop(self.transport.as_transport_mut().consume_frame());
            self.pending_frame_to_consume = false;
        }
        if self.phase != CopyOutPhase::Finished {
            self.core.exclusive_exchange = false;
            if !self.core.broken && !self.core.discard_only {
                if self.on_error == OnError::Discard {
                    self.core.mark_discard_only();
                } else if self.core.remaining_boundaries > 0 {
                    let mut drain_limits = self.recovery_limits;
                    if self.phase == CopyOutPhase::Active {
                        let rem_bytes = self
                            .limits
                            .max_total_bytes
                            .saturating_sub(self.bytes_received);
                        drain_limits.max_row_bytes = drain_limits.max_row_bytes.max(rem_bytes);
                        drain_limits.max_rows = drain_limits.max_rows.max(rem_bytes);
                    }
                    self.core.record_recovery_limits(drain_limits);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::{ReuseState, ServerInfo},
        config::{SendPolicy, WireLimits},
        transport::{ByteDriver, Transport, rx_buffer::RxBuffer, tx_ring::TxRing},
        wire::TransactionStatus,
    };
    use std::task::Context;
    /// 模拟对端先发送带外消息，再恢复读取上传分片。用协议事件控制调度，无需依赖套接字缓冲大小。
    #[derive(Debug)]
    struct CopyUploadDriver {
        reply: Option<Vec<u8>>,
    }

    impl ByteDriver for CopyUploadDriver {
        fn poll_send_ring(
            &mut self,
            _: &mut Context<'_>,
            tx: &mut TxRing,
            promote: bool,
        ) -> Poll<Result<(), Error>> {
            if self.reply.is_some() {
                return Poll::Pending;
            }
            while let Some((buffer, _)) = tx.take_for_send(promote)? {
                let end = buffer.len();
                tx.return_from_send(buffer, end);
            }
            Poll::Ready(Ok(()))
        }

        fn poll_recv_into(
            &mut self,
            _: &mut Context<'_>,
            rx: &mut RxBuffer,
        ) -> Poll<Result<usize, Error>> {
            let Some(response) = self.reply.take() else {
                return Poll::Pending;
            };
            rx.append_slice(&response)?;
            Poll::Ready(Ok(response.len()))
        }

        fn cancel_in_flight(&mut self) {}

        async fn close_driver(self) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "初始化测试 runtime，要求夹具与正常上传成功"
    )]
    fn copy_upload_reads_backend_events_while_writes_are_pending() {
        let runtime = compio::runtime::Runtime::new().expect("初始化测试 runtime");
        runtime.block_on(async {
            for reject in [false, true] {
                let reply = if reject {
                    // 普通约束错误后服务端发送 ReadyForQuery 并继续接受会话请求。
                    let fields = b"VERROR\0C23505\0Mduplicate key\0\0";
                    let mut response = vec![b'E'];
                    response.extend_from_slice(
                        &(u32::try_from(fields.len()).expect("测试诊断帧长度可表示") + 4)
                            .to_be_bytes(),
                    );
                    response.extend_from_slice(fields);
                    response.extend_from_slice(b"Z\0\0\0\x05I");
                    response
                } else {
                    b"S\0\0\0\x08k\0v\0".to_vec()
                };
                let mut transport = Transport::new(
                    CopyUploadDriver { reply: Some(reply) },
                    WireLimits::standard(),
                    SendPolicy::BeforeBufferedRead,
                    false,
                    None,
                )
                .expect("初始化协议夹具");
                let info = ServerInfo::for_test("19", 19, 1);
                let mut core = ProtocolCore::new(
                    info,
                    TransactionStatus::Idle,
                    &crate::ConnectionOptions::internet_service(),
                    crate::client::auth::ParameterBudget::new(
                        crate::config::SessionLimits::standard(),
                    ),
                );
                core.remaining_boundaries = 1;
                core.exclusive_exchange = true;
                let mut copy = CopyIn {
                    transport: &mut transport,
                    core: &mut core,
                    info: CopyInfo {
                        overall_format: Format::Text,
                        column_formats: CopyColumnFormats::EMPTY,
                    },
                    limits: CopyInLimits::standard(),
                    query_limits: QueryLimits::short_queries(),
                    scheduling: ExecutionScheduling::Uninterrupted,
                    on_error: OnError::DrainToReady,
                    bytes_sent: 0,
                    controls: 0,
                    read_pending: false,
                    extended_protocol: false,
                    finished: false,
                };
                let result = copy.send(b"1\n").await;
                drop(copy);
                if reject {
                    assert!(
                        matches!(result, Err(Error::Database(ref error)) if error.code() == "23505")
                    );
                    assert_eq!(core.reuse_state(&transport), ReuseState::ProtocolIdle);
                } else {
                    result.expect("收到参数更新后应正常发送");
                    assert_eq!(core.server_info().parameter("k"), Some("v"));
                }
            }
        });
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "初始化测试 runtime 与确定性满环背压夹具"
    )]
    fn copy_in_send_stream_preserves_staged_chunk_under_full_ring_backpressure_on_error() {
        #[derive(Debug)]
        struct FullRingDriver {
            hold_once: bool,
            sent: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
        }

        impl ByteDriver for FullRingDriver {
            fn poll_send_ring(
                &mut self,
                cx: &mut Context<'_>,
                tx: &mut TxRing,
                promote: bool,
            ) -> Poll<Result<(), Error>> {
                if self.hold_once {
                    self.hold_once = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                while let Some((buf, off)) = tx.take_for_send(promote)? {
                    if let Some(slice) = buf.get(off..) {
                        self.sent.borrow_mut().extend_from_slice(slice);
                    }
                    let end = buf.len();
                    tx.return_from_send(buf, end);
                }
                Poll::Ready(Ok(()))
            }

            fn poll_recv_into(
                &mut self,
                _: &mut Context<'_>,
                _: &mut RxBuffer,
            ) -> Poll<Result<usize, Error>> {
                Poll::Pending
            }

            fn cancel_in_flight(&mut self) {}

            async fn close_driver(self) -> Result<(), Error> {
                Ok(())
            }
        }

        struct VecStream(std::collections::VecDeque<Result<&'static [u8], Error>>);

        impl Stream for VecStream {
            type Item = Result<&'static [u8], Error>;

            fn poll_next(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                Poll::Ready(self.0.pop_front())
            }
        }

        let runtime = compio::runtime::Runtime::new().expect("初始化测试 runtime");
        runtime.block_on(async {
            for case in ["oversized_next", "upstream_err"] {
                let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                let mut transport = Transport::new(
                    FullRingDriver {
                        hold_once: true,
                        sent: std::rc::Rc::clone(&sent),
                    },
                    WireLimits::standard(),
                    SendPolicy::BeforeBufferedRead,
                    false,
                    None,
                )
                .expect("初始化协议夹具");
                // 预填满全部 4 个 ready 槽位，制造 !has_committed_tail() && ready_len() == READY_SLOTS 的精确背压态。
                for i in 0_u8..4 {
                    transport
                        .tx_mut()
                        .commit_owned(vec![b'P', i])
                        .expect("预填发送槽");
                }
                let info = ServerInfo::for_test("19", 19, 1);
                let mut core = ProtocolCore::new(
                    info,
                    TransactionStatus::Idle,
                    &crate::ConnectionOptions::internet_service(),
                    crate::client::auth::ParameterBudget::new(
                        crate::config::SessionLimits::standard(),
                    ),
                );
                core.remaining_boundaries = 1;
                core.exclusive_exchange = true;
                let mut copy = CopyIn {
                    transport: &mut transport,
                    core: &mut core,
                    info: CopyInfo {
                        overall_format: Format::Text,
                        column_formats: CopyColumnFormats::EMPTY,
                    },
                    limits: CopyInLimits {
                        max_chunks: 16,
                        max_packet_bytes: 12,
                    },
                    query_limits: QueryLimits::short_queries(),
                    scheduling: ExecutionScheduling::Uninterrupted,
                    on_error: OnError::DrainToReady,
                    bytes_sent: 0,
                    controls: 0,
                    read_pending: false,
                    extended_protocol: false,
                    finished: false,
                };
                let second = if case == "oversized_next" {
                    Ok(b"0123456789ab".as_slice())
                } else {
                    Err(Error::InvalidInput("stream boom"))
                };
                let mut stream = VecStream(std::collections::VecDeque::from([
                    Ok(b"A1".as_slice()),
                    second,
                ]));
                let err = copy
                    .send_stream(Pin::new(&mut stream))
                    .await
                    .expect_err("后续分片超限或流错必须报错");
                if case == "oversized_next" {
                    assert!(matches!(err, Error::Limit(_)));
                } else {
                    assert!(matches!(err, Error::InvalidInput("stream boom")));
                }
                // 前序已消费分片 "A1" 必须被原子提交并记入 bytes_sent，绝不能被静默丢弃。
                assert_eq!(copy.bytes_sent, 2);
                drop(copy);
                transport
                    .flush_sends_after_owner_check()
                    .await
                    .expect("刷出已提交分片");
                assert!(
                    sent.borrow()
                        .windows(7)
                        .any(|w| w == [b'd', 0, 0, 0, 6, b'A', b'1']),
                    "case={case}: 已消费的合法分片 A1 必须完整送出"
                );
            }
        });
    }

    #[test]
    #[expect(clippy::expect_used, reason = "校验内联与堆溢出边界构造")]
    fn copy_column_formats_inline_and_heap_boundaries() {
        assert!(CopyColumnFormats::EMPTY.is_empty());
        assert_eq!(CopyColumnFormats::EMPTY.len(), 0);
        assert!(matches!(
            CopyColumnFormats::EMPTY.0,
            CopyColumnFormatsRepr::Inline { len: 0, .. }
        ));

        let inline_32 = vec![Format::Binary; INLINE_COPY_COLUMN_FORMATS];
        let compact =
            CopyColumnFormats::from_exact_iter(inline_32.len(), inline_32.iter().copied())
                .expect("32 列以内应内联构造");
        assert!(matches!(
            compact.0,
            CopyColumnFormatsRepr::Inline { len: 32, .. }
        ));
        assert_eq!(compact, inline_32);
        assert_eq!(compact.as_slice(), inline_32.as_slice());

        let wide_33 = vec![Format::Text; INLINE_COPY_COLUMN_FORMATS + 1];
        let spilled = CopyColumnFormats::from_exact_iter(wide_33.len(), wide_33.iter().copied())
            .expect("超过 32 列应平滑溢出到堆切片");
        assert!(matches!(spilled.0, CopyColumnFormatsRepr::Heap(_)));
        assert_eq!(spilled, wide_33);
        assert_eq!(spilled.len(), 33);
    }

    #[test]
    #[expect(clippy::expect_used, reason = "校验管理帧超限即时释放独占交换锁")]
    fn copy_management_limit_clears_exclusive_exchange_without_drop() {
        let mut zero_ctrl_opts = crate::ConnectionOptions::internet_service();
        zero_ctrl_opts.query_limits.max_control_messages = 0;

        let runtime = compio::runtime::Runtime::new().expect("初始化测试 runtime");
        runtime.block_on(async {
            // 1. CopyOut 控制帧预算溢出时，即使包在 ManuallyDrop 中未运行 Drop，也立刻解除 exclusive_exchange。
            // NoticeResponse ('N': S=INFO\0\0) 触发管理帧计费。
            let mut tr_out = Transport::new(
                CopyUploadDriver {
                    reply: Some(b"N\0\0\0\x0bSINFO\0\0".to_vec()),
                },
                WireLimits::standard(),
                SendPolicy::BeforeBufferedRead,
                false,
                None,
            )
            .expect("初始化 CopyOut 传输");
            let mut core_out = ProtocolCore::new(
                ServerInfo::for_test("19", 19, 1),
                TransactionStatus::Idle,
                &zero_ctrl_opts,
                crate::client::auth::ParameterBudget::new(crate::config::SessionLimits::standard()),
            );
            core_out.remaining_boundaries = 1;
            core_out.exclusive_exchange = true;
            let mut copy_out = std::mem::ManuallyDrop::new(CopyOut {
                transport: &mut tr_out,
                core: &mut core_out,
                info: CopyInfo {
                    overall_format: Format::Text,
                    column_formats: CopyColumnFormats::EMPTY,
                },
                limits: CopyOutLimits::standard(),
                recovery_limits: zero_ctrl_opts.query_limits,
                quantum: ExecutionQuantum::new(ExecutionScheduling::Uninterrupted),
                on_error: OnError::DrainToReady,
                pending_frame_to_consume: false,
                bytes_received: 0,
                controls: 0,
                copy_rows: None,
                db_error: None,
                phase: CopyOutPhase::Active,
            });
            let err = copy_out
                .next_chunk()
                .await
                .expect_err("Notice 超限必须返回 Limit");
            assert!(matches!(err, Error::Limit(_)));
            assert!(matches!(copy_out.phase, CopyOutPhase::Finished));
            assert!(!copy_out.core.exclusive_exchange);
            assert!(copy_out.core.discard_only);

            // 2. CopyIn 上传途中的异步帧管理预算溢出时同样立刻解除 exclusive_exchange。
            let mut tr_in = Transport::new(
                CopyUploadDriver {
                    reply: Some(b"N\0\0\0\x0bSINFO\0\0".to_vec()),
                },
                WireLimits::standard(),
                SendPolicy::BeforeBufferedRead,
                false,
                None,
            )
            .expect("初始化 CopyIn 传输");
            let _ = tr_in
                .next_frame_after_owner_check()
                .await
                .expect("拉取 NoticeResponse");
            let mut core_in = ProtocolCore::new(
                ServerInfo::for_test("19", 19, 1),
                TransactionStatus::Idle,
                &zero_ctrl_opts,
                crate::client::auth::ParameterBudget::new(crate::config::SessionLimits::standard()),
            );
            core_in.remaining_boundaries = 1;
            core_in.exclusive_exchange = true;
            let mut copy_in = std::mem::ManuallyDrop::new(CopyIn {
                transport: &mut tr_in,
                core: &mut core_in,
                info: CopyInfo {
                    overall_format: Format::Text,
                    column_formats: CopyColumnFormats::EMPTY,
                },
                limits: CopyInLimits::standard(),
                query_limits: zero_ctrl_opts.query_limits,
                scheduling: ExecutionScheduling::Uninterrupted,
                on_error: OnError::DrainToReady,
                bytes_sent: 0,
                controls: 0,
                read_pending: false,
                extended_protocol: false,
                finished: false,
            });
            let err_in = copy_in
                .try_consume_upload_frame()
                .err()
                .expect("上传期 Notice 超限必须返回 Limit");
            assert!(matches!(err_in, Error::Limit(_)));
            assert!(copy_in.finished);
            assert!(copy_in.is_finished());
            assert!(!copy_in.core.exclusive_exchange);
            assert!(copy_in.core.discard_only);
        });
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "校验 CopyDone 错误响应在全部 OnError 策略下消费 ReadyForQuery"
    )]
    fn copy_in_finish_error_consumes_ready_for_query_across_on_error_modes() {
        #[derive(Debug)]
        struct ImmediateReplyDriver {
            reply: Option<Vec<u8>>,
        }

        impl ByteDriver for ImmediateReplyDriver {
            fn poll_send_ring(
                &mut self,
                _: &mut Context<'_>,
                tx: &mut TxRing,
                promote: bool,
            ) -> Poll<Result<(), Error>> {
                while let Some((buffer, _)) = tx.take_for_send(promote)? {
                    let end = buffer.len();
                    tx.return_from_send(buffer, end);
                }
                Poll::Ready(Ok(()))
            }

            fn poll_recv_into(
                &mut self,
                _: &mut Context<'_>,
                rx: &mut RxBuffer,
            ) -> Poll<Result<usize, Error>> {
                let Some(response) = self.reply.take() else {
                    return Poll::Pending;
                };
                rx.append_slice(&response)?;
                Poll::Ready(Ok(response.len()))
            }

            fn cancel_in_flight(&mut self) {}

            async fn close_driver(self) -> Result<(), Error> {
                Ok(())
            }
        }

        let runtime = compio::runtime::Runtime::new().expect("初始化测试 runtime");
        runtime.block_on(async {
            let fields = b"VERROR\0C23505\0Mduplicate key at CopyDone\0\0";
            let err_len = u32::try_from(fields.len()).expect("测试诊断帧长可表示") + 4;
            for on_error in [
                OnError::DrainToReady,
                OnError::RecoverExplicitly,
                OnError::Discard,
            ] {
                for extended_protocol in [false, true] {
                    let mut reply = vec![b'E'];
                    reply.extend_from_slice(&err_len.to_be_bytes());
                    reply.extend_from_slice(fields);
                    reply.extend_from_slice(b"Z\0\0\0\x05I");

                    let mut transport = Transport::new(
                        ImmediateReplyDriver { reply: Some(reply) },
                        WireLimits::standard(),
                        SendPolicy::BeforeBufferedRead,
                        false,
                        None,
                    )
                    .expect("初始化协议夹具");
                    let mut core = ProtocolCore::new(
                        ServerInfo::for_test("19", 19, 1),
                        TransactionStatus::Idle,
                        &crate::ConnectionOptions::internet_service(),
                        crate::client::auth::ParameterBudget::new(
                            crate::config::SessionLimits::standard(),
                        ),
                    );
                    core.remaining_boundaries = 1;
                    core.exclusive_exchange = true;
                    core.expect_copy_response(CopyResponse::Command);
                    let copy = CopyIn {
                        transport: &mut transport,
                        core: &mut core,
                        info: CopyInfo {
                            overall_format: Format::Text,
                            column_formats: CopyColumnFormats::EMPTY,
                        },
                        limits: CopyInLimits::standard(),
                        query_limits: QueryLimits::short_queries(),
                        scheduling: ExecutionScheduling::Uninterrupted,
                        on_error,
                        bytes_sent: 0,
                        controls: 0,
                        read_pending: false,
                        extended_protocol,
                        finished: false,
                    };
                    assert!(!copy.is_finished());
                    let err = copy
                        .finish()
                        .await
                        .expect_err("CopyDone 违例应返回数据库错误");
                    assert!(matches!(err, Error::Database(ref dbe) if dbe.code() == "23505"));
                    assert_eq!(core.reuse_state(&transport), ReuseState::ProtocolIdle);
                }
            }
        });
    }
}
