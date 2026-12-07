//! PostgreSQL 3.2 前端报文零额外分配编码器。

use std::mem::DropGuard;

use crate::{
    Error,
    result::ResultFormats,
    types::{Oid, Parameter},
    wire::backend::{MAX_CANCEL_KEY_LEN, MIN_CANCEL_KEY_LEN, PROTOCOL_VERSION},
};

/// 完整启动报文的字节上限。PostgreSQL 的 `MAX_STARTUP_PACKET_LENGTH`（10,000）不含开头的 4 字节长度字段。
pub const MAX_STARTUP_PACKET_LEN: usize = 4 + 10_000;
/// `SSLRequest` 请求码（`80877103`）。
const SSL_REQUEST_CODE: u32 = 80_877_103;
/// `CancelRequest` 请求码（`80877102`）。
const CANCEL_REQUEST_CODE: u32 = 80_877_102;
/// `Close` 报文固定帧头 + 类型字节 + 结尾 NUL（用于 Portal 绑定预算预检）。
pub(crate) const CLOSE_MESSAGE_OVERHEAD: usize = 7;
/// 编号名称最大字节数（1 字节前缀 + 最多 20 位 `u64` 十进制数字）。
const MAX_NUMBERED_NAME_LEN: usize = 21;

/// 直接按 `checked_ilog10` 计算十进制位数并单遍写入 1 字节前缀与 `u64` 序号，免去临时栈数组二次拷贝与 `core::fmt` 派发。
#[inline]
fn format_prefixed_u64(prefix: u8, mut id: u64) -> ([u8; MAX_NUMBERED_NAME_LEN], u8) {
    let digit_count = id
        .checked_ilog10()
        .and_then(|log| usize::try_from(log).ok())
        .map_or(1, |log| log + 1);
    let total_len = 1 + digit_count;
    let mut buf = [0_u8; MAX_NUMBERED_NAME_LEN];
    if let Some(first) = buf.first_mut() {
        *first = prefix;
    }
    let mut pos = total_len;
    while pos > 1 {
        pos -= 1;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + u8::try_from(id % 10).unwrap_or(0);
        }
        id /= 10;
    }
    (buf, u8::try_from(total_len).unwrap_or(2))
}

/// 无堆分配的预备语句名（形如 `s1`..`s18446744073709551615`，22 字节紧凑布局）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct StatementName {
    buf: [u8; MAX_NUMBERED_NAME_LEN],
    len: u8,
}

impl StatementName {
    /// 空名（未命名预备语句）。
    pub(crate) const UNNAMED: Self = Self {
        buf: [0; MAX_NUMBERED_NAME_LEN],
        len: 0,
    };

    /// 生成编号预备语句名，全程栈上格式化，零堆分配。
    #[inline]
    pub(crate) fn numbered(id: u64) -> Self {
        let (buf, len) = format_prefixed_u64(b's', id);
        Self { buf, len }
    }

    /// 借用 UTF-8 名称切片。
    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    /// 借用已校验无 NUL 的原始 ASCII 名称字节切片（供热路径零扫描直写）。
    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// 按编译期定长块（8 字节或 21 字节）写入目标栈缓冲 `pos` 处，消除运行时长度 `memcpy@PLT`。
    #[inline(always)]
    fn write_fixed_into(&self, dst: &mut [u8], pos: usize) -> Option<usize> {
        let len = usize::from(self.len);
        if len <= 8 {
            if let (Some(out), Some(src)) = (
                dst.get_mut(pos..pos.checked_add(8)?),
                self.buf.first_chunk::<8>(),
            ) {
                out.copy_from_slice(src);
                return Some(pos + len);
            }
        } else if let Some(out) = dst.get_mut(pos..pos.checked_add(MAX_NUMBERED_NAME_LEN)?) {
            out.copy_from_slice(&self.buf);
            return Some(pos + len);
        }
        let end = pos.checked_add(len)?;
        dst.get_mut(pos..end)?.copy_from_slice(self.as_bytes());
        Some(end)
    }
}

/// 无堆分配的命名游标名（形如 `p1`..`p18446744073709551615`，22 字节紧凑布局）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PortalName {
    buf: [u8; MAX_NUMBERED_NAME_LEN],
    len: u8,
}

impl PortalName {
    /// 生成编号游标名，全程栈上格式化，零堆分配。
    #[inline]
    pub(crate) fn numbered(id: u64) -> Self {
        let (buf, len) = format_prefixed_u64(b'p', id);
        Self { buf, len }
    }

    /// 借用已校验无 NUL 的原始 ASCII 名称字节切片（供热路径零扫描直写）。
    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or_default()
    }
}

#[inline]
fn validate_cstr(value: &str, msg: &'static str) -> Result<(), Error> {
    if value.contains('\0') {
        return Err(Error::InvalidInput(msg));
    }
    Ok(())
}

/// 区分单条请求本身超限与仅因暂存缓冲已有未发前缀字节导致的容量不足。
///
/// `staged_read_offset` 为 `Some(off)` 时按已发偏移 `off` 计算未发字节，仅因缓冲已有未发前缀超限返回 `Ok(false)`；
/// 为 `None` 时按完整 `out.len()` 严格限额，超限直接返回 `Error::Limit`。
#[inline]
fn check_stage_budget(
    out: &[u8],
    staged_read_offset: Option<usize>,
    add: usize,
    max_bytes: usize,
) -> Result<bool, Error> {
    if add > max_bytes {
        return Err(Error::Limit("frontend request exceeds max_request_len"));
    }
    let (read_offset, allow_buffer_full) = match staged_read_offset {
        Some(off) => (off, true),
        None => (0, false),
    };
    let unsent = out.len().saturating_sub(read_offset);
    let total = unsent
        .checked_add(add)
        .ok_or_else(|| Error::Limit("frontend message length overflow"))?;
    if total > max_bytes {
        if allow_buffer_full && unsent > 0 {
            return Ok(false);
        }
        return Err(Error::Limit("frontend request exceeds max_request_len"));
    }
    Ok(true)
}

#[inline]
fn ensure_budget(out: &[u8], add: usize, max_bytes: usize) -> Result<usize, Error> {
    let total = out
        .len()
        .checked_add(add)
        .ok_or_else(|| Error::Limit("frontend message length overflow"))?;
    if total > max_bytes {
        return Err(Error::Limit("frontend request exceeds max_request_len"));
    }
    Ok(total)
}

#[inline]
fn frame_length_i32(body_len: usize) -> Result<i32, Error> {
    let declared = body_len
        .checked_add(4)
        .ok_or_else(|| Error::Limit("frontend frame length overflow"))?;
    i32::try_from(declared).map_err(|_| Error::Limit("frontend frame length exceeds i32::MAX"))
}

#[inline(always)]
fn record_parameter_copy(payload_copied: usize) {
    cfg_select! {
        feature = "diagnostics" => {
            if payload_copied > 0 {
                crate::diagnostics::parameter_copy(payload_copied);
            }
        }
        _ => {
            let _ = payload_copied;
        }
    }
}

#[inline]
fn reserve_additional(out: &mut Vec<u8>, add: usize) -> Result<(), Error> {
    out.try_reserve(add).map_err(Error::Allocation)
}

/// 编码 PostgreSQL 3.2 `StartupMessage`。
///
/// 强制要求非空 `user`，固定声明 `client_encoding=UTF8`，允许 `options`、`_pq_.*` 等合法扩展参数，
/// 并拒绝重复参数名或包含嵌入式 NUL 字节的键值。
pub fn encode_startup<K, V>(
    out: &mut Vec<u8>,
    user: &str,
    database: &str,
    extra: &[(K, V)],
) -> Result<(), Error>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut length = startup_base_length(user, database, extra.len(), MAX_STARTUP_PACKET_LEN)?;
    let start = out.len();
    reserve_additional(out, length)?;
    let mut packet = DropGuard::new(out, |out| out.truncate(start));
    write_startup_prefix(&mut packet, 0, user, database);
    let extra_start = packet.len();
    for (key, value) in extra {
        let key = key.as_ref();
        let value = value.as_ref();
        // 调用方的 AsRef 视图只读取一次；以已经写入的键名判断重复。
        let previous = packet
            .get(extra_start..)
            .ok_or_else(|| Error::InvalidInput("invalid startup cursor"))?;
        length = startup_extra_length(length, key, value, MAX_STARTUP_PACKET_LEN, || {
            previous
                .split(|&byte| byte == 0)
                .step_by(2)
                .any(|name| startup_param_names_conflict(name, key.as_bytes()))
        })?;
        // 预留键、值、两个 NUL 以及整包最终 NUL 终止符所需的 3 字节余量，避免末尾 `push(0)` 触发二次重分配或不可失败 OOM 中止。
        reserve_additional(&mut packet, key.len() + value.len() + 3)?;
        write_startup_parameter(&mut packet, key, value);
    }
    packet.push(0);
    let header = packet
        .get_mut(start..)
        .and_then(<[_]>::first_chunk_mut::<4>)
        .ok_or_else(|| Error::InvalidInput("missing startup length field"))?;
    *header = u32::try_from(length)
        .map_err(|_| Error::Limit("startup packet length overflow"))?
        .to_be_bytes();
    let _ = DropGuard::dismiss(packet);
    Ok(())
}

/// 校验与用户名/库名无关的扩展启动参数（供 [`crate::ConnectionOptions::validate`] 提前检查）。
pub(crate) fn validate_startup_extra_parameters(
    extra: &[(String, String)],
    max_bytes: usize,
) -> Result<(), Error> {
    // 使用最短合法非空 user（1 字节）估算基础头长度，提前拦截空键、嵌入式 NUL、保留键、重复键与超限扩展参数。
    let mut length = startup_base_length("u", "", extra.len(), max_bytes)?;
    for (index, (key, value)) in extra.iter().enumerate() {
        length = startup_extra_length(length, key, value, max_bytes, || {
            extra.get(..index).is_some_and(|previous| {
                previous
                    .iter()
                    .any(|(name, _)| startup_param_names_conflict(name.as_bytes(), key.as_bytes()))
            })
        })?;
    }
    let _ = u32::try_from(length).map_err(|_| Error::Limit("startup packet length overflow"))?;
    Ok(())
}

/// 已校验的稳定配置借用。编码前精确预留，凭证及应用自定义参数不会因缓冲扩容遗留副本。
pub(crate) struct CheckedStartup<'a> {
    user: &'a str,
    database: &'a str,
    extra: &'a [(String, String)],
    length: u32,
}

impl<'a> CheckedStartup<'a> {
    pub(crate) fn new(
        user: &'a str,
        database: &'a str,
        extra: &'a [(String, String)],
        max_bytes: usize,
    ) -> Result<Self, Error> {
        let mut length = startup_base_length(user, database, extra.len(), max_bytes)?;
        for (index, (key, value)) in extra.iter().enumerate() {
            length = startup_extra_length(length, key, value, max_bytes, || {
                extra.get(..index).is_some_and(|previous| {
                    previous.iter().any(|(name, _)| {
                        startup_param_names_conflict(name.as_bytes(), key.as_bytes())
                    })
                })
            })?;
        }
        let length =
            u32::try_from(length).map_err(|_| Error::Limit("startup packet length overflow"))?;
        Ok(Self {
            user,
            database,
            extra,
            length,
        })
    }

    pub(crate) fn encode(self) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        let mut packet = zeroize::Zeroizing::new(Vec::new());
        packet.try_reserve_exact(
            usize::try_from(self.length)
                .map_err(|_| Error::Limit("startup packet length overflow"))?,
        )?;
        write_startup_prefix(&mut packet, self.length, self.user, self.database);
        for (key, value) in self.extra {
            write_startup_parameter(&mut packet, key, value);
        }
        packet.push(0);
        Ok(packet)
    }
}

fn check_startup_length(length: usize, max_bytes: usize) -> Result<usize, Error> {
    if length > MAX_STARTUP_PACKET_LEN {
        Err(Error::Limit(
            "startup packet exceeds MAX_STARTUP_PACKET_LEN",
        ))
    } else if length > max_bytes {
        Err(Error::Limit("startup packet exceeds max_request_len"))
    } else {
        Ok(length)
    }
}

fn startup_base_length(
    user: &str,
    database: &str,
    extra_count: usize,
    max_bytes: usize,
) -> Result<usize, Error> {
    if user.is_empty() {
        return Err(Error::InvalidInput("startup user must not be empty"));
    }
    validate_cstr(user, "startup user contains NUL")?;
    validate_cstr(database, "startup database contains NUL")?;
    // 包头 8 字节，结尾 1 字节，每个键值对含两个 NUL。
    let mut length = 9 + "user".len() + 2 + "client_encoding".len() + "UTF8".len() + 2;
    length = user.len().saturating_add(length);
    if !database.is_empty() {
        length = length
            .saturating_add("database".len() + 2)
            .saturating_add(database.len());
    }
    check_startup_length(
        length.saturating_add(extra_count.saturating_mul(3)),
        max_bytes,
    )?;
    Ok(length)
}

#[inline]
fn startup_param_names_conflict(a: &[u8], b: &[u8]) -> bool {
    if a.starts_with(b"_pq_.") || b.starts_with(b"_pq_.") {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn startup_extra_length(
    previous: usize,
    key: &str,
    value: &str,
    max_bytes: usize,
    duplicate: impl FnOnce() -> bool,
) -> Result<usize, Error> {
    if key.is_empty() {
        return Err(Error::InvalidInput(
            "startup parameter name must not be empty",
        ));
    }
    validate_cstr(key, "startup parameter name contains NUL")?;
    validate_cstr(value, "startup parameter value contains NUL")?;
    if key == "user" || key == "database" || key.eq_ignore_ascii_case("client_encoding") {
        return Err(Error::InvalidInput(
            "startup parameter conflicts with core user/database/client_encoding",
        ));
    }
    if duplicate() {
        return Err(Error::InvalidInput("duplicate startup parameter name"));
    }
    check_startup_length(
        previous
            .saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(2),
        max_bytes,
    )
}

fn write_startup_parameter(out: &mut Vec<u8>, key: &str, value: &str) {
    out.extend_from_slice(key.as_bytes());
    out.push(0);
    out.extend_from_slice(value.as_bytes());
    out.push(0);
}

fn write_startup_prefix(out: &mut Vec<u8>, length: u32, user: &str, database: &str) {
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    write_startup_parameter(out, "user", user);
    if !database.is_empty() {
        write_startup_parameter(out, "database", database);
    }
    write_startup_parameter(out, "client_encoding", "UTF8");
}

/// 编码 8 字节 `SSLRequest` 报文。
#[inline]
pub fn encode_ssl_request(out: &mut Vec<u8>) -> Result<(), Error> {
    reserve_additional(out, 8)?;
    let [s0, s1, s2, s3] = SSL_REQUEST_CODE.to_be_bytes();
    out.extend_from_slice(&[0, 0, 0, 8, s0, s1, s2, s3]);
    Ok(())
}

/// 编码协议 3.2 变长 `CancelRequest` 报文（取消密钥长度须在 `4..=256` 字节）。
pub fn encode_cancel(out: &mut Vec<u8>, process_id: i32, secret_key: &[u8]) -> Result<(), Error> {
    if !(MIN_CANCEL_KEY_LEN..=MAX_CANCEL_KEY_LEN).contains(&secret_key.len()) {
        return Err(Error::InvalidInput(
            "cancel secret key length must be within 4..=256 bytes",
        ));
    }
    let total = 12_usize
        .checked_add(secret_key.len())
        .ok_or_else(|| Error::Limit("cancel request length overflow"))?;
    let total_u32 =
        u32::try_from(total).map_err(|_| Error::Limit("cancel request exceeds u32 length"))?;
    reserve_additional(out, total)?;
    let [t0, t1, t2, t3] = total_u32.to_be_bytes();
    let [c0, c1, c2, c3] = CANCEL_REQUEST_CODE.to_be_bytes();
    let [p0, p1, p2, p3] = process_id.to_be_bytes();
    out.extend_from_slice(&[t0, t1, t2, t3, c0, c1, c2, c3, p0, p1, p2, p3]);
    out.extend_from_slice(secret_key);
    Ok(())
}

pub(crate) fn sasl_initial_size(
    mechanism: &str,
    resp_payload_len: usize,
) -> Result<(i32, usize), Error> {
    let body_len = mechanism
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(resp_payload_len))
        .ok_or_else(|| Error::Limit("SASLInitialResponse length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("SASLInitialResponse frame overflow"))?;
    Ok((frame_len, add))
}

/// 编码 `SASLInitialResponse`（支持 `SCRAM-SHA-256`、`SCRAM-SHA-256-PLUS`、`OAUTHBEARER` 及 `None` 编码 `-1`）。
pub fn encode_sasl_initial(
    out: &mut Vec<u8>,
    mechanism: &str,
    initial_response: Option<&[u8]>,
    max_bytes: usize,
) -> Result<(), Error> {
    if mechanism.is_empty() {
        return Err(Error::InvalidInput("SASL mechanism name must not be empty"));
    }
    validate_cstr(mechanism, "SASL mechanism contains NUL")?;
    let resp_len_i32 = match initial_response {
        None => -1_i32,
        Some(bytes) => i32::try_from(bytes.len())
            .map_err(|_| Error::Limit("SASL initial response exceeds i32::MAX"))?,
    };
    let resp_payload_len = initial_response.map_or(0, <[u8]>::len);
    let (frame_len, add) = sasl_initial_size(mechanism, resp_payload_len)?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    let [r0, r1, r2, r3] = resp_len_i32.to_be_bytes();
    out.extend_from_slice(&[b'p', l0, l1, l2, l3]);
    out.extend_from_slice(mechanism.as_bytes());
    out.extend_from_slice(&[0, r0, r1, r2, r3]);
    if let Some(bytes) = initial_response {
        out.extend_from_slice(bytes);
    }
    Ok(())
}

/// 编码 `SASLResponse`（标签 `'p'`）。
pub fn encode_sasl_response(
    out: &mut Vec<u8>,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), Error> {
    let frame_len = frame_length_i32(payload.len())?;
    let add = payload
        .len()
        .checked_add(5)
        .ok_or_else(|| Error::Limit("SASLResponse frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    out.extend_from_slice(&[b'p', l0, l1, l2, l3]);
    out.extend_from_slice(payload);
    Ok(())
}

/// 编码简单查询报文 `Query`（标签 `'Q'`）。
pub fn encode_simple_query(out: &mut Vec<u8>, sql: &str, max_bytes: usize) -> Result<(), Error> {
    validate_cstr(sql, "SQL contains NUL byte")?;
    let body_len = sql
        .len()
        .checked_add(1)
        .ok_or_else(|| Error::Limit("Query length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("Query frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    if add <= 64 {
        // 常见事务控制与短查询（BEGIN/COMMIT/ROLLBACK 等）在栈上拼装并以定长块向量落盘。
        let mut pkt = [0_u8; 64];
        if let Some(h) = pkt.first_chunk_mut::<5>() {
            *h = [b'Q', l0, l1, l2, l3];
        }
        if let Some(s) = pkt.get_mut(5..5 + sql.len()) {
            s.copy_from_slice(sql.as_bytes());
            append_fixed_pkt(out, &pkt, add);
            return Ok(());
        }
    }
    out.extend_from_slice(&[b'Q', l0, l1, l2, l3]);
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    Ok(())
}

/// 编码 5 字节 `Sync` 报文（标签 `'S'`）。
#[inline]
pub fn encode_sync(out: &mut Vec<u8>, max_bytes: usize) -> Result<(), Error> {
    let _ = ensure_budget(out, 5, max_bytes)?;
    reserve_additional(out, 5)?;
    out.extend_from_slice(&[b'S', 0, 0, 0, 4]);
    Ok(())
}

/// 编码 5 字节 `Flush` 报文（标签 `'H'`）。
#[inline]
pub fn encode_flush(out: &mut Vec<u8>, max_bytes: usize) -> Result<(), Error> {
    let _ = ensure_budget(out, 5, max_bytes)?;
    reserve_additional(out, 5)?;
    out.extend_from_slice(&[b'H', 0, 0, 0, 4]);
    Ok(())
}

/// 编码 5 字节 `Terminate` 报文（标签 `'X'`）。
#[inline]
pub fn encode_terminate(out: &mut Vec<u8>, max_bytes: usize) -> Result<(), Error> {
    let _ = ensure_budget(out, 5, max_bytes)?;
    reserve_additional(out, 5)?;
    out.extend_from_slice(&[b'X', 0, 0, 0, 4]);
    Ok(())
}

/// 编码 `Parse` 报文（标签 `'P'`），自动校验语句名与 SQL 不含 NUL 字节。
pub fn encode_parse(
    out: &mut Vec<u8>,
    statement: &str,
    sql: &str,
    param_types: &[Oid],
    max_bytes: usize,
) -> Result<(), Error> {
    validate_cstr(statement, "Parse statement name contains NUL")?;
    encode_parse_validated(out, statement.as_bytes(), sql, param_types, max_bytes)
}

/// 编码 `Parse` 报文（标签 `'P'`），语句名已保证无 NUL 字节。
pub(crate) fn encode_parse_validated(
    out: &mut Vec<u8>,
    statement_bytes: &[u8],
    sql: &str,
    param_types: &[Oid],
    max_bytes: usize,
) -> Result<(), Error> {
    validate_cstr(sql, "SQL contains NUL byte")?;
    let param_count = u16::try_from(param_types.len())
        .map_err(|_| Error::Limit("Parse parameter type count exceeds u16::MAX"))?;
    let oids_len = param_types
        .len()
        .checked_mul(4)
        .ok_or_else(|| Error::Limit("Parse OID length overflow"))?;
    let body_len = statement_bytes
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(sql.len()))
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(oids_len))
        .ok_or_else(|| Error::Limit("Parse message length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("Parse frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    let [p0, p1] = param_count.to_be_bytes();
    out.extend_from_slice(&[b'P', l0, l1, l2, l3]);
    out.extend_from_slice(statement_bytes);
    out.push(0);
    out.extend_from_slice(sql.as_bytes());
    out.extend_from_slice(&[0, p0, p1]);
    for oid in param_types {
        out.extend_from_slice(&oid.0.to_be_bytes());
    }
    Ok(())
}

/// 编码 `Describe` 语句报文（`'D'`, `'S'`），自动校验语句名不含 NUL 字节。
pub fn encode_describe_statement(
    out: &mut Vec<u8>,
    statement: &str,
    max_bytes: usize,
) -> Result<(), Error> {
    validate_cstr(statement, "Describe target name contains NUL")?;
    encode_describe_bytes(out, b'S', statement.as_bytes(), max_bytes)
}

/// 编码 `Describe` 语句报文（`'D'`, `'S'`，内部语句名已保证无 NUL）。
#[inline]
pub(crate) fn encode_describe_statement_validated(
    out: &mut Vec<u8>,
    statement_bytes: &[u8],
    max_bytes: usize,
) -> Result<(), Error> {
    encode_describe_bytes(out, b'S', statement_bytes, max_bytes)
}

/// 编码 `Describe` 游标报文（`'D'`, `'P'`）。
pub fn encode_describe_portal(
    out: &mut Vec<u8>,
    portal: &str,
    max_bytes: usize,
) -> Result<(), Error> {
    validate_cstr(portal, "Describe target name contains NUL")?;
    encode_describe_bytes(out, b'P', portal.as_bytes(), max_bytes)
}

fn encode_describe_bytes(
    out: &mut Vec<u8>,
    kind: u8,
    name: &[u8],
    max_bytes: usize,
) -> Result<(), Error> {
    let body_len = name
        .len()
        .checked_add(2)
        .ok_or_else(|| Error::Limit("Describe length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("Describe frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    if add <= 64 {
        let mut pkt = [0_u8; 64];
        if let Some(h) = pkt.first_chunk_mut::<6>() {
            *h = [b'D', l0, l1, l2, l3, kind];
        }
        if let Some(n) = pkt.get_mut(6..6 + name.len()) {
            n.copy_from_slice(name);
            append_fixed_pkt(out, &pkt, add);
            return Ok(());
        }
    }
    out.extend_from_slice(&[b'D', l0, l1, l2, l3, kind]);
    out.extend_from_slice(name);
    out.push(0);
    Ok(())
}

/// 未命名游标不限行 `Execute("", 0)` 固定 10 字节报文（`'E'` + `len=9` + `""\0` + `max_rows=0`）。
const EXEC_UNNAMED_ALL: [u8; 10] = [b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0];
/// 未命名游标不限行 `Execute("", 0)` + `Sync` 固定 15 字节报文。
const EXEC_UNNAMED_ALL_SYNC: [u8; 15] = [b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0, b'S', 0, 0, 0, 4];
/// `ResultFormats::All(Format::Binary)` 固定 4 字节编码段（count=1, format=1）。
const RESULT_FMT_ALL_BINARY: [u8; 4] = [0, 1, 0, 1];
/// `Bind` 的结果格式数为零时，PostgreSQL 对全部结果列使用文本格式。
const RESULT_FMT_ALL_TEXT: [u8; 2] = [0, 0];
/// 合并尾部常量：全二进制结果格式 + `Execute("", 0)`（14 字节）。
const RESULT_FMT_BINARY_EXEC_ALL: [u8; 14] = [0, 1, 0, 1, b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0];
/// 合并尾部常量：全二进制结果格式 + `Execute("", 0)` + `Sync`（19 字节）。
const RESULT_FMT_BINARY_EXEC_ALL_SYNC: [u8; 19] = [
    0, 1, 0, 1, b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0, b'S', 0, 0, 0, 4,
];
/// 全文本结果格式、无限行 `Execute` 的合并尾部。
const RESULT_FMT_TEXT_EXEC_ALL: [u8; 12] = [0, 0, b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0];
/// 全文本结果格式、无限行 `Execute` 和 `Sync` 的合并尾部。
const RESULT_FMT_TEXT_EXEC_ALL_SYNC: [u8; 17] =
    [0, 0, b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0, b'S', 0, 0, 0, 4];

#[derive(Clone, Copy)]
enum BindResultFormats<'a> {
    AllText,
    AllBinary,
    Columns(&'a [crate::types::Format], u16, usize),
}

#[inline]
fn exact_result_formats(result_formats: &ResultFormats) -> Result<BindResultFormats<'_>, Error> {
    match result_formats {
        ResultFormats::All(crate::types::Format::Text) => Ok(BindResultFormats::AllText),
        ResultFormats::All(crate::types::Format::Binary) => Ok(BindResultFormats::AllBinary),
        ResultFormats::Columns(cols) => {
            let count = u16::try_from(cols.len())
                .map_err(|_| Error::Limit("Bind result format count exceeds u16::MAX"))?;
            let bytes = cols
                .len()
                .checked_mul(2)
                .ok_or_else(|| Error::Limit("Bind result format length overflow"))?;
            Ok(BindResultFormats::Columns(cols, count, bytes))
        }
    }
}

#[inline]
fn normalize_result_formats(
    result_formats: &ResultFormats,
) -> Result<BindResultFormats<'_>, Error> {
    match result_formats {
        ResultFormats::All(crate::types::Format::Text) => Ok(BindResultFormats::AllText),
        ResultFormats::All(crate::types::Format::Binary) => Ok(BindResultFormats::AllBinary),
        ResultFormats::Columns(cols) => {
            let count = u16::try_from(cols.len())
                .map_err(|_| Error::Limit("Bind result format count exceeds u16::MAX"))?;
            let Some(&first) = cols.first() else {
                return Ok(BindResultFormats::AllText);
            };
            if cols.iter().skip(1).all(|&fmt| fmt == first) {
                return Ok(match first {
                    crate::types::Format::Text => BindResultFormats::AllText,
                    crate::types::Format::Binary => BindResultFormats::AllBinary,
                });
            }
            let bytes = cols
                .len()
                .checked_mul(2)
                .ok_or_else(|| Error::Limit("Bind result format length overflow"))?;
            Ok(BindResultFormats::Columns(cols, count, bytes))
        }
    }
}

#[inline]
fn write_bind_result_formats(out: &mut Vec<u8>, formats: BindResultFormats<'_>) {
    match formats {
        BindResultFormats::AllBinary => {
            out.extend_from_slice(&RESULT_FMT_ALL_BINARY);
        }
        BindResultFormats::AllText => {
            out.extend_from_slice(&RESULT_FMT_ALL_TEXT);
        }
        BindResultFormats::Columns(cols, count, _) => {
            out.extend_from_slice(&count.to_be_bytes());
            for fmt in cols {
                out.extend_from_slice(&fmt.code().to_be_bytes());
            }
        }
    }
}

#[inline(always)]
fn write_bind_result_formats_fixed(
    dst: &mut [u8],
    pos: usize,
    formats: BindResultFormats<'_>,
) -> Option<usize> {
    match formats {
        BindResultFormats::AllBinary => {
            let end = pos.checked_add(RESULT_FMT_ALL_BINARY.len())?;
            dst.get_mut(pos..end)?
                .copy_from_slice(&RESULT_FMT_ALL_BINARY);
            Some(end)
        }
        BindResultFormats::AllText => {
            let end = pos.checked_add(RESULT_FMT_ALL_TEXT.len())?;
            dst.get_mut(pos..end)?.copy_from_slice(&RESULT_FMT_ALL_TEXT);
            Some(end)
        }
        BindResultFormats::Columns(..) => None,
    }
}

/// 预备查询单遍合并编码器：一次性写出 `Bind("", stmt, params)` + `Execute("", 0)` + 可选 `Sync`。
///
/// 设计要点：
/// - 复用 `StatementName` 构造期的无 NUL 不变量与空游标名，省去重复 `validate_cstr` 扫描；
/// - 针对 0 参与单参短报文（`<= 64` 字节，单缓存行）在栈上拼装后单次 `Vec::extend_from_slice` 落盘，合并扩容检查；
/// - 单次预算校验、单次 `result_formats` 分派，大载荷直写输出缓冲零二次拷贝。
#[cfg(test)]
#[inline]
fn encode_prepared_bind_execute(
    out: &mut Vec<u8>,
    statement: &StatementName,
    params: &[Parameter<'_>],
    result_formats: &ResultFormats,
    with_sync: bool,
    max_bytes: usize,
) -> Result<(), Error> {
    let _ = encode_prepared_bind_execute_inner(
        out,
        None,
        statement,
        params,
        result_formats,
        with_sync,
        max_bytes,
    )?;
    Ok(())
}

/// 流水线暂存专用合并编码器：`staged_read_offset` 为 `Some(off)` 时仅因缓冲已有未发前缀超限返回 `Ok(false)`，为 `None` 时直接报错。
#[inline]
pub(crate) fn encode_prepared_bind_execute_staged(
    out: &mut Vec<u8>,
    staged_read_offset: Option<usize>,
    statement: &StatementName,
    params: &[Parameter<'_>],
    result_formats: &ResultFormats,
    with_sync: bool,
    max_bytes: usize,
) -> Result<bool, Error> {
    encode_prepared_bind_execute_inner(
        out,
        staged_read_offset,
        statement,
        params,
        result_formats,
        with_sync,
        max_bytes,
    )
}

#[derive(Clone, Copy)]
enum AllTailKind {
    BinarySync,
    Binary,
    TextSync,
    Text,
}

impl AllTailKind {
    #[inline(always)]
    const fn as_slice(self) -> &'static [u8] {
        match self {
            Self::BinarySync => &RESULT_FMT_BINARY_EXEC_ALL_SYNC,
            Self::Binary => &RESULT_FMT_BINARY_EXEC_ALL,
            Self::TextSync => &RESULT_FMT_TEXT_EXEC_ALL_SYNC,
            Self::Text => &RESULT_FMT_TEXT_EXEC_ALL,
        }
    }

    /// 按编译期定长数组写出合并尾部，避免运行时长度 `memcpy@PLT`。
    #[inline(always)]
    fn write_into(self, dst: &mut [u8], pos: usize) -> Option<usize> {
        match self {
            Self::BinarySync => {
                let end = pos.checked_add(RESULT_FMT_BINARY_EXEC_ALL_SYNC.len())?;
                dst.get_mut(pos..end)?
                    .copy_from_slice(&RESULT_FMT_BINARY_EXEC_ALL_SYNC);
                Some(end)
            }
            Self::Binary => {
                let end = pos.checked_add(RESULT_FMT_BINARY_EXEC_ALL.len())?;
                dst.get_mut(pos..end)?
                    .copy_from_slice(&RESULT_FMT_BINARY_EXEC_ALL);
                Some(end)
            }
            Self::TextSync => {
                let end = pos.checked_add(RESULT_FMT_TEXT_EXEC_ALL_SYNC.len())?;
                dst.get_mut(pos..end)?
                    .copy_from_slice(&RESULT_FMT_TEXT_EXEC_ALL_SYNC);
                Some(end)
            }
            Self::Text => {
                let end = pos.checked_add(RESULT_FMT_TEXT_EXEC_ALL.len())?;
                dst.get_mut(pos..end)?
                    .copy_from_slice(&RESULT_FMT_TEXT_EXEC_ALL);
                Some(end)
            }
        }
    }
}

/// 将编译期定长栈缓冲的前 `add` 字节写入 `out`：剩余容量不少于 `N` 时走整块内联向量拷贝并回缩长度，消除运行时 `memcpy@PLT`。
#[inline(always)]
fn append_fixed_pkt<const N: usize>(out: &mut Vec<u8>, pkt: &[u8; N], add: usize) {
    let base = out.len();
    if out.capacity().saturating_sub(base) >= N {
        out.extend_from_slice(pkt);
        out.truncate(base.saturating_add(add));
    } else if let Some(full) = pkt.get(..add) {
        out.extend_from_slice(full);
    }
}

/// 预烘焙定长内联二进制标量参数槽位描述（8 字节）：记录期望参数 OID、定长字节数与在 84 字节预烘焙报文块内的写入偏移。
#[derive(Debug, Clone, Copy)]
pub(crate) struct BakedParamSpec {
    pub(crate) oid: Oid,
    pub(crate) inline_len: u8,
    pub(crate) pkt_offset: u8,
}

impl BakedParamSpec {
    const EMPTY: Self = Self {
        oid: Oid(0),
        inline_len: 0,
        pkt_offset: 0,
    };
}

const BAKED_PKT_CAP: usize = 84;
const BAKED_VAR_PREFIX_CAP: usize = 34;

/// 预备语句 `Bind("", stmt, ..) + Execute("", 0) [+ Sync]` 双层紧凑预烘焙模板（96 字节，1 字节对齐，使 `PreparedStatement <= 192` 字节）：
/// - 第 1 层（定长标量块）：`0..=4` 个定长内联二进制标量且总长 `<= 84` 字节时，单次定长向量拷贝并原地修补载荷；
/// - 第 2 层（变长/NULL/切片/流式 JSON 单遍直写）：`1..=u16::MAX` 个非空二进制参数直接复用 `pkt` 头部预烘焙 `Bind` 前缀、
///   逐参直写 `TxRing` 并在末尾单步回填 4 字节帧长，免除二次长度预扫与 328 字节栈数组清零。
#[derive(Debug, Clone, Copy)]
pub(crate) struct BakedBindTemplate {
    /// 含尾部 `Sync` 的总线字节数；`0` 表示不满足第 1 层定长标量块条件。
    sync_len: u8,
    /// 第 1 层预烘焙参数个数（`0..=4`）。
    param_count: u8,
    /// 第 2 层预烘焙二进制 `Bind` 帧头前缀有效字节数（位于 `pkt[..var_prefix_len]`，`0` 表示未启用，`<= 34`）。
    var_prefix_len: u8,
    /// 第 2 层结果格式是否为统一二进制（`true` 对应 `AllBinary`，`false` 对应 `AllText`）。
    var_res_binary: bool,
    /// 第 1 层前 4 个定长内联二进制标量参数的字节长度。
    fixed_lens: [u8; 4],
    /// 第 1 层前 4 个定长内联二进制标量参数在 `pkt` 中的写入偏移。
    fixed_offsets: [u8; 4],
    /// 第 1 层 84 字节完整报文块（当 `sync_len == 0` 时头部复用存储第 2 层 `Bind` 前缀）。
    pkt: [u8; BAKED_PKT_CAP],
}

struct FixedBakedBuild {
    sync_len: u8,
    param_count: u8,
    specs: [BakedParamSpec; 4],
    pkt: [u8; BAKED_PKT_CAP],
}

impl BakedBindTemplate {
    pub(crate) const DISABLED: Self = Self {
        sync_len: 0,
        param_count: 0,
        var_prefix_len: 0,
        var_res_binary: false,
        fixed_lens: [0; 4],
        fixed_offsets: [0; 4],
        pkt: [0_u8; BAKED_PKT_CAP],
    };

    /// 在 `prepare()` 阶段根据不可变语句名、参数 OID 列表与线协议结果格式一次性构建预烘焙模板。
    pub(crate) fn build(
        statement: &StatementName,
        param_oids: &[Oid],
        result_formats: &ResultFormats,
    ) -> Self {
        let Ok(norm) = normalize_result_formats(result_formats) else {
            return Self::DISABLED;
        };
        let (suffix, res_fmt_bytes_len, var_res_binary) = match norm {
            BindResultFormats::AllBinary => (AllTailKind::BinarySync, 2_usize, true),
            BindResultFormats::AllText => (AllTailKind::TextSync, 0_usize, false),
            BindResultFormats::Columns(..) => return Self::DISABLED,
        };

        let mut out = Self::DISABLED;
        out.var_res_binary = var_res_binary;

        if !param_oids.is_empty()
            && let Ok(cnt_u16) = u16::try_from(param_oids.len())
        {
            if let Some(first) = out.pkt.first_mut() {
                *first = b'B';
            }
            if let Some(after_stmt) = statement.write_fixed_into(&mut out.pkt, 6) {
                let [c0, c1] = cnt_u16.to_be_bytes();
                let meta_end = after_stmt + 7;
                if meta_end <= BAKED_VAR_PREFIX_CAP
                    && let Some(meta_dst) = out.pkt.get_mut(after_stmt..meta_end)
                    && let Ok(vlen) = u8::try_from(meta_end)
                {
                    meta_dst.copy_from_slice(&[0, 0, 1, 0, 1, c0, c1]);
                    out.var_prefix_len = vlen;
                }
            }
        }

        if let Some(fixed) = Self::try_build_fixed(statement, param_oids, suffix, res_fmt_bytes_len)
        {
            out.sync_len = fixed.sync_len;
            out.param_count = fixed.param_count;
            out.fixed_lens = fixed.specs.map(|s| s.inline_len);
            out.fixed_offsets = fixed.specs.map(|s| s.pkt_offset);
            out.pkt = fixed.pkt;
        }
        out
    }

    fn try_build_fixed(
        statement: &StatementName,
        param_oids: &[Oid],
        suffix: AllTailKind,
        res_fmt_bytes_len: usize,
    ) -> Option<FixedBakedBuild> {
        if param_oids.len() > 4 {
            return None;
        }
        let tail_len = EXEC_UNNAMED_ALL_SYNC.len();

        if param_oids.is_empty() {
            let body_len = 8_usize
                .checked_add(statement.as_bytes().len())?
                .checked_add(res_fmt_bytes_len)?;
            let frame_len = frame_length_i32(body_len).ok()?;
            let add = body_len.checked_add(5)?.checked_add(tail_len)?;
            if !(5..=BAKED_PKT_CAP).contains(&add) {
                return None;
            }
            let sync_len = u8::try_from(add).ok()?;
            let [l0, l1, l2, l3] = frame_len.to_be_bytes();
            let mut pkt = [0_u8; BAKED_PKT_CAP];
            *pkt.first_chunk_mut::<6>()? = [b'B', l0, l1, l2, l3, 0];
            let pos = statement.write_fixed_into(&mut pkt, 6)?;
            pkt.get_mut(pos..pos.checked_add(5)?)?
                .copy_from_slice(&[0, 0, 0, 0, 0]);
            if suffix.write_into(&mut pkt, pos + 5) != Some(add) {
                return None;
            }
            return Some(FixedBakedBuild {
                sync_len,
                param_count: 0,
                specs: [BakedParamSpec::EMPTY; 4],
                pkt,
            });
        }

        let mut specs = [BakedParamSpec::EMPTY; 4];
        let mut values_bytes_len = 0_usize;
        for (slot, &oid) in specs.iter_mut().zip(param_oids.iter()) {
            let inline_len = oid.fixed_inline_wire_len()?;
            values_bytes_len = values_bytes_len
                .checked_add(4)?
                .checked_add(usize::from(inline_len))?;
            *slot = BakedParamSpec {
                oid,
                inline_len,
                pkt_offset: 0,
            };
        }

        let param_count = u8::try_from(param_oids.len()).ok()?;
        let body_len = statement
            .as_bytes()
            .len()
            .checked_add(10)?
            .checked_add(values_bytes_len)?
            .checked_add(res_fmt_bytes_len)?;
        let frame_len = frame_length_i32(body_len).ok()?;
        let add = body_len.checked_add(5)?.checked_add(tail_len)?;
        if !(5..=BAKED_PKT_CAP).contains(&add) {
            return None;
        }
        let sync_len = u8::try_from(add).ok()?;
        let [l0, l1, l2, l3] = frame_len.to_be_bytes();
        let mut pkt = [0_u8; BAKED_PKT_CAP];
        *pkt.first_chunk_mut::<6>()? = [b'B', l0, l1, l2, l3, 0];
        let mut pos = statement.write_fixed_into(&mut pkt, 6)?;
        pkt.get_mut(pos..pos.checked_add(7)?)?
            .copy_from_slice(&[0, 0, 1, 0, 1, 0, param_count]);
        pos += 7;
        for spec in specs.get_mut(..param_oids.len())? {
            pkt.get_mut(pos..pos.checked_add(4)?)?
                .copy_from_slice(&[0, 0, 0, spec.inline_len]);
            pos += 4;
            spec.pkt_offset = u8::try_from(pos).ok()?;
            pos = pos.checked_add(usize::from(spec.inline_len))?;
        }
        if suffix.write_into(&mut pkt, pos) != Some(add) {
            return None;
        }
        Some(FixedBakedBuild {
            sync_len,
            param_count,
            specs,
            pkt,
        })
    }

    #[inline(always)]
    fn total_fixed_param_bytes(&self) -> usize {
        let [l0, l1, l2, l3] = self.fixed_lens;
        usize::from(l0) + usize::from(l1) + usize::from(l2) + usize::from(l3)
    }

    #[inline(always)]
    fn fixed_specs(&self, expected_oids: &[Oid]) -> [BakedParamSpec; 4] {
        let [l0, l1, l2, l3] = self.fixed_lens;
        let [p0, p1, p2, p3] = self.fixed_offsets;
        let o0 = expected_oids.first().copied().unwrap_or(Oid(0));
        let o1 = expected_oids.get(1).copied().unwrap_or(Oid(0));
        let o2 = expected_oids.get(2).copied().unwrap_or(Oid(0));
        let o3 = expected_oids.get(3).copied().unwrap_or(Oid(0));
        [
            BakedParamSpec {
                oid: o0,
                inline_len: l0,
                pkt_offset: p0,
            },
            BakedParamSpec {
                oid: o1,
                inline_len: l1,
                pkt_offset: p1,
            },
            BakedParamSpec {
                oid: o2,
                inline_len: l2,
                pkt_offset: p2,
            },
            BakedParamSpec {
                oid: o3,
                inline_len: l3,
                pkt_offset: p3,
            },
        ]
    }

    /// 尝试单步执行参数类型校验、模板向量直写或单遍变长直写；未命中预烘焙条件时返回 `None` 零副作用回退慢路径。
    #[inline(always)]
    pub(crate) fn try_encode_staged(
        &self,
        out: &mut Vec<u8>,
        staged_read_offset: Option<usize>,
        expected_oids: &[Oid],
        params: &[Parameter<'_>],
        with_sync: bool,
        max_bytes: usize,
    ) -> Option<Result<bool, Error>> {
        if self.sync_len != 0 {
            let sync_len = usize::from(self.sync_len);
            let add = if with_sync {
                sync_len
            } else {
                sync_len.saturating_sub(5)
            };
            let [s0, s1, s2, s3] = self.fixed_specs(expected_oids);
            let total_param_bytes = self.total_fixed_param_bytes();
            match self.param_count {
                0 => {
                    if !params.is_empty() {
                        return Some(Err(Error::InvalidInput(
                            "parameter count does not match prepared statement",
                        )));
                    }
                    return Some(
                        write_baked_pkt_base(out, staged_read_offset, &self.pkt, add, 0, max_bytes)
                            .map(|opt| opt.is_some()),
                    );
                }
                1 => {
                    let [p0] = params else {
                        return Some(Err(Error::InvalidInput(
                            "parameter count does not match prepared statement",
                        )));
                    };
                    if let Some(b0) = p0.fast_fixed_inline(s0.oid, s0.inline_len) {
                        return Some(
                            write_baked_pkt_base(
                                out,
                                staged_read_offset,
                                &self.pkt,
                                add,
                                total_param_bytes,
                                max_bytes,
                            )
                            .map(|opt| {
                                if let Some(base) = opt {
                                    patch_baked_param(out, base, s0, b0);
                                    true
                                } else {
                                    false
                                }
                            }),
                        );
                    }
                }
                2 => {
                    let [p0, p1] = params else {
                        return Some(Err(Error::InvalidInput(
                            "parameter count does not match prepared statement",
                        )));
                    };
                    if let (Some(b0), Some(b1)) = (
                        p0.fast_fixed_inline(s0.oid, s0.inline_len),
                        p1.fast_fixed_inline(s1.oid, s1.inline_len),
                    ) {
                        return Some(
                            write_baked_pkt_base(
                                out,
                                staged_read_offset,
                                &self.pkt,
                                add,
                                total_param_bytes,
                                max_bytes,
                            )
                            .map(|opt| {
                                if let Some(base) = opt {
                                    patch_baked_param(out, base, s0, b0);
                                    patch_baked_param(out, base, s1, b1);
                                    true
                                } else {
                                    false
                                }
                            }),
                        );
                    }
                }
                3 => {
                    let [p0, p1, p2] = params else {
                        return Some(Err(Error::InvalidInput(
                            "parameter count does not match prepared statement",
                        )));
                    };
                    if let (Some(b0), Some(b1), Some(b2)) = (
                        p0.fast_fixed_inline(s0.oid, s0.inline_len),
                        p1.fast_fixed_inline(s1.oid, s1.inline_len),
                        p2.fast_fixed_inline(s2.oid, s2.inline_len),
                    ) {
                        return Some(
                            write_baked_pkt_base(
                                out,
                                staged_read_offset,
                                &self.pkt,
                                add,
                                total_param_bytes,
                                max_bytes,
                            )
                            .map(|opt| {
                                if let Some(base) = opt {
                                    patch_baked_param(out, base, s0, b0);
                                    patch_baked_param(out, base, s1, b1);
                                    patch_baked_param(out, base, s2, b2);
                                    true
                                } else {
                                    false
                                }
                            }),
                        );
                    }
                }
                4 => {
                    let [p0, p1, p2, p3] = params else {
                        return Some(Err(Error::InvalidInput(
                            "parameter count does not match prepared statement",
                        )));
                    };
                    if let (Some(b0), Some(b1), Some(b2), Some(b3)) = (
                        p0.fast_fixed_inline(s0.oid, s0.inline_len),
                        p1.fast_fixed_inline(s1.oid, s1.inline_len),
                        p2.fast_fixed_inline(s2.oid, s2.inline_len),
                        p3.fast_fixed_inline(s3.oid, s3.inline_len),
                    ) {
                        return Some(
                            write_baked_pkt_base(
                                out,
                                staged_read_offset,
                                &self.pkt,
                                add,
                                total_param_bytes,
                                max_bytes,
                            )
                            .map(|opt| {
                                if let Some(base) = opt {
                                    patch_baked_param(out, base, s0, b0);
                                    patch_baked_param(out, base, s1, b1);
                                    patch_baked_param(out, base, s2, b2);
                                    patch_baked_param(out, base, s3, b3);
                                    true
                                } else {
                                    false
                                }
                            }),
                        );
                    }
                }
                _ => {}
            }
        }
        if self.var_prefix_len != 0 {
            return self.try_encode_var_binary_staged(
                out,
                staged_read_offset,
                expected_oids,
                params,
                with_sync,
                max_bytes,
            );
        }
        None
    }

    #[inline]
    fn try_encode_var_binary_staged(
        &self,
        out: &mut Vec<u8>,
        staged_read_offset: Option<usize>,
        expected_oids: &[Oid],
        params: &[Parameter<'_>],
        with_sync: bool,
        max_bytes: usize,
    ) -> Option<Result<bool, Error>> {
        if params.len() != expected_oids.len() {
            return Some(Err(Error::InvalidInput(
                "parameter count does not match prepared statement",
            )));
        }
        let mut all_binary = true;
        for (idx, (param, &expected)) in params.iter().zip(expected_oids.iter()).enumerate() {
            let actual = param.oid();
            if actual != expected {
                return Some(Err(Error::ParameterType {
                    position: idx + 1,
                    expected,
                    actual,
                }));
            }
            if param.format() != crate::types::Format::Binary {
                all_binary = false;
            }
        }
        if !all_binary {
            return None;
        }
        Some(self.encode_var_binary_into(out, staged_read_offset, params, with_sync, max_bytes))
    }

    #[inline]
    fn encode_var_binary_into(
        &self,
        out: &mut Vec<u8>,
        staged_read_offset: Option<usize>,
        params: &[Parameter<'_>],
        with_sync: bool,
        max_bytes: usize,
    ) -> Result<bool, Error> {
        let suffix = match (self.var_res_binary, with_sync) {
            (true, true) => AllTailKind::BinarySync,
            (true, false) => AllTailKind::Binary,
            (false, true) => AllTailKind::TextSync,
            (false, false) => AllTailKind::Text,
        };
        let suffix_bytes = suffix.as_slice();
        let prefix_len = usize::from(self.var_prefix_len);
        let min_wire = prefix_len
            .saturating_add(params.len().saturating_mul(4))
            .saturating_add(suffix_bytes.len());
        if min_wire > max_bytes {
            return Err(Error::Limit("frontend request exceeds max_request_len"));
        }
        let (read_offset, allow_buffer_full) = match staged_read_offset {
            Some(off) => (off, true),
            None => (0, false),
        };
        let base = out.len();
        let unsent_before = base.saturating_sub(read_offset);
        if unsent_before.saturating_add(min_wire) > max_bytes {
            if allow_buffer_full && unsent_before > 0 {
                return Ok(false);
            }
            return Err(Error::Limit("frontend request exceeds max_request_len"));
        }

        let mut max_payload_rem = max_bytes.saturating_sub(min_wire);
        reserve_additional(out, min_wire.saturating_add(32).min(max_bytes))?;
        let mut guard = DropGuard::new(out, |b| b.truncate(base));

        if let Some(prefix_arr) = self.pkt.first_chunk::<BAKED_VAR_PREFIX_CAP>()
            && guard.capacity().saturating_sub(base) >= BAKED_VAR_PREFIX_CAP
        {
            guard.extend_from_slice(prefix_arr);
            guard.truncate(base + prefix_len);
        } else if let Some(prefix) = self.pkt.get(..prefix_len) {
            guard.extend_from_slice(prefix);
        }

        let mut payload_copied = 0_usize;
        for param in params {
            let written = param.write_wire_value_bounded(&mut guard, max_payload_rem)?;
            max_payload_rem = max_payload_rem.saturating_sub(written);
            payload_copied = payload_copied.saturating_add(written);
        }

        reserve_additional(&mut guard, suffix_bytes.len())?;
        guard.extend_from_slice(suffix_bytes);

        let added = guard.len().saturating_sub(base);
        if added > max_bytes {
            return Err(Error::Limit("frontend request exceeds max_request_len"));
        }
        let total_unsent = unsent_before
            .checked_add(added)
            .ok_or_else(|| Error::Limit("frontend message length overflow"))?;
        if total_unsent > max_bytes {
            if allow_buffer_full && unsent_before > 0 {
                return Ok(false);
            }
            return Err(Error::Limit("frontend request exceeds max_request_len"));
        }

        let exec_tail_len = if with_sync {
            EXEC_UNNAMED_ALL_SYNC.len()
        } else {
            EXEC_UNNAMED_ALL.len()
        };
        let bind_body_len = added.saturating_sub(5 + exec_tail_len);
        let frame_len = frame_length_i32(bind_body_len)?;
        if let Some(len_slot) = guard
            .get_mut(base + 1..base + 5)
            .and_then(<[u8]>::first_chunk_mut::<4>)
        {
            *len_slot = frame_len.to_be_bytes();
        }
        let _ = DropGuard::dismiss(guard);
        record_parameter_copy(payload_copied);
        Ok(true)
    }
}

#[inline(always)]
fn patch_baked_param(out: &mut [u8], base: usize, spec: BakedParamSpec, src: &[u8; 16]) {
    let off = base + usize::from(spec.pkt_offset);
    match spec.inline_len {
        4 => {
            if let (Some(dst), Some(val)) = (
                out.get_mut(off..off + 4)
                    .and_then(<[u8]>::first_chunk_mut::<4>),
                src.first_chunk::<4>(),
            ) {
                *dst = *val;
            }
        }
        8 => {
            if let (Some(dst), Some(val)) = (
                out.get_mut(off..off + 8)
                    .and_then(<[u8]>::first_chunk_mut::<8>),
                src.first_chunk::<8>(),
            ) {
                *dst = *val;
            }
        }
        1 => {
            if let (Some(dst), Some(&val)) = (out.get_mut(off), src.first()) {
                *dst = val;
            }
        }
        2 => {
            if let (Some(dst), Some(val)) = (
                out.get_mut(off..off + 2)
                    .and_then(<[u8]>::first_chunk_mut::<2>),
                src.first_chunk::<2>(),
            ) {
                *dst = *val;
            }
        }
        16 => {
            if let Some(dst) = out
                .get_mut(off..off + 16)
                .and_then(<[u8]>::first_chunk_mut::<16>)
            {
                *dst = *src;
            }
        }
        6 => {
            if let (Some(dst), Some(val)) = (
                out.get_mut(off..off + 6)
                    .and_then(<[u8]>::first_chunk_mut::<6>),
                src.first_chunk::<6>(),
            ) {
                *dst = *val;
            }
        }
        12 => {
            if let (Some(dst), Some(val)) = (
                out.get_mut(off..off + 12)
                    .and_then(<[u8]>::first_chunk_mut::<12>),
                src.first_chunk::<12>(),
            ) {
                *dst = *val;
            }
        }
        _ => {}
    }
}

#[inline(always)]
fn write_baked_pkt_base(
    out: &mut Vec<u8>,
    staged_read_offset: Option<usize>,
    pkt: &[u8; BAKED_PKT_CAP],
    add: usize,
    param_bytes: usize,
    max_bytes: usize,
) -> Result<Option<usize>, Error> {
    if !check_stage_budget(out, staged_read_offset, add, max_bytes)? {
        return Ok(None);
    }
    let base = out.len();
    if out.capacity().saturating_sub(base) >= BAKED_PKT_CAP {
        out.extend_from_slice(pkt);
        out.truncate(base + add);
    } else {
        write_baked_pkt_grow(out, pkt, add)?;
    }
    record_parameter_copy(param_bytes);
    Ok(Some(base))
}

#[cold]
#[inline(never)]
fn write_baked_pkt_grow(
    out: &mut Vec<u8>,
    pkt: &[u8; BAKED_PKT_CAP],
    add: usize,
) -> Result<(), Error> {
    reserve_additional(out, add)?;
    if let Some(full) = pkt.get(..add) {
        out.extend_from_slice(full);
    }
    Ok(())
}

/// 按编译期定长块（8 字节或 16 字节）写出内联二进制标量载荷，消除运行时长度 `memcpy@PLT`。
#[inline(always)]
fn write_inline_16_into(dst: &mut [u8], pos: usize, len: usize, src: &[u8; 16]) -> Option<usize> {
    if len <= 8
        && let (Some(out), Some(chunk)) = (
            dst.get_mut(pos..pos.checked_add(8)?),
            src.first_chunk::<8>(),
        )
    {
        out.copy_from_slice(chunk);
        return Some(pos + len);
    }
    if let Some(out) = dst.get_mut(pos..pos.checked_add(16)?) {
        out.copy_from_slice(src);
        return Some(pos + len);
    }
    let end = pos.checked_add(len)?;
    dst.get_mut(pos..end)?.copy_from_slice(src.get(..len)?);
    Some(end)
}

#[inline(always)]
fn fast_param_wire_slice<'a>(
    param: &'a Parameter<'a>,
) -> Option<(crate::types::Format, Option<&'a [u8]>, bool)> {
    if let Some((fmt, maybe_bytes)) = param.fast_wire_slice() {
        Some((fmt, maybe_bytes, false))
    } else {
        param
            .fast_version1_slice()
            .map(|bytes| (crate::types::Format::Binary, Some(bytes), true))
    }
}

/// 零分配、编译期单态化的 `Bind` 头尾封装契约，供单发 `Bind` 与合并 `Bind + Execute (+ Sync)` 共享全部参数编码内核。
trait BindEnvelope: Copy {
    fn portal_statement_len(self) -> Option<usize>;
    fn res_fmt_bytes_len(self) -> usize;
    fn extra_tail_len(self) -> usize;
    fn frame_overflow_msg(self) -> &'static str;
    fn check_budget(self, out: &[u8], add: usize) -> Result<bool, Error>;
    fn can_assemble_fixed(self) -> bool;
    fn write_fixed_prefix(self, pkt: &mut [u8], frame_len: [u8; 4]) -> Option<usize>;
    fn write_fixed_suffix(self, pkt: &mut [u8], pos: usize) -> Option<usize>;
    fn push_prefix(self, out: &mut Vec<u8>, frame_len: [u8; 4]);
    fn push_suffix(self, out: &mut Vec<u8>);
}

#[derive(Clone, Copy)]
struct FusedPreparedEnvelope<'a> {
    staged_read_offset: Option<usize>,
    statement: &'a StatementName,
    normalized_res_fmts: BindResultFormats<'a>,
    res_fmt_bytes_len: usize,
    all_tail: Option<AllTailKind>,
    tail: &'static [u8],
    max_bytes: usize,
}

impl BindEnvelope for FusedPreparedEnvelope<'_> {
    #[inline(always)]
    fn portal_statement_len(self) -> Option<usize> {
        Some(self.statement.as_bytes().len())
    }

    #[inline(always)]
    fn res_fmt_bytes_len(self) -> usize {
        self.res_fmt_bytes_len
    }

    #[inline(always)]
    fn extra_tail_len(self) -> usize {
        self.tail.len()
    }

    #[inline(always)]
    fn frame_overflow_msg(self) -> &'static str {
        "Bind+Execute frame overflow"
    }

    #[inline(always)]
    fn check_budget(self, out: &[u8], add: usize) -> Result<bool, Error> {
        check_stage_budget(out, self.staged_read_offset, add, self.max_bytes)
    }

    #[inline(always)]
    fn can_assemble_fixed(self) -> bool {
        self.all_tail.is_some()
    }

    #[inline(always)]
    fn write_fixed_prefix(self, pkt: &mut [u8], [fl0, fl1, fl2, fl3]: [u8; 4]) -> Option<usize> {
        *pkt.first_chunk_mut::<6>()? = [b'B', fl0, fl1, fl2, fl3, 0];
        self.statement.write_fixed_into(pkt, 6)
    }

    #[inline(always)]
    fn write_fixed_suffix(self, pkt: &mut [u8], pos: usize) -> Option<usize> {
        self.all_tail?.write_into(pkt, pos)
    }

    #[inline(always)]
    fn push_prefix(self, out: &mut Vec<u8>, [fl0, fl1, fl2, fl3]: [u8; 4]) {
        out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3, 0]);
        out.extend_from_slice(self.statement.as_bytes());
    }

    #[inline(always)]
    fn push_suffix(self, out: &mut Vec<u8>) {
        if let Some(suffix) = self.all_tail {
            out.extend_from_slice(suffix.as_slice());
        } else {
            write_bind_result_formats(out, self.normalized_res_fmts);
            out.extend_from_slice(self.tail);
        }
    }
}

#[derive(Clone, Copy)]
struct StandaloneBindEnvelope<'a> {
    portal_bytes: &'a [u8],
    statement_bytes: &'a [u8],
    res_fmts: BindResultFormats<'a>,
    res_fmt_bytes_len: usize,
    max_bytes: usize,
}

impl BindEnvelope for StandaloneBindEnvelope<'_> {
    #[inline(always)]
    fn portal_statement_len(self) -> Option<usize> {
        self.portal_bytes
            .len()
            .checked_add(self.statement_bytes.len())
    }

    #[inline(always)]
    fn res_fmt_bytes_len(self) -> usize {
        self.res_fmt_bytes_len
    }

    #[inline(always)]
    fn extra_tail_len(self) -> usize {
        0
    }

    #[inline(always)]
    fn frame_overflow_msg(self) -> &'static str {
        "Bind frame overflow"
    }

    #[inline(always)]
    fn check_budget(self, out: &[u8], add: usize) -> Result<bool, Error> {
        let _ = ensure_budget(out, add, self.max_bytes)?;
        Ok(true)
    }

    #[inline(always)]
    fn can_assemble_fixed(self) -> bool {
        !matches!(self.res_fmts, BindResultFormats::Columns(..))
    }

    #[inline(always)]
    fn write_fixed_prefix(self, pkt: &mut [u8], [fl0, fl1, fl2, fl3]: [u8; 4]) -> Option<usize> {
        *pkt.first_chunk_mut::<5>()? = [b'B', fl0, fl1, fl2, fl3];
        let portal_end = 5_usize.checked_add(self.portal_bytes.len())?;
        pkt.get_mut(5..portal_end)?
            .copy_from_slice(self.portal_bytes);
        let stmt_start = portal_end.checked_add(1)?;
        let stmt_end = stmt_start.checked_add(self.statement_bytes.len())?;
        pkt.get_mut(stmt_start..stmt_end)?
            .copy_from_slice(self.statement_bytes);
        Some(stmt_end)
    }

    #[inline(always)]
    fn write_fixed_suffix(self, pkt: &mut [u8], pos: usize) -> Option<usize> {
        write_bind_result_formats_fixed(pkt, pos, self.res_fmts)
    }

    #[inline(always)]
    fn push_prefix(self, out: &mut Vec<u8>, [fl0, fl1, fl2, fl3]: [u8; 4]) {
        out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3]);
        out.extend_from_slice(self.portal_bytes);
        out.push(0);
        out.extend_from_slice(self.statement_bytes);
    }

    #[inline(always)]
    fn push_suffix(self, out: &mut Vec<u8>) {
        write_bind_result_formats(out, self.res_fmts);
    }
}

#[inline]
fn encode_bind_core<E: BindEnvelope>(
    out: &mut Vec<u8>,
    env: E,
    params: &[Parameter<'_>],
) -> Result<bool, Error> {
    // 零循环快路径 1：无参数绑定。
    if params.is_empty() {
        // 载荷结构：游标名 + NUL(1) + 语句名 + NUL(1) + 参数格式数(2) + 参数个数(2) + 结果格式数(2) + 结果格式段。
        let body_len = env
            .portal_statement_len()
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(env.res_fmt_bytes_len()))
            .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
        let frame_len = frame_length_i32(body_len)?;
        let add = body_len
            .checked_add(5)
            .and_then(|n| n.checked_add(env.extra_tail_len()))
            .ok_or_else(|| Error::Limit(env.frame_overflow_msg()))?;
        if !env.check_budget(out, add)? {
            return Ok(false);
        }
        reserve_additional(out, add)?;

        let frame_len_bytes = frame_len.to_be_bytes();
        if env.can_assemble_fixed() && add <= 64 {
            // 单缓存行（64 B）定长块拼装并整块落盘，全程零运行时长度 memcpy@PLT。
            let mut pkt = [0_u8; 64];
            let assembled = env
                .write_fixed_prefix(&mut pkt, frame_len_bytes)
                .and_then(|pos| {
                    let after_zeros = pos.checked_add(5)?;
                    pkt.get_mut(pos..after_zeros)?
                        .copy_from_slice(&[0, 0, 0, 0, 0]);
                    env.write_fixed_suffix(&mut pkt, after_zeros)
                });
            if assembled == Some(add) {
                append_fixed_pkt(out, &pkt, add);
                return Ok(true);
            }
        }
        env.push_prefix(out, frame_len_bytes);
        out.extend_from_slice(&[0, 0, 0, 0, 0]);
        env.push_suffix(out);
        return Ok(true);
    }

    // 零循环快路径 2：单参数内联标量 / 借用切片 / 零拷贝 v1 前缀类型 / NULL（覆盖绝大多数 OLTP 点查与按主键写）。
    if let [param] = params
        && let Some((fmt, maybe_bytes, has_v1_prefix)) = fast_param_wire_slice(param)
    {
        let (val_len_i32, payload_len) = match maybe_bytes {
            None => (-1_i32, 0_usize),
            Some(bytes) => {
                let total_payload = if has_v1_prefix {
                    bytes
                        .len()
                        .checked_add(1)
                        .ok_or_else(|| Error::Limit("Bind parameter value exceeds i32::MAX"))?
                } else {
                    bytes.len()
                };
                let len_i32 = i32::try_from(total_payload)
                    .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                (len_i32, total_payload)
            }
        };
        let [vl0, vl1, vl2, vl3] = val_len_i32.to_be_bytes();
        let meta_bin = [0, 0, 1, 0, 1, 0, 1, vl0, vl1, vl2, vl3];
        let meta_txt = [0, 0, 0, 0, 1, vl0, vl1, vl2, vl3];
        // 文本格式参数在协议中以 numPFormats=0 表达（9 字节元数据），二进制单参以 numPFormats=1, fmt=1 表达（11 字节元数据）。
        let (base_body_len, meta): (usize, &[u8]) = match fmt {
            crate::types::Format::Text => (12, &meta_txt),
            crate::types::Format::Binary => (14, &meta_bin),
        };
        let body_len = env
            .portal_statement_len()
            .and_then(|n| n.checked_add(base_body_len))
            .and_then(|n| n.checked_add(payload_len))
            .and_then(|n| n.checked_add(env.res_fmt_bytes_len()))
            .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
        let frame_len = frame_length_i32(body_len)?;
        let add = body_len
            .checked_add(5)
            .and_then(|n| n.checked_add(env.extra_tail_len()))
            .ok_or_else(|| Error::Limit(env.frame_overflow_msg()))?;
        if !env.check_budget(out, add)? {
            return Ok(false);
        }
        reserve_additional(out, add)?;

        let frame_len_bytes = frame_len.to_be_bytes();
        if env.can_assemble_fixed() && add <= 64 {
            // 单缓存行（64 B）定长块拼装标量/UUID/短串单参点查：内联标量全程零运行时 memcpy@PLT。
            let mut pkt = [0_u8; 64];
            let assembled = env
                .write_fixed_prefix(&mut pkt, frame_len_bytes)
                .and_then(|pos| {
                    let meta_end = pos.checked_add(meta.len())?;
                    pkt.get_mut(pos..meta_end)?.copy_from_slice(meta);
                    Some(meta_end)
                })
                .and_then(|pos| {
                    if let Some((inline_len, inline_buf)) = param.fast_inline_binary() {
                        write_inline_16_into(&mut pkt, pos, inline_len, inline_buf)
                    } else if let Some(bytes) = maybe_bytes {
                        let end = pos.checked_add(payload_len)?;
                        let dst = pkt.get_mut(pos..end)?;
                        if has_v1_prefix {
                            let (ver, body) = dst.split_first_mut()?;
                            *ver = 1;
                            body.copy_from_slice(bytes);
                        } else {
                            dst.copy_from_slice(bytes);
                        }
                        Some(end)
                    } else {
                        Some(pos)
                    }
                })
                .and_then(|pos| env.write_fixed_suffix(&mut pkt, pos));
            if assembled == Some(add) {
                append_fixed_pkt(out, &pkt, add);
                record_parameter_copy(payload_len);
                return Ok(true);
            }
        }
        env.push_prefix(out, frame_len_bytes);
        out.extend_from_slice(meta);
        if let Some(bytes) = maybe_bytes {
            if has_v1_prefix {
                out.push(1);
            }
            out.extend_from_slice(bytes);
            record_parameter_copy(payload_len);
        }
        env.push_suffix(out);
        return Ok(true);
    }

    encode_bind_core_multi(out, env, params)
}

/// 通用多参路径：首遍扫描缓存前 8 项切片与格式，消除二次 `Parameter` 派发与栈双拷。
#[inline(never)]
fn encode_bind_core_multi<E: BindEnvelope>(
    out: &mut Vec<u8>,
    env: E,
    params: &[Parameter<'_>],
) -> Result<bool, Error> {
    let param_count = u16::try_from(params.len())
        .map_err(|_| Error::Limit("Bind parameter count exceeds u16::MAX"))?;

    // 最多缓存 8 个常见多参切片与长度，首遍校验后直接直写输出缓冲，免去二次枚举分派与临时栈拷贝。
    const STACK_PARAMS: usize = 8;
    let mut cached_slices: [(Option<&[u8]>, i32, bool); STACK_PARAMS] =
        [(None, -1, false); STACK_PARAMS];
    let mut cached_fmts: [crate::types::Format; STACK_PARAMS] =
        [crate::types::Format::Binary; STACK_PARAMS];
    let use_cache = params.len() <= STACK_PARAMS;

    let mut first_format: Option<crate::types::Format> = None;
    let mut uniform = true;
    let mut all_fast = true;
    let mut values_bytes_len = 0_usize;
    let mut payload_copied = 0_usize;
    for (idx, param) in params.iter().enumerate() {
        values_bytes_len = values_bytes_len
            .checked_add(4)
            .ok_or_else(|| Error::Limit("Bind parameter section overflow"))?;
        let Some((fmt, maybe_bytes, has_v1_prefix)) = fast_param_wire_slice(param) else {
            all_fast = false;
            break;
        };
        let (len_i32, enc_len) = match maybe_bytes {
            Some(bytes) => {
                let len = if has_v1_prefix {
                    bytes
                        .len()
                        .checked_add(1)
                        .ok_or_else(|| Error::Limit("Bind parameter value exceeds i32::MAX"))?
                } else {
                    bytes.len()
                };
                let len_i32 = i32::try_from(len)
                    .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                (len_i32, len)
            }
            None => (-1_i32, 0_usize),
        };
        match first_format {
            None => first_format = Some(fmt),
            Some(f) if f != fmt => uniform = false,
            Some(_) => {}
        }
        values_bytes_len = values_bytes_len
            .checked_add(enc_len)
            .ok_or_else(|| Error::Limit("Bind parameter section overflow"))?;
        payload_copied = payload_copied.saturating_add(enc_len);
        if use_cache {
            if let Some(slot) = cached_slices.get_mut(idx) {
                *slot = (maybe_bytes, len_i32, has_v1_prefix);
            }
            if let Some(slot) = cached_fmts.get_mut(idx) {
                *slot = fmt;
            }
        }
    }
    if !all_fast {
        return encode_bind_core_complex(out, env, params, param_count);
    }

    let uniform_format = uniform.then_some(first_format).flatten();
    let format_count: u16 = match uniform_format {
        Some(crate::types::Format::Text) => 0,
        Some(crate::types::Format::Binary) => 1,
        None => param_count,
    };
    let fmt_bytes_len = usize::from(format_count) * 2;
    let body_len = env
        .portal_statement_len()
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(fmt_bytes_len))
        .and_then(|n| n.checked_add(values_bytes_len))
        .and_then(|n| n.checked_add(env.res_fmt_bytes_len()))
        .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .and_then(|n| n.checked_add(env.extra_tail_len()))
        .ok_or_else(|| Error::Limit(env.frame_overflow_msg()))?;
    if !env.check_budget(out, add)? {
        return Ok(false);
    }
    reserve_additional(out, add)?;

    let frame_len_bytes = frame_len.to_be_bytes();
    let [fc0, fc1] = format_count.to_be_bytes();
    if use_cache && env.can_assemble_fixed() && add <= 128 {
        // 双缓存行（128 B）定长块拼装常见 2~4 标量多参 OLTP 报文：语句名、内联标量、合并尾部与落盘均免运行时 memcpy@PLT。
        let mut pkt = [0_u8; 128];
        let mut pos_opt = env
            .write_fixed_prefix(&mut pkt, frame_len_bytes)
            .and_then(|pos| {
                let end = pos.checked_add(3)?;
                pkt.get_mut(pos..end)?.copy_from_slice(&[0, fc0, fc1]);
                Some(end)
            });
        if let Some(mut pos) = pos_opt {
            match uniform_format {
                Some(crate::types::Format::Text) => {}
                Some(crate::types::Format::Binary) => {
                    pos_opt = pos.checked_add(2).and_then(|end| {
                        pkt.get_mut(pos..end)?.copy_from_slice(&[0, 1]);
                        Some(end)
                    });
                }
                None => {
                    for &fmt in cached_fmts.get(..params.len()).unwrap_or_default() {
                        let bytes = fmt.code().to_be_bytes();
                        let Some(end) = pos.checked_add(2) else {
                            pos_opt = None;
                            break;
                        };
                        let Some(dst) = pkt.get_mut(pos..end) else {
                            pos_opt = None;
                            break;
                        };
                        dst.copy_from_slice(&bytes);
                        pos = end;
                    }
                    if pos_opt.is_some() {
                        pos_opt = Some(pos);
                    }
                }
            }
        }
        if let Some(pos) = pos_opt {
            let cnt = param_count.to_be_bytes();
            pos_opt = pos.checked_add(2).and_then(|end| {
                pkt.get_mut(pos..end)?.copy_from_slice(&cnt);
                Some(end)
            });
        }
        if let Some(mut pos) = pos_opt {
            for (param, &(maybe_bytes, len_i32, has_v1_prefix)) in params
                .iter()
                .zip(cached_slices.get(..params.len()).unwrap_or_default())
            {
                let len_bytes = len_i32.to_be_bytes();
                let Some(len_end) = pos.checked_add(4) else {
                    pos_opt = None;
                    break;
                };
                let Some(len_dst) = pkt.get_mut(pos..len_end) else {
                    pos_opt = None;
                    break;
                };
                len_dst.copy_from_slice(&len_bytes);
                pos = len_end;
                if let Some((inline_len, inline_buf)) = param.fast_inline_binary() {
                    let Some(next) = write_inline_16_into(&mut pkt, pos, inline_len, inline_buf)
                    else {
                        pos_opt = None;
                        break;
                    };
                    pos = next;
                } else {
                    if has_v1_prefix {
                        let Some(ver) = pkt.get_mut(pos) else {
                            pos_opt = None;
                            break;
                        };
                        *ver = 1;
                        let Some(next) = pos.checked_add(1) else {
                            pos_opt = None;
                            break;
                        };
                        pos = next;
                    }
                    if let Some(bytes) = maybe_bytes {
                        let Some(end) = pos.checked_add(bytes.len()) else {
                            pos_opt = None;
                            break;
                        };
                        let Some(dst) = pkt.get_mut(pos..end) else {
                            pos_opt = None;
                            break;
                        };
                        dst.copy_from_slice(bytes);
                        pos = end;
                    }
                }
            }
            if pos_opt.is_some() {
                pos_opt = env.write_fixed_suffix(&mut pkt, pos);
            }
        }
        if pos_opt == Some(add) {
            append_fixed_pkt(out, &pkt, add);
            record_parameter_copy(payload_copied);
            return Ok(true);
        }
    }

    let start = out.len();
    let mut packet = DropGuard::new(out, |b| b.truncate(start));
    env.push_prefix(&mut packet, frame_len_bytes);
    packet.extend_from_slice(&[0, fc0, fc1]);
    match uniform_format {
        Some(crate::types::Format::Text) => {}
        Some(crate::types::Format::Binary) => packet.extend_from_slice(&[0, 1]),
        None if use_cache => {
            for &fmt in cached_fmts.get(..params.len()).unwrap_or_default() {
                packet.extend_from_slice(&fmt.code().to_be_bytes());
            }
        }
        None => {
            for param in params {
                packet.extend_from_slice(&param.format().code().to_be_bytes());
            }
        }
    }
    packet.extend_from_slice(&param_count.to_be_bytes());
    if use_cache {
        for &(maybe_bytes, len_i32, has_v1_prefix) in
            cached_slices.get(..params.len()).unwrap_or_default()
        {
            if has_v1_prefix {
                let [l0, l1, l2, l3] = len_i32.to_be_bytes();
                packet.extend_from_slice(&[l0, l1, l2, l3, 1]);
                if let Some(bytes) = maybe_bytes {
                    packet.extend_from_slice(bytes);
                }
            } else {
                packet.extend_from_slice(&len_i32.to_be_bytes());
                if let Some(bytes) = maybe_bytes {
                    packet.extend_from_slice(bytes);
                }
            }
        }
    } else {
        for param in params {
            if let Some((_, maybe_bytes, has_v1_prefix)) = fast_param_wire_slice(param) {
                match maybe_bytes {
                    Some(bytes) if has_v1_prefix => {
                        let total = bytes
                            .len()
                            .checked_add(1)
                            .ok_or_else(|| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                        let len_i32 = i32::try_from(total)
                            .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                        let [l0, l1, l2, l3] = len_i32.to_be_bytes();
                        packet.extend_from_slice(&[l0, l1, l2, l3, 1]);
                        packet.extend_from_slice(bytes);
                    }
                    Some(bytes) => {
                        let len_i32 = i32::try_from(bytes.len())
                            .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                        packet.extend_from_slice(&len_i32.to_be_bytes());
                        packet.extend_from_slice(bytes);
                    }
                    None => packet.extend_from_slice(&(-1_i32).to_be_bytes()),
                }
            }
        }
    }
    env.push_suffix(&mut packet);
    let _ = DropGuard::dismiss(packet);
    record_parameter_copy(payload_copied);
    Ok(true)
}

/// 含一维借用数组或复合参数时的冷回退路径：用栈长缓存避免对复杂参数重复计算 `encoded_len`。
#[cold]
#[inline(never)]
fn encode_bind_core_complex<E: BindEnvelope>(
    out: &mut Vec<u8>,
    env: E,
    params: &[Parameter<'_>],
    param_count: u16,
) -> Result<bool, Error> {
    let mut stack_lens = [-1_i32; 16];
    let use_stack = params.len() <= stack_lens.len();
    let mut uniform_format = params.first().map(Parameter::format);
    let mut values_bytes_len = 0_usize;
    let mut payload_copied = 0_usize;
    for (idx, param) in params.iter().enumerate() {
        values_bytes_len = values_bytes_len
            .checked_add(4)
            .ok_or_else(|| Error::Limit("Bind parameter section overflow"))?;
        let fmt = param.format();
        if let Some(first_fmt) = uniform_format
            && fmt != first_fmt
        {
            uniform_format = None;
        }
        let len_i32 = if let Some(byte_len) = param.encoded_len()? {
            let len_i32 = i32::try_from(byte_len)
                .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
            values_bytes_len = values_bytes_len
                .checked_add(byte_len)
                .ok_or_else(|| Error::Limit("Bind parameter section overflow"))?;
            payload_copied = payload_copied.saturating_add(byte_len);
            len_i32
        } else {
            -1_i32
        };
        if use_stack && let Some(slot) = stack_lens.get_mut(idx) {
            *slot = len_i32;
        }
    }
    let format_count: u16 = match uniform_format {
        Some(crate::types::Format::Text) => 0,
        Some(crate::types::Format::Binary) => 1,
        None => param_count,
    };
    let fmt_bytes_len = usize::from(format_count) * 2;
    let body_len = env
        .portal_statement_len()
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(fmt_bytes_len))
        .and_then(|n| n.checked_add(values_bytes_len))
        .and_then(|n| n.checked_add(env.res_fmt_bytes_len()))
        .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .and_then(|n| n.checked_add(env.extra_tail_len()))
        .ok_or_else(|| Error::Limit(env.frame_overflow_msg()))?;
    if !env.check_budget(out, add)? {
        return Ok(false);
    }
    let start = out.len();
    reserve_additional(out, add)?;
    let mut packet = DropGuard::new(out, |b| b.truncate(start));

    let [fc0, fc1] = format_count.to_be_bytes();
    env.push_prefix(&mut packet, frame_len.to_be_bytes());
    packet.extend_from_slice(&[0, fc0, fc1]);
    match uniform_format {
        Some(crate::types::Format::Text) => {}
        Some(crate::types::Format::Binary) => packet.extend_from_slice(&[0, 1]),
        None => {
            for param in params {
                packet.extend_from_slice(&param.format().code().to_be_bytes());
            }
        }
    }
    packet.extend_from_slice(&param_count.to_be_bytes());
    if use_stack {
        for (idx, param) in params.iter().enumerate() {
            let len_i32 = stack_lens.get(idx).copied().unwrap_or(-1);
            packet.extend_from_slice(&len_i32.to_be_bytes());
            if len_i32 >= 0 {
                param.write_payload_bytes(&mut packet)?;
            }
        }
    } else {
        for param in params {
            param.write_wire_value(&mut packet)?;
        }
    }
    env.push_suffix(&mut packet);
    let _ = DropGuard::dismiss(packet);
    record_parameter_copy(payload_copied);
    Ok(true)
}

#[inline]
fn encode_prepared_bind_execute_inner(
    out: &mut Vec<u8>,
    staged_read_offset: Option<usize>,
    statement: &StatementName,
    params: &[Parameter<'_>],
    result_formats: &ResultFormats,
    with_sync: bool,
    max_bytes: usize,
) -> Result<bool, Error> {
    let normalized_res_fmts = normalize_result_formats(result_formats)?;
    let (all_tail, tail, res_fmt_bytes_len) = match normalized_res_fmts {
        BindResultFormats::AllBinary => {
            let (suffix, exec_tail): (AllTailKind, &'static [u8]) = if with_sync {
                (AllTailKind::BinarySync, &EXEC_UNNAMED_ALL_SYNC)
            } else {
                (AllTailKind::Binary, &EXEC_UNNAMED_ALL)
            };
            (Some(suffix), exec_tail, 2_usize)
        }
        BindResultFormats::AllText => {
            let (suffix, exec_tail): (AllTailKind, &'static [u8]) = if with_sync {
                (AllTailKind::TextSync, &EXEC_UNNAMED_ALL_SYNC)
            } else {
                (AllTailKind::Text, &EXEC_UNNAMED_ALL)
            };
            (Some(suffix), exec_tail, 0_usize)
        }
        BindResultFormats::Columns(_, _, bytes) => {
            let exec_tail: &'static [u8] = if with_sync {
                &EXEC_UNNAMED_ALL_SYNC
            } else {
                &EXEC_UNNAMED_ALL
            };
            (None, exec_tail, bytes)
        }
    };
    encode_bind_core(
        out,
        FusedPreparedEnvelope {
            staged_read_offset,
            statement,
            normalized_res_fmts,
            res_fmt_bytes_len,
            all_tail,
            tail,
            max_bytes,
        },
        params,
    )
}

/// 编码 `Bind` 报文（标签 `'B'`），自动校验游标名与语句名不含 NUL 字节。
///
/// [`ResultFormats::Columns`] 按声明列数原样写出 `R = cols.len()` 个格式码，保留服务端列数校验。
pub fn encode_bind(
    out: &mut Vec<u8>,
    portal: &str,
    statement: &str,
    params: &[Parameter<'_>],
    result_formats: &ResultFormats,
    max_bytes: usize,
) -> Result<(), Error> {
    validate_cstr(portal, "Bind portal name contains NUL")?;
    validate_cstr(statement, "Bind statement name contains NUL")?;
    let res_fmts = exact_result_formats(result_formats)?;
    encode_bind_with_formats(
        out,
        portal.as_bytes(),
        statement.as_bytes(),
        params,
        res_fmts,
        max_bytes,
    )
}

/// 编码已通过预备语句列数校验的 `Bind` 报文（标签 `'B'`，内部游标/语句名字节已保证无 NUL），
/// 均一或空的列结果格式自动压缩为协议最短形式。
pub(crate) fn encode_bind_validated(
    out: &mut Vec<u8>,
    portal_bytes: &[u8],
    statement_bytes: &[u8],
    params: &[Parameter<'_>],
    result_formats: &ResultFormats,
    max_bytes: usize,
) -> Result<(), Error> {
    let res_fmts = normalize_result_formats(result_formats)?;
    encode_bind_with_formats(
        out,
        portal_bytes,
        statement_bytes,
        params,
        res_fmts,
        max_bytes,
    )
}

#[inline]
fn encode_bind_with_formats(
    out: &mut Vec<u8>,
    portal_bytes: &[u8],
    statement_bytes: &[u8],
    params: &[Parameter<'_>],
    res_fmts: BindResultFormats<'_>,
    max_bytes: usize,
) -> Result<(), Error> {
    let res_fmt_bytes_len = match res_fmts {
        BindResultFormats::AllText => 0_usize,
        BindResultFormats::AllBinary => 2_usize,
        BindResultFormats::Columns(_, _, bytes) => bytes,
    };
    let _ = encode_bind_core(
        out,
        StandaloneBindEnvelope {
            portal_bytes,
            statement_bytes,
            res_fmts,
            res_fmt_bytes_len,
            max_bytes,
        },
        params,
    )?;
    Ok(())
}

/// 编码 `Execute` 报文（标签 `'E'`），自动校验游标名不含 NUL 字节。
pub fn encode_execute(
    out: &mut Vec<u8>,
    portal: &str,
    max_rows: u32,
    max_bytes: usize,
) -> Result<(), Error> {
    validate_cstr(portal, "Execute portal name contains NUL")?;
    encode_execute_validated(out, portal.as_bytes(), max_rows, max_bytes)
}

/// 编码 `Execute` 报文（标签 `'E'`，内部游标名字节已保证无 NUL）。
pub(crate) fn encode_execute_validated(
    out: &mut Vec<u8>,
    portal_bytes: &[u8],
    max_rows: u32,
    max_bytes: usize,
) -> Result<(), Error> {
    let max_rows_i32 = i32::try_from(max_rows)
        .map_err(|_| Error::InvalidInput("Execute max_rows must not exceed i32::MAX"))?;
    let body_len = portal_bytes
        .len()
        .checked_add(5)
        .ok_or_else(|| Error::Limit("Execute length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("Execute frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    let [r0, r1, r2, r3] = max_rows_i32.to_be_bytes();
    if add <= 64 {
        let mut pkt = [0_u8; 64];
        if let Some(h) = pkt.first_chunk_mut::<5>() {
            *h = [b'E', l0, l1, l2, l3];
        }
        let tail_pos = 5 + portal_bytes.len();
        if let Some(p) = pkt.get_mut(5..tail_pos) {
            p.copy_from_slice(portal_bytes);
        }
        if let Some(tail) = pkt.get_mut(tail_pos..add)
            && let Some(tail_arr) = tail.first_chunk_mut::<5>()
        {
            *tail_arr = [0, r0, r1, r2, r3];
            append_fixed_pkt(out, &pkt, add);
            return Ok(());
        }
    }
    out.extend_from_slice(&[b'E', l0, l1, l2, l3]);
    out.extend_from_slice(portal_bytes);
    out.extend_from_slice(&[0, r0, r1, r2, r3]);
    Ok(())
}

/// 编码 `Close` 预备语句报文（`'C'`, `'S'`），自动校验语句名不含 NUL 字节。
pub fn encode_close_statement(
    out: &mut Vec<u8>,
    statement: &str,
    max_bytes: usize,
) -> Result<(), Error> {
    validate_cstr(statement, "Close statement name contains NUL")?;
    encode_close_bytes(out, b'S', statement.as_bytes(), max_bytes)
}

/// 编码 `Close` 游标报文（`'C'`, `'P'`），自动校验游标名不含 NUL 字节。
pub fn encode_close_portal(out: &mut Vec<u8>, portal: &str, max_bytes: usize) -> Result<(), Error> {
    validate_cstr(portal, "Close portal name contains NUL")?;
    encode_close_bytes(out, b'P', portal.as_bytes(), max_bytes)
}

/// 编码 `Close` 预备语句报文（`'C'`, `'S'`，内部语句名字节已保证无 NUL）。
#[inline]
pub(crate) fn encode_close_statement_validated(
    out: &mut Vec<u8>,
    statement_bytes: &[u8],
    max_bytes: usize,
) -> Result<(), Error> {
    encode_close_bytes(out, b'S', statement_bytes, max_bytes)
}

/// 编码 `Close` 游标报文（`'C'`, `'P'`，内部游标名字节已保证无 NUL）。
#[inline]
pub(crate) fn encode_close_portal_validated(
    out: &mut Vec<u8>,
    portal_bytes: &[u8],
    max_bytes: usize,
) -> Result<(), Error> {
    encode_close_bytes(out, b'P', portal_bytes, max_bytes)
}

fn encode_close_bytes(
    out: &mut Vec<u8>,
    kind: u8,
    name: &[u8],
    max_bytes: usize,
) -> Result<(), Error> {
    let body_len = name
        .len()
        .checked_add(2)
        .ok_or_else(|| Error::Limit("Close length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("Close frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    if add <= 64 {
        let mut pkt = [0_u8; 64];
        if let Some(h) = pkt.first_chunk_mut::<6>() {
            *h = [b'C', l0, l1, l2, l3, kind];
        }
        if let Some(n) = pkt.get_mut(6..6 + name.len()) {
            n.copy_from_slice(name);
            append_fixed_pkt(out, &pkt, add);
            return Ok(());
        }
    }
    out.extend_from_slice(&[b'C', l0, l1, l2, l3, kind]);
    out.extend_from_slice(name);
    out.push(0);
    Ok(())
}

/// 编码单条 `CopyData` 报文（标签 `'d'`）。
#[inline]
pub fn encode_copy_data(out: &mut Vec<u8>, payload: &[u8], max_bytes: usize) -> Result<(), Error> {
    let frame_len = frame_length_i32(payload.len())?;
    let add = payload
        .len()
        .checked_add(5)
        .ok_or_else(|| Error::Limit("CopyData length overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    out.extend_from_slice(&[b'd', l0, l1, l2, l3]);
    out.extend_from_slice(payload);
    Ok(())
}

/// 零额外堆分配地将多个载荷分片批量编码为连续 `CopyData` 帧（空分片自动跳过）。
///
/// 按 32 片栈窗口单次借用计算精确线长并一次性预留，避免大批量 COPY 渐进倍增重分配；出错时恢复输出缓冲原有内容。
pub fn encode_copy_data_batch<B: AsRef<[u8]>>(
    out: &mut Vec<u8>,
    chunks: &[B],
    max_bytes: usize,
) -> Result<usize, Error> {
    if out.len() > max_bytes {
        return Err(Error::Limit("frontend request exceeds max_request_len"));
    }
    let start = out.len();
    let mut packet = DropGuard::new(out, |out| out.truncate(start));
    let mut total_payload = 0_usize;
    let mut window: [(&[u8], i32); 32] = [(&[], 0); 32];
    for group in chunks.chunks(window.len()) {
        let mut count = 0_usize;
        let mut add = 0_usize;
        for chunk in group {
            let slice = chunk.as_ref();
            if slice.is_empty() {
                continue;
            }
            let frame_len = frame_length_i32(slice.len())?;
            let frame_bytes = slice
                .len()
                .checked_add(5)
                .ok_or_else(|| Error::Limit("CopyData frame overflow"))?;
            add = add
                .checked_add(frame_bytes)
                .ok_or_else(|| Error::Limit("CopyData batch length overflow"))?;
            if let Some(slot) = window.get_mut(count) {
                *slot = (slice, frame_len);
                count += 1;
            }
        }
        if count == 0 {
            continue;
        }
        let _ = ensure_budget(&packet, add, max_bytes)?;
        reserve_additional(&mut packet, add)?;
        for &(slice, frame_len) in window.get(..count).unwrap_or_default() {
            let [l0, l1, l2, l3] = frame_len.to_be_bytes();
            packet.extend_from_slice(&[b'd', l0, l1, l2, l3]);
            packet.extend_from_slice(slice);
            total_payload = total_payload.saturating_add(slice.len());
        }
    }
    let _ = DropGuard::dismiss(packet);
    Ok(total_payload)
}

/// 编码 5 字节 `CopyDone` 报文（标签 `'c'`）。
#[inline]
pub fn encode_copy_done(out: &mut Vec<u8>, max_bytes: usize) -> Result<(), Error> {
    let _ = ensure_budget(out, 5, max_bytes)?;
    reserve_additional(out, 5)?;
    out.extend_from_slice(&[b'c', 0, 0, 0, 4]);
    Ok(())
}

/// 编码 `CopyFail` 报文（标签 `'f'`）。
pub fn encode_copy_fail(out: &mut Vec<u8>, message: &str, max_bytes: usize) -> Result<(), Error> {
    validate_cstr(message, "CopyFail message contains NUL")?;
    let body_len = message
        .len()
        .checked_add(1)
        .ok_or_else(|| Error::Limit("CopyFail length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("CopyFail frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;
    let [l0, l1, l2, l3] = frame_len.to_be_bytes();
    out.extend_from_slice(&[b'f', l0, l1, l2, l3]);
    out.extend_from_slice(message.as_bytes());
    out.push(0);
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "单元测试允许使用 unwrap 校验断言")]
mod tests {
    use super::*;
    use crate::types::Format;

    fn assert_fused_matches_unfused(
        stmt: &StatementName,
        params: &[Parameter<'_>],
        formats: &ResultFormats,
        with_sync: bool,
    ) {
        let mut unfused = Vec::new();
        encode_bind_validated(&mut unfused, b"", stmt.as_bytes(), params, formats, 65536).unwrap();
        encode_execute_validated(&mut unfused, b"", 0, 65536).unwrap();
        if with_sync {
            encode_sync(&mut unfused, 65536).unwrap();
        }

        let mut fused = Vec::new();
        encode_prepared_bind_execute(&mut fused, stmt, params, formats, with_sync, 65536).unwrap();
        assert_eq!(fused, unfused);
    }

    #[test]
    fn parse_and_bind_accept_all_unsigned_parameter_counts() {
        let max_params = usize::from(u16::MAX);
        let params = vec![Parameter::null(Oid::INT4); max_params + 1];
        let oids = vec![Oid::INT4; max_params + 1];
        let mut out = Vec::new();
        let param_count_offset = match Parameter::null(Oid::INT4).format() {
            Format::Text => 9,
            Format::Binary => 11,
        };
        for count in [32_768, max_params] {
            let count_bytes = u16::try_from(count).unwrap().to_be_bytes();
            out.clear();
            encode_parse_validated(&mut out, b"", "", oids.get(..count).unwrap(), usize::MAX)
                .unwrap();
            assert_eq!(out.get(7..9), Some(count_bytes.as_slice()));
            out.clear();
            encode_bind_validated(
                &mut out,
                b"",
                b"",
                params.get(..count).unwrap(),
                &ResultFormats::BINARY,
                usize::MAX,
            )
            .unwrap();
            assert_eq!(
                out.get(param_count_offset..param_count_offset + 2),
                Some(count_bytes.as_slice())
            );
            out.clear();
            encode_prepared_bind_execute(
                &mut out,
                &StatementName::UNNAMED,
                params.get(..count).unwrap(),
                &ResultFormats::BINARY,
                true,
                usize::MAX,
            )
            .unwrap();
            assert_eq!(
                out.get(param_count_offset..param_count_offset + 2),
                Some(count_bytes.as_slice())
            );
        }
        out.clear();
        assert!(encode_parse_validated(&mut out, b"", "", &oids, usize::MAX).is_err());
        assert!(
            encode_bind_validated(
                &mut out,
                b"",
                b"",
                &params,
                &ResultFormats::BINARY,
                usize::MAX
            )
            .is_err()
        );
        assert!(
            encode_prepared_bind_execute(
                &mut out,
                &StatementName::UNNAMED,
                &params,
                &ResultFormats::BINARY,
                true,
                usize::MAX
            )
            .is_err()
        );
        assert!(out.is_empty());
    }

    #[test]
    fn encode_prepared_bind_execute_matches_unfused_wire_bytes() {
        let named = StatementName::numbered(42);
        let unnamed = StatementName::UNNAMED;
        let cols_mix = ResultFormats::Columns(Box::from([Format::Binary, Format::Text]));
        let cols_empty = ResultFormats::Columns(Box::from([]));
        let cols_all_text = ResultFormats::Columns(Box::from([Format::Text, Format::Text]));
        let cols_all_bin = ResultFormats::Columns(Box::from([Format::Binary, Format::Binary]));
        let all_formats = [
            ResultFormats::BINARY,
            ResultFormats::TEXT,
            cols_mix,
            cols_empty,
            cols_all_text,
            cols_all_bin,
        ];

        let p0: &[Parameter<'_>] = &[];
        let p1_i32 = [Parameter::from(12345_i32)];
        let p1_str = [Parameter::from("hello-pg")];
        let p1_long_str = [Parameter::from(
            "this-payload-exceeds-the-64-byte-inline-stack-assembly-threshold-for-direct-copy-path",
        )];
        let p1_jsonb = [Parameter::jsonb("{\"k\":1}")];
        let long_jsonb = format!("{{\"payload\":\"{}\"}}", "x".repeat(120));
        let p1_long_jsonb = [Parameter::jsonb(&long_jsonb)];
        let p1_null = [Parameter::null(Oid::INT4)];
        let p2_mix = [
            Parameter::from(7_i64),
            Parameter::from("payload"),
            Parameter::null(Oid::TEXT),
            Parameter::from(true),
        ];
        let p3_uniform = [
            Parameter::from(10_i32),
            Parameter::from(20_i32),
            Parameter::from(30_i32),
        ];
        let large_a = "a".repeat(120);
        let large_b = "b".repeat(120);
        let p2_large = [
            Parameter::from(large_a.as_str()),
            Parameter::from(large_b.as_str()),
        ];
        // 超过 encode_bind_core_multi 的 8 槽栈缓存长度，覆盖快速参数多参回退路径。
        let p20: Vec<Parameter<'_>> = (0_i32..20).map(Parameter::from).collect();
        let arr_vals = [1_i32, 2];
        let p1_arr = [Parameter::int4_array(&arr_vals)];
        // 含一维数组参数且不超过 16 项，覆盖 encode_bind_core_complex 的 16 槽栈缓存路径。
        let p_complex_short = [
            Parameter::int4_array(&arr_vals),
            Parameter::from("mixed-text"),
            Parameter::null(Oid::INT4),
        ];
        // 含一维数组参数且超过 16 项，覆盖 encode_bind_core_complex 的动态回退路径。
        let mut p_complex_20: Vec<Parameter<'_>> = (0_i32..19).map(Parameter::from).collect();
        p_complex_20.push(Parameter::int4_array(&arr_vals));

        for stmt in [&named, &unnamed] {
            for fmts in &all_formats {
                for with_sync in [false, true] {
                    assert_fused_matches_unfused(stmt, p0, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p1_i32, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p1_str, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p1_long_str, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p1_jsonb, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p1_long_jsonb, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p1_null, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p2_mix, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p3_uniform, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p2_large, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p20, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p1_arr, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p_complex_short, fmts, with_sync);
                    assert_fused_matches_unfused(stmt, &p_complex_20, fmts, with_sync);
                }
            }
        }
    }

    #[test]
    fn text_results_use_the_default_bind_format() {
        let mut out = Vec::new();
        encode_bind_validated(&mut out, b"", b"", &[], &ResultFormats::TEXT, 13).unwrap();
        assert_eq!(out.as_slice(), b"B\0\0\0\x0c\0\0\0\0\0\0\0\0");

        // 均一或空的 Columns 结果格式归一化为协议最短形式。
        let one_param = [Parameter::from("hi")];
        out.clear();
        encode_bind_validated(&mut out, b"", b"", &one_param, &ResultFormats::TEXT, 64).unwrap();

        let cols_empty = ResultFormats::Columns(Box::from([]));
        let mut norm_empty = Vec::new();
        encode_bind_validated(&mut norm_empty, b"", b"", &one_param, &cols_empty, 64).unwrap();
        assert_eq!(norm_empty, out);

        let cols_text = ResultFormats::Columns(Box::from([Format::Text, Format::Text]));
        let mut norm_text = Vec::new();
        encode_bind_validated(&mut norm_text, b"", b"", &one_param, &cols_text, 64).unwrap();
        assert_eq!(norm_text, out);

        let cols_bin = ResultFormats::Columns(Box::from([Format::Binary, Format::Binary]));
        let mut norm_bin = Vec::new();
        let mut all_bin = Vec::new();
        encode_bind_validated(&mut norm_bin, b"", b"", &one_param, &cols_bin, 64).unwrap();
        encode_bind_validated(
            &mut all_bin,
            b"",
            b"",
            &one_param,
            &ResultFormats::BINARY,
            64,
        )
        .unwrap();
        assert_eq!(norm_bin, all_bin);

        // 公开协议编码器保留 Columns 的精确列数 R = cols.len()，由服务端执行列数一致性校验。
        let mut raw_text = Vec::new();
        encode_bind(&mut raw_text, "", "", &[], &cols_text, 64).unwrap();
        assert_eq!(
            raw_text.as_slice(),
            b"B\0\0\0\x10\0\0\0\0\0\0\0\x02\0\0\0\0"
        );
        let mut raw_bin = Vec::new();
        encode_bind(&mut raw_bin, "", "", &[], &cols_bin, 64).unwrap();
        assert_eq!(
            raw_bin.as_slice(),
            b"B\0\0\0\x10\0\0\0\0\0\0\0\x02\0\x01\0\x01"
        );
    }

    #[test]
    fn encode_simple_query_stack_and_fallback_paths_match_wire_spec() {
        let long_sql: String = "SELECT '"
            .chars()
            .chain(std::iter::repeat_n('x', 80))
            .chain(std::iter::once('\''))
            .collect();
        for sql in [
            "BEGIN",
            "COMMIT",
            "BEGIN ISOLATION LEVEL READ COMMITTED",
            long_sql.as_str(),
        ] {
            let mut out = Vec::new();
            encode_simple_query(&mut out, sql, 4096).unwrap();
            let mut expected = Vec::new();
            expected.push(b'Q');
            expected.extend_from_slice(&(i32::try_from(sql.len() + 5).unwrap()).to_be_bytes());
            expected.extend_from_slice(sql.as_bytes());
            expected.push(0);
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn encode_close_stack_and_fallback_paths_match_wire_spec() {
        let mut long_name = String::from("stmt_");
        long_name.push_str(&"a".repeat(70));
        for (kind, name) in [(b'S', "s1"), (b'P', "p42"), (b'S', long_name.as_str())] {
            let mut out = Vec::new();
            if kind == b'S' {
                encode_close_statement_validated(&mut out, name.as_bytes(), 4096).unwrap();
            } else {
                encode_close_portal_validated(&mut out, name.as_bytes(), 4096).unwrap();
            }
            let mut expected = Vec::new();
            expected.push(b'C');
            expected.extend_from_slice(&(i32::try_from(name.len() + 6).unwrap()).to_be_bytes());
            expected.push(kind);
            expected.extend_from_slice(name.as_bytes());
            expected.push(0);
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn baked_bind_template_matches_standard_encoder_zero_to_three_params() {
        let p_i32 = Parameter::from(-42_i32);
        let p_i64 = Parameter::from(0x0102_0304_0506_0708_i64);
        let p_bool = Parameter::from(true);
        let p_text = Parameter::from("hello-baked-tier2");
        let p_null = Parameter::null(Oid::TEXT);
        let cases: &[(&[Oid], &[Parameter<'_>])] = &[
            (&[], &[]),
            (&[Oid::INT4], &[p_i32]),
            (&[Oid::INT4, Oid::INT8], &[p_i32, p_i64]),
            (&[Oid::INT4, Oid::INT8, Oid::BOOL], &[p_i32, p_i64, p_bool]),
            (
                &[Oid::INT4, Oid::INT4, Oid::INT4, Oid::BOOL],
                &[p_i32, p_i32, p_i32, p_bool],
            ),
            (
                &[Oid::INT4, Oid::TEXT, Oid::TEXT, Oid::INT8, Oid::BOOL],
                &[p_i32, p_text, p_null, p_i64, p_bool],
            ),
        ];
        for id in [0_u64, 1, 42, 9999, u64::MAX] {
            let name = StatementName::numbered(id);
            for fmt in [ResultFormats::BINARY, ResultFormats::TEXT] {
                for &(oids, params) in cases {
                    let baked = BakedBindTemplate::build(&name, oids, &fmt);
                    for with_sync in [false, true] {
                        let mut expected = Vec::new();
                        encode_prepared_bind_execute(
                            &mut expected,
                            &name,
                            params,
                            &fmt,
                            with_sync,
                            4096,
                        )
                        .unwrap();
                        let mut actual = Vec::new();
                        let encoded = baked.try_encode_staged(
                            &mut actual,
                            None,
                            oids,
                            params,
                            with_sync,
                            4096,
                        );
                        if id <= 9999 || oids.len() <= 1 {
                            assert!(encoded.unwrap().unwrap());
                            assert_eq!(actual, expected);
                        } else if let Some(res) = encoded {
                            assert!(res.unwrap());
                            assert_eq!(actual, expected);
                        } else {
                            assert!(actual.is_empty());
                        }
                    }
                }
            }
        }
        // 文本格式 SQL NULL（如无二进制输入函数的 `aclitem`）必须保留文本格式代码，
        // 严禁被第 2 层二进制预烘焙快路径误改写为二进制格式码 `1`。
        let max_bytes = 4096;
        let acl_oid = Oid(1033);
        let stmt_acl = StatementName::numbered(7);
        let tpl_acl = BakedBindTemplate::build(&stmt_acl, &[acl_oid], &ResultFormats::BINARY);
        let null_text_param = [Parameter::null_with_format(acl_oid, Format::Text)];
        let mut out_acl = Vec::new();
        assert!(
            tpl_acl
                .try_encode_staged(
                    &mut out_acl,
                    None,
                    &[acl_oid],
                    &null_text_param,
                    true,
                    max_bytes
                )
                .is_none()
        );
        assert!(out_acl.is_empty());
        assert!(
            encode_prepared_bind_execute_staged(
                &mut out_acl,
                None,
                &stmt_acl,
                &null_text_param,
                &ResultFormats::BINARY,
                true,
                max_bytes,
            )
            .unwrap()
        );
        let mut expected_acl = Vec::new();
        encode_bind(
            &mut expected_acl,
            "",
            stmt_acl.as_str(),
            &null_text_param,
            &ResultFormats::BINARY,
            max_bytes,
        )
        .unwrap();
        encode_execute(&mut expected_acl, "", 0, max_bytes).unwrap();
        encode_sync(&mut expected_acl, max_bytes).unwrap();
        assert_eq!(out_acl, expected_acl);

        // 多参混合二进制标量与文本格式 NULL 时同样回退保留逐参数格式码。
        let mixed_oids = [Oid::INT4, acl_oid];
        let tpl_mixed = BakedBindTemplate::build(&stmt_acl, &mixed_oids, &ResultFormats::BINARY);
        let mixed_params = [
            Parameter::from(42_i32),
            Parameter::null_with_format(acl_oid, Format::Text),
        ];
        out_acl.clear();
        assert!(
            tpl_mixed
                .try_encode_staged(
                    &mut out_acl,
                    None,
                    &mixed_oids,
                    &mixed_params,
                    true,
                    max_bytes
                )
                .is_none()
        );
    }

    #[test]
    fn startup_parameter_validation_handles_reserved_guc_case_and_protocol_options() {
        let mut out = Vec::new();
        for reserved in [
            "user",
            "database",
            "client_encoding",
            "CLIENT_ENCODING",
            "Client_Encoding",
        ] {
            out.clear();
            assert!(matches!(
                encode_startup(&mut out, "alice", "db", &[(reserved, "UTF8")]),
                Err(Error::InvalidInput(
                    "startup parameter conflicts with core user/database/client_encoding"
                ))
            ));
            let owned = vec![(reserved.to_owned(), "UTF8".to_owned())];
            assert!(validate_startup_extra_parameters(&owned, 4096).is_err());
            assert!(CheckedStartup::new("alice", "db", &owned, 4096).is_err());
        }

        // GUC 参数名按 ASCII 大小写不敏感判重。
        out.clear();
        assert!(matches!(
            encode_startup(
                &mut out,
                "alice",
                "db",
                &[("application_name", "a"), ("Application_Name", "b")],
            ),
            Err(Error::InvalidInput("duplicate startup parameter name"))
        ));
        let dup_guc = vec![
            ("TimeZone".to_owned(), "UTC".to_owned()),
            ("timezone".to_owned(), "UTC".to_owned()),
        ];
        assert!(matches!(
            validate_startup_extra_parameters(&dup_guc, 4096),
            Err(Error::InvalidInput("duplicate startup parameter name"))
        ));
        assert!(matches!(
            CheckedStartup::new("alice", "db", &dup_guc, 4096),
            Err(Error::InvalidInput("duplicate startup parameter name"))
        ));

        // `_pq_.` 协议选项保持精确区分大小写：同名拒绝，不同大小写允许。
        out.clear();
        encode_startup(
            &mut out,
            "alice",
            "db",
            &[("_pq_.foo", "1"), ("_pq_.FOO", "2")],
        )
        .unwrap();
        let distinct_pq = vec![
            ("_pq_.foo".to_owned(), "1".to_owned()),
            ("_pq_.FOO".to_owned(), "2".to_owned()),
        ];
        validate_startup_extra_parameters(&distinct_pq, 4096).unwrap();
        let checked = CheckedStartup::new("alice", "db", &distinct_pq, 4096).unwrap();
        assert_eq!(checked.encode().unwrap().as_slice(), out.as_slice());

        let dup_pq = vec![
            ("_pq_.foo".to_owned(), "1".to_owned()),
            ("_pq_.foo".to_owned(), "2".to_owned()),
        ];
        assert!(matches!(
            validate_startup_extra_parameters(&dup_pq, 4096),
            Err(Error::InvalidInput("duplicate startup parameter name"))
        ));

        let mut prefilled = vec![0_u8; 9];
        assert!(matches!(
            encode_copy_data_batch(&mut prefilled, &[b"hi".as_slice()], 8),
            Err(Error::Limit("frontend request exceeds max_request_len"))
        ));
    }
}
