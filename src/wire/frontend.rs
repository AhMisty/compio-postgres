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
/// 编号名称最大字节数（5 字节前缀 + 最多 20 位 `u64` 十进制数字）。
const MAX_NUMBERED_NAME_LEN: usize = 25;

/// 直接十进制格式化 5 字节前缀与 `u64` 序号，免去 `core::fmt` 派发。
fn format_prefixed_u64(prefix: [u8; 5], mut id: u64) -> ([u8; MAX_NUMBERED_NAME_LEN], u8) {
    let mut digits = [0_u8; 20];
    let mut pos = digits.len();
    loop {
        pos = pos.saturating_sub(1);
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0' + u8::try_from(id % 10).unwrap_or(0);
        }
        id /= 10;
        if id == 0 {
            break;
        }
    }
    let digit_slice = digits.get(pos..).unwrap_or_default();
    let mut buf = [0_u8; MAX_NUMBERED_NAME_LEN];
    if let Some((head, tail)) = buf.split_at_mut_checked(5) {
        head.copy_from_slice(&prefix);
        if let Some(dst) = tail.get_mut(..digit_slice.len()) {
            dst.copy_from_slice(digit_slice);
        }
    }
    let len = u8::try_from(5 + digit_slice.len()).unwrap_or(5);
    (buf, len)
}

/// 无堆分配的预备语句名（形如 `cpg_s1`..`cpg_s18446744073709551615`，26 字节紧凑布局）。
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
        let (buf, len) = format_prefixed_u64(*b"cpg_s", id);
        Self { buf, len }
    }

    /// 借用 UTF-8 名称切片。
    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        let slice = self.buf.get(..usize::from(self.len)).unwrap_or_default();
        std::str::from_utf8(slice).unwrap_or_default()
    }

    /// 借用已校验无 NUL 的原始 ASCII 名称字节切片（供热路径零扫描直写）。
    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// 按编译期定长块（8 字节或 25 字节）写入目标栈缓冲 `pos` 处，消除运行时长度 `memcpy@PLT`。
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

/// 无堆分配的命名游标名（形如 `cpg_p1`..`cpg_p18446744073709551615`，26 字节紧凑布局）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PortalName {
    buf: [u8; MAX_NUMBERED_NAME_LEN],
    len: u8,
}

impl PortalName {
    /// 生成编号游标名，全程栈上格式化，零堆分配。
    #[inline]
    pub(crate) fn numbered(id: u64) -> Self {
        let (buf, len) = format_prefixed_u64(*b"cpg_p", id);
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
                .any(|name| name == key.as_bytes())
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
            extra
                .get(..index)
                .is_some_and(|previous| previous.iter().any(|(name, _)| name == key))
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
                extra
                    .get(..index)
                    .is_some_and(|previous| previous.iter().any(|(name, _)| name == key))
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
    if matches!(key, "user" | "database" | "client_encoding") {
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
        // 常见事务控制与短查询（BEGIN/COMMIT/ROLLBACK 等）在栈上单次拼装落盘。
        let mut pkt = [0_u8; 64];
        if let Some((full, _)) = pkt.split_at_mut_checked(add)
            && let Some((h, rest)) = full.split_at_mut_checked(5)
            && let Some((s, tail)) = rest.split_at_mut_checked(sql.len())
            && tail.len() == 1
        {
            h.copy_from_slice(&[b'Q', l0, l1, l2, l3]);
            s.copy_from_slice(sql.as_bytes());
            out.extend_from_slice(full);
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
        if let Some((full, _)) = pkt.split_at_mut_checked(add)
            && let Some((h, rest)) = full.split_at_mut_checked(6)
            && let Some((n, tail)) = rest.split_at_mut_checked(name.len())
            && tail.len() == 1
        {
            h.copy_from_slice(&[b'D', l0, l1, l2, l3, kind]);
            n.copy_from_slice(name);
            out.extend_from_slice(full);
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

#[inline]
fn result_formats_wire_len(result_formats: &ResultFormats) -> Result<(u16, usize), Error> {
    match result_formats {
        ResultFormats::All(crate::types::Format::Text) => Ok((0, 0)),
        ResultFormats::All(crate::types::Format::Binary) => Ok((1, 2)),
        ResultFormats::Columns(cols) => {
            let count = u16::try_from(cols.len())
                .map_err(|_| Error::Limit("Bind result format count exceeds u16::MAX"))?;
            let bytes = cols
                .len()
                .checked_mul(2)
                .ok_or_else(|| Error::Limit("Bind result format length overflow"))?;
            Ok((count, bytes))
        }
    }
}

#[inline]
fn write_result_formats(out: &mut Vec<u8>, result_formats: &ResultFormats, count: u16) {
    match result_formats {
        ResultFormats::All(crate::types::Format::Binary) => {
            out.extend_from_slice(&RESULT_FMT_ALL_BINARY);
        }
        ResultFormats::All(crate::types::Format::Text) => {
            out.extend_from_slice(&RESULT_FMT_ALL_TEXT);
        }
        ResultFormats::Columns(cols) => {
            out.extend_from_slice(&count.to_be_bytes());
            for fmt in cols {
                out.extend_from_slice(&fmt.code().to_be_bytes());
            }
        }
    }
}

/// 预备查询单遍合并编码器：一次性写出 `Bind("", stmt, params)` + `Execute("", 0)` + 可选 `Sync`。
///
/// 设计要点：
/// - 复用 `StatementName` 构造期的无 NUL 不变量与空游标名，省去重复 `validate_cstr` 扫描；
/// - 针对 0 参与单参短报文（`<= 64` 字节，单缓存行）在栈上拼装后单次 `Vec::extend_from_slice` 落盘，合并扩容检查；
/// - 单次预算校验、单次 `result_formats` 分派，大载荷直写输出缓冲零二次拷贝。
#[inline]
pub(crate) fn encode_prepared_bind_execute(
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

fn encode_prepared_bind_execute_inner(
    out: &mut Vec<u8>,
    staged_read_offset: Option<usize>,
    statement: &StatementName,
    params: &[Parameter<'_>],
    result_formats: &ResultFormats,
    with_sync: bool,
    max_bytes: usize,
) -> Result<bool, Error> {
    let stmt_bytes = statement.as_bytes();
    let (all_tail, tail, res_fmt_count, res_fmt_bytes_len) = match result_formats {
        ResultFormats::All(fmt) => {
            let (suffix, exec_tail): (AllTailKind, &'static [u8]) = match (fmt, with_sync) {
                (crate::types::Format::Binary, true) => {
                    (AllTailKind::BinarySync, &EXEC_UNNAMED_ALL_SYNC)
                }
                (crate::types::Format::Binary, false) => (AllTailKind::Binary, &EXEC_UNNAMED_ALL),
                (crate::types::Format::Text, true) => {
                    (AllTailKind::TextSync, &EXEC_UNNAMED_ALL_SYNC)
                }
                (crate::types::Format::Text, false) => (AllTailKind::Text, &EXEC_UNNAMED_ALL),
            };
            let count = u16::from(*fmt == crate::types::Format::Binary);
            (Some(suffix), exec_tail, count, usize::from(count) * 2)
        }
        ResultFormats::Columns(_) => {
            let (count, bytes) = result_formats_wire_len(result_formats)?;
            let exec_tail: &'static [u8] = if with_sync {
                &EXEC_UNNAMED_ALL_SYNC
            } else {
                &EXEC_UNNAMED_ALL
            };
            (None, exec_tail, count, bytes)
        }
    };

    // 零循环快路径 1：无参数预备查询。
    if params.is_empty() {
        // 载荷结构：空游标 NUL(1) + 语句名 + NUL(1) + 参数格式数(2) + 参数个数(2) + 结果格式数(2) + 结果格式段。
        let body_len = 8_usize
            .checked_add(stmt_bytes.len())
            .and_then(|n| n.checked_add(res_fmt_bytes_len))
            .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
        let frame_len = frame_length_i32(body_len)?;
        let add = body_len
            .checked_add(5)
            .and_then(|n| n.checked_add(tail.len()))
            .ok_or_else(|| Error::Limit("Bind+Execute frame overflow"))?;
        if !check_stage_budget(out, staged_read_offset, add, max_bytes)? {
            return Ok(false);
        }
        reserve_additional(out, add)?;

        let [l0, l1, l2, l3] = frame_len.to_be_bytes();
        if let Some(suffix) = all_tail
            && add <= 64
        {
            // 单缓存行（64 B）定长块拼装并整块落盘，全程零运行时长度 memcpy@PLT。
            let mut pkt = [0_u8; 64];
            if let Some(h) = pkt.first_chunk_mut::<6>() {
                *h = [b'B', l0, l1, l2, l3, 0];
            }
            if let Some(pos) = statement.write_fixed_into(&mut pkt, 6)
                && let Some(zeros) = pkt.get_mut(pos..pos.saturating_add(5))
            {
                zeros.copy_from_slice(&[0, 0, 0, 0, 0]);
                if suffix.write_into(&mut pkt, pos + 5) == Some(add) {
                    append_fixed_pkt(out, &pkt, add);
                    return Ok(true);
                }
            }
        }
        out.extend_from_slice(&[b'B', l0, l1, l2, l3, 0]);
        out.extend_from_slice(stmt_bytes);
        // 写入语句名终止 NUL 与 0 个参数格式、0 个参数值头。
        out.extend_from_slice(&[0, 0, 0, 0, 0]);
        if let Some(suffix) = all_tail {
            out.extend_from_slice(suffix.as_slice());
        } else {
            write_result_formats(out, result_formats, res_fmt_count);
            out.extend_from_slice(tail);
        }
        return Ok(true);
    }

    // 零循环快路径 2：单参数内联标量 / 借用切片 / 零拷贝 JSONB / NULL（覆盖绝大多数 OLTP 点查与按主键写）。
    if let [param] = params
        && let Some((fmt, maybe_bytes, jsonb_prefix)) =
            if let Some((fmt, maybe_bytes)) = param.fast_wire_slice() {
                Some((fmt, maybe_bytes, false))
            } else {
                param
                    .fast_jsonb_slice()
                    .map(|bytes| (crate::types::Format::Binary, Some(bytes), true))
            }
    {
        let (val_len_i32, payload_len) = match maybe_bytes {
            None => (-1_i32, 0_usize),
            Some(bytes) => {
                let total_payload = if jsonb_prefix {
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
        // 载荷结构：空游标 NUL(1) + 语句名 + NUL(1) + 参数格式段(4) + 参数个数(2) + 参数长度(4) + 参数值 + 结果格式段。
        let body_len = 14_usize
            .checked_add(stmt_bytes.len())
            .and_then(|n| n.checked_add(payload_len))
            .and_then(|n| n.checked_add(res_fmt_bytes_len))
            .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
        let frame_len = frame_length_i32(body_len)?;
        let add = body_len
            .checked_add(5)
            .and_then(|n| n.checked_add(tail.len()))
            .ok_or_else(|| Error::Limit("Bind+Execute frame overflow"))?;
        if !check_stage_budget(out, staged_read_offset, add, max_bytes)? {
            return Ok(false);
        }
        reserve_additional(out, add)?;

        let [fl0, fl1, fl2, fl3] = frame_len.to_be_bytes();
        let [fc0, fc1] = fmt.code().to_be_bytes();
        let [vl0, vl1, vl2, vl3] = val_len_i32.to_be_bytes();
        let meta = [0, 0, 1, fc0, fc1, 0, 1, vl0, vl1, vl2, vl3];
        if let Some(suffix) = all_tail
            && add <= 64
        {
            // 单缓存行（64 B）定长块拼装标量/UUID/短串单参点查：内联标量全程零运行时 memcpy@PLT。
            let mut pkt = [0_u8; 64];
            if let Some(h) = pkt.first_chunk_mut::<6>() {
                *h = [b'B', fl0, fl1, fl2, fl3, 0];
            }
            let assembled = statement
                .write_fixed_into(&mut pkt, 6)
                .and_then(|pos| {
                    let meta_end = pos.checked_add(meta.len())?;
                    pkt.get_mut(pos..meta_end)?.copy_from_slice(&meta);
                    Some(meta_end)
                })
                .and_then(|pos| {
                    if let Some((inline_len, inline_buf)) = param.fast_inline_binary() {
                        write_inline_16_into(&mut pkt, pos, inline_len, inline_buf)
                    } else if let Some(bytes) = maybe_bytes {
                        let end = pos.checked_add(payload_len)?;
                        let p = pkt.get_mut(pos..end)?;
                        if jsonb_prefix {
                            let (ver, body) = p.split_first_mut()?;
                            *ver = 1;
                            body.copy_from_slice(bytes);
                        } else {
                            p.copy_from_slice(bytes);
                        }
                        Some(end)
                    } else {
                        Some(pos)
                    }
                })
                .and_then(|pos| suffix.write_into(&mut pkt, pos));
            if assembled == Some(add) {
                append_fixed_pkt(out, &pkt, add);
                #[cfg(feature = "diagnostics")]
                if payload_len > 0 {
                    crate::diagnostics::parameter_copy(payload_len);
                }
                return Ok(true);
            }
        }
        out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3, 0]);
        out.extend_from_slice(stmt_bytes);
        out.extend_from_slice(&meta);
        if let Some(bytes) = maybe_bytes {
            if jsonb_prefix {
                out.push(1);
            }
            out.extend_from_slice(bytes);
            #[cfg(feature = "diagnostics")]
            if payload_len > 0 {
                crate::diagnostics::parameter_copy(payload_len);
            }
        }
        if let Some(suffix) = all_tail {
            out.extend_from_slice(suffix.as_slice());
        } else {
            write_result_formats(out, result_formats, res_fmt_count);
            out.extend_from_slice(tail);
        }
        return Ok(true);
    }

    encode_prepared_bind_execute_multi(
        out,
        BindExecMultiSpec {
            staged_read_offset,
            statement,
            params,
            result_formats,
            res_fmt_count,
            res_fmt_bytes_len,
            all_tail,
            tail,
            max_bytes,
        },
    )
}

#[derive(Clone, Copy)]
struct BindExecMultiSpec<'a> {
    staged_read_offset: Option<usize>,
    statement: &'a StatementName,
    params: &'a [Parameter<'a>],
    result_formats: &'a ResultFormats,
    res_fmt_count: u16,
    res_fmt_bytes_len: usize,
    all_tail: Option<AllTailKind>,
    tail: &'static [u8],
    max_bytes: usize,
}

/// 通用多参或复杂 1D 数组/JSONB 路径：首遍扫描缓存前 8 项切片与格式，消除二次 `Parameter` 派发与栈双拷。
#[inline(never)]
fn encode_prepared_bind_execute_multi(
    out: &mut Vec<u8>,
    spec: BindExecMultiSpec<'_>,
) -> Result<bool, Error> {
    let BindExecMultiSpec {
        staged_read_offset,
        statement,
        params,
        result_formats,
        res_fmt_count,
        res_fmt_bytes_len,
        all_tail,
        tail,
        max_bytes,
    } = spec;
    let stmt_bytes = statement.as_bytes();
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
        let (fmt, maybe_bytes, is_jsonb, len_i32, enc_len) =
            if let Some((fmt, maybe_bytes)) = param.fast_wire_slice() {
                match maybe_bytes {
                    Some(bytes) => {
                        let len_i32 = i32::try_from(bytes.len())
                            .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                        (fmt, Some(bytes), false, len_i32, bytes.len())
                    }
                    None => (fmt, None, false, -1_i32, 0_usize),
                }
            } else if let Some(json_bytes) = param.fast_jsonb_slice() {
                let len = json_bytes
                    .len()
                    .checked_add(1)
                    .ok_or_else(|| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                let len_i32 = i32::try_from(len)
                    .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                (
                    crate::types::Format::Binary,
                    Some(json_bytes),
                    true,
                    len_i32,
                    len,
                )
            } else {
                all_fast = false;
                break;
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
                *slot = (maybe_bytes, len_i32, is_jsonb);
            }
            if let Some(slot) = cached_fmts.get_mut(idx) {
                *slot = fmt;
            }
        }
    }
    if !all_fast {
        return encode_prepared_bind_execute_complex(out, spec, param_count);
    }
    let uniform_format = uniform.then_some(first_format).flatten();
    let format_count: u16 = if uniform_format.is_some() {
        1
    } else {
        param_count
    };
    let fmt_bytes_len = usize::from(format_count) * 2;

    let body_len = 8_usize
        .checked_add(stmt_bytes.len())
        .and_then(|n| n.checked_add(fmt_bytes_len))
        .and_then(|n| n.checked_add(values_bytes_len))
        .and_then(|n| n.checked_add(res_fmt_bytes_len))
        .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .and_then(|n| n.checked_add(tail.len()))
        .ok_or_else(|| Error::Limit("Bind+Execute frame overflow"))?;
    if !check_stage_budget(out, staged_read_offset, add, max_bytes)? {
        return Ok(false);
    }
    reserve_additional(out, add)?;

    let [fl0, fl1, fl2, fl3] = frame_len.to_be_bytes();
    let [fc0, fc1] = format_count.to_be_bytes();
    if use_cache
        && let Some(suffix) = all_tail
        && add <= 128
    {
        // 双缓存行（128 B）定长块拼装常见 2~4 标量多参 OLTP 报文：语句名、内联标量、合并尾部与落盘均免运行时 memcpy@PLT。
        let mut pkt = [0_u8; 128];
        if let Some(h) = pkt.first_chunk_mut::<6>() {
            *h = [b'B', fl0, fl1, fl2, fl3, 0];
        }
        let mut pos_opt = statement.write_fixed_into(&mut pkt, 6).and_then(|pos| {
            let end = pos.checked_add(3)?;
            pkt.get_mut(pos..end)?.copy_from_slice(&[0, fc0, fc1]);
            Some(end)
        });
        if let Some(mut pos) = pos_opt {
            if let Some(fmt) = uniform_format {
                let bytes = fmt.code().to_be_bytes();
                pos_opt = pos.checked_add(2).and_then(|end| {
                    pkt.get_mut(pos..end)?.copy_from_slice(&bytes);
                    Some(end)
                });
            } else {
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
        if let Some(pos) = pos_opt {
            let cnt = param_count.to_be_bytes();
            pos_opt = pos.checked_add(2).and_then(|end| {
                pkt.get_mut(pos..end)?.copy_from_slice(&cnt);
                Some(end)
            });
        }
        if let Some(mut pos) = pos_opt {
            for (param, &(maybe_bytes, len_i32, is_jsonb)) in params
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
                    if is_jsonb {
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
                pos_opt = suffix.write_into(&mut pkt, pos);
            }
        }
        if pos_opt == Some(add) {
            append_fixed_pkt(out, &pkt, add);
            record_parameter_copy(payload_copied);
            return Ok(true);
        }
    }

    out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3, 0]);
    out.extend_from_slice(stmt_bytes);
    out.extend_from_slice(&[0, fc0, fc1]);
    if let Some(fmt) = uniform_format {
        out.extend_from_slice(&fmt.code().to_be_bytes());
    } else if use_cache {
        for &fmt in cached_fmts.get(..params.len()).unwrap_or_default() {
            out.extend_from_slice(&fmt.code().to_be_bytes());
        }
    } else {
        for param in params {
            out.extend_from_slice(&param.format().code().to_be_bytes());
        }
    }
    out.extend_from_slice(&param_count.to_be_bytes());
    if use_cache {
        for &(maybe_bytes, len_i32, is_jsonb) in
            cached_slices.get(..params.len()).unwrap_or_default()
        {
            if is_jsonb {
                let [l0, l1, l2, l3] = len_i32.to_be_bytes();
                out.extend_from_slice(&[l0, l1, l2, l3, 1]);
                if let Some(bytes) = maybe_bytes {
                    out.extend_from_slice(bytes);
                }
            } else {
                out.extend_from_slice(&len_i32.to_be_bytes());
                if let Some(bytes) = maybe_bytes {
                    out.extend_from_slice(bytes);
                }
            }
        }
    } else {
        for param in params {
            if let Some((_, maybe_bytes)) = param.fast_wire_slice() {
                match maybe_bytes {
                    Some(bytes) => {
                        let len_i32 = i32::try_from(bytes.len())
                            .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                        out.extend_from_slice(&len_i32.to_be_bytes());
                        out.extend_from_slice(bytes);
                    }
                    None => out.extend_from_slice(&(-1_i32).to_be_bytes()),
                }
            } else if let Some(json_bytes) = param.fast_jsonb_slice() {
                let total = json_bytes
                    .len()
                    .checked_add(1)
                    .ok_or_else(|| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                let len_i32 = i32::try_from(total)
                    .map_err(|_| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
                let [l0, l1, l2, l3] = len_i32.to_be_bytes();
                out.extend_from_slice(&[l0, l1, l2, l3, 1]);
                out.extend_from_slice(json_bytes);
            }
        }
    }
    if let Some(suffix) = all_tail {
        out.extend_from_slice(suffix.as_slice());
    } else {
        write_result_formats(out, result_formats, res_fmt_count);
        out.extend_from_slice(tail);
    }

    record_parameter_copy(payload_copied);

    Ok(true)
}

/// 含 1D 借用数组或复合参数时的冷回退路径：用栈长缓存避免对复杂参数重复计算 `encoded_len`。
#[cold]
#[inline(never)]
fn encode_prepared_bind_execute_complex(
    out: &mut Vec<u8>,
    spec: BindExecMultiSpec<'_>,
    param_count: u16,
) -> Result<bool, Error> {
    let BindExecMultiSpec {
        staged_read_offset,
        statement,
        params,
        result_formats,
        res_fmt_count,
        res_fmt_bytes_len,
        all_tail,
        tail,
        max_bytes,
    } = spec;
    let stmt_bytes = statement.as_bytes();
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
    let format_count: u16 = if uniform_format.is_some() {
        1
    } else {
        param_count
    };
    let fmt_bytes_len = usize::from(format_count) * 2;
    let body_len = 8_usize
        .checked_add(stmt_bytes.len())
        .and_then(|n| n.checked_add(fmt_bytes_len))
        .and_then(|n| n.checked_add(values_bytes_len))
        .and_then(|n| n.checked_add(res_fmt_bytes_len))
        .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .and_then(|n| n.checked_add(tail.len()))
        .ok_or_else(|| Error::Limit("Bind+Execute frame overflow"))?;
    if !check_stage_budget(out, staged_read_offset, add, max_bytes)? {
        return Ok(false);
    }
    reserve_additional(out, add)?;

    let [fl0, fl1, fl2, fl3] = frame_len.to_be_bytes();
    let [fc0, fc1] = format_count.to_be_bytes();
    out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3, 0]);
    out.extend_from_slice(stmt_bytes);
    out.extend_from_slice(&[0, fc0, fc1]);
    if let Some(fmt) = uniform_format {
        out.extend_from_slice(&fmt.code().to_be_bytes());
    } else {
        for param in params {
            out.extend_from_slice(&param.format().code().to_be_bytes());
        }
    }
    out.extend_from_slice(&param_count.to_be_bytes());
    if use_stack {
        for (idx, param) in params.iter().enumerate() {
            let len_i32 = stack_lens.get(idx).copied().unwrap_or(-1);
            out.extend_from_slice(&len_i32.to_be_bytes());
            if len_i32 >= 0 {
                param.write_payload_bytes(out)?;
            }
        }
    } else {
        for param in params {
            param.write_wire_value(out)?;
        }
    }
    if let Some(suffix) = all_tail {
        out.extend_from_slice(suffix.as_slice());
    } else {
        write_result_formats(out, result_formats, res_fmt_count);
        out.extend_from_slice(tail);
    }
    record_parameter_copy(payload_copied);
    Ok(true)
}

/// 编码 `Bind` 报文（标签 `'B'`），自动校验游标名与语句名不含 NUL 字节。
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
    encode_bind_validated(
        out,
        portal.as_bytes(),
        statement.as_bytes(),
        params,
        result_formats,
        max_bytes,
    )
}

/// 编码 `Bind` 报文（标签 `'B'`，内部游标/语句名字节已保证无 NUL），支持所有内联标量、借用切片及零中间数组参数直接写入目标缓冲。
pub(crate) fn encode_bind_validated(
    out: &mut Vec<u8>,
    portal_bytes: &[u8],
    statement_bytes: &[u8],
    params: &[Parameter<'_>],
    result_formats: &ResultFormats,
    max_bytes: usize,
) -> Result<(), Error> {
    let (result_format_count, result_fmt_bytes_len) = result_formats_wire_len(result_formats)?;

    if params.is_empty() {
        let body_len = portal_bytes
            .len()
            .checked_add(statement_bytes.len())
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(result_fmt_bytes_len))
            .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
        let frame_len = frame_length_i32(body_len)?;
        let add = body_len
            .checked_add(5)
            .ok_or_else(|| Error::Limit("Bind frame overflow"))?;
        let _ = ensure_budget(out, add, max_bytes)?;
        reserve_additional(out, add)?;
        let [fl0, fl1, fl2, fl3] = frame_len.to_be_bytes();
        out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3]);
        out.extend_from_slice(portal_bytes);
        out.push(0);
        out.extend_from_slice(statement_bytes);
        out.extend_from_slice(&[0, 0, 0, 0, 0]);
        write_result_formats(out, result_formats, result_format_count);
        return Ok(());
    }

    if let [param] = params
        && let Some((fmt, maybe_bytes, jsonb_prefix)) =
            if let Some((fmt, maybe_bytes)) = param.fast_wire_slice() {
                Some((fmt, maybe_bytes, false))
            } else {
                param
                    .fast_jsonb_slice()
                    .map(|bytes| (crate::types::Format::Binary, Some(bytes), true))
            }
    {
        let (val_len_i32, payload_len) = match maybe_bytes {
            None => (-1_i32, 0_usize),
            Some(bytes) => {
                let total_payload = if jsonb_prefix {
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
        let body_len = portal_bytes
            .len()
            .checked_add(statement_bytes.len())
            .and_then(|n| n.checked_add(14))
            .and_then(|n| n.checked_add(payload_len))
            .and_then(|n| n.checked_add(result_fmt_bytes_len))
            .ok_or_else(|| Error::Limit("Bind message length overflow"))?;
        let frame_len = frame_length_i32(body_len)?;
        let add = body_len
            .checked_add(5)
            .ok_or_else(|| Error::Limit("Bind frame overflow"))?;
        let _ = ensure_budget(out, add, max_bytes)?;
        reserve_additional(out, add)?;
        let [fl0, fl1, fl2, fl3] = frame_len.to_be_bytes();
        let [fc0, fc1] = fmt.code().to_be_bytes();
        let [vl0, vl1, vl2, vl3] = val_len_i32.to_be_bytes();
        out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3]);
        out.extend_from_slice(portal_bytes);
        out.push(0);
        out.extend_from_slice(statement_bytes);
        out.extend_from_slice(&[0, 0, 1, fc0, fc1, 0, 1, vl0, vl1, vl2, vl3]);
        if let Some(bytes) = maybe_bytes {
            if jsonb_prefix {
                out.push(1);
            }
            out.extend_from_slice(bytes);
            #[cfg(feature = "diagnostics")]
            if payload_len > 0 {
                crate::diagnostics::parameter_copy(payload_len);
            }
        }
        write_result_formats(out, result_formats, result_format_count);
        return Ok(());
    }

    let param_count = u16::try_from(params.len())
        .map_err(|_| Error::Limit("Bind parameter count exceeds u16::MAX"))?;

    let mut stack_lens = [-1_i32; 16];
    let use_stack = params.len() <= stack_lens.len();
    let mut uniform_format = params.first().map(Parameter::format);
    let mut values_bytes_len = 0_usize;
    let mut payload_copied = 0_usize;
    for (idx, param) in params.iter().enumerate() {
        values_bytes_len = values_bytes_len
            .checked_add(4)
            .ok_or_else(|| Error::Limit("Bind parameter section overflow"))?;
        let (fmt, enc_len) = if let Some((fmt, maybe_bytes)) = param.fast_wire_slice() {
            (fmt, maybe_bytes.map(<[u8]>::len))
        } else if let Some(json_bytes) = param.fast_jsonb_slice() {
            let len = json_bytes
                .len()
                .checked_add(1)
                .ok_or_else(|| Error::Limit("Bind parameter value exceeds i32::MAX"))?;
            (crate::types::Format::Binary, Some(len))
        } else {
            (param.format(), param.encoded_len()?)
        };
        if let Some(first_fmt) = uniform_format
            && fmt != first_fmt
        {
            uniform_format = None;
        }
        let len_i32 = if let Some(byte_len) = enc_len {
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
    let format_count: u16 = if uniform_format.is_some() {
        1
    } else {
        param_count
    };
    let fmt_bytes_len = usize::from(format_count) * 2;

    let body_len = portal_bytes
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(statement_bytes.len()))
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(fmt_bytes_len))
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(values_bytes_len))
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(result_fmt_bytes_len))
        .ok_or_else(|| Error::Limit("Bind message length overflow"))?;

    let frame_len = frame_length_i32(body_len)?;
    let add = body_len
        .checked_add(5)
        .ok_or_else(|| Error::Limit("Bind frame overflow"))?;
    let _ = ensure_budget(out, add, max_bytes)?;
    reserve_additional(out, add)?;

    let [fl0, fl1, fl2, fl3] = frame_len.to_be_bytes();
    out.extend_from_slice(&[b'B', fl0, fl1, fl2, fl3]);
    out.extend_from_slice(portal_bytes);
    out.push(0);
    out.extend_from_slice(statement_bytes);
    let [fc0, fc1] = format_count.to_be_bytes();
    out.extend_from_slice(&[0, fc0, fc1]);
    if let Some(fmt) = uniform_format {
        out.extend_from_slice(&fmt.code().to_be_bytes());
    } else {
        for param in params {
            out.extend_from_slice(&param.format().code().to_be_bytes());
        }
    }

    out.extend_from_slice(&param_count.to_be_bytes());
    if use_stack {
        for (idx, param) in params.iter().enumerate() {
            let len_i32 = stack_lens.get(idx).copied().unwrap_or(-1);
            out.extend_from_slice(&len_i32.to_be_bytes());
            if len_i32 >= 0 {
                param.write_payload_bytes(out)?;
            }
        }
    } else {
        for param in params {
            param.write_wire_value(out)?;
        }
    }

    write_result_formats(out, result_formats, result_format_count);

    record_parameter_copy(payload_copied);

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
        if let Some((full, _)) = pkt.split_at_mut_checked(add)
            && let Some((h, rest)) = full.split_at_mut_checked(5)
            && let Some((p, tail)) = rest.split_at_mut_checked(portal_bytes.len())
            && tail.len() == 5
        {
            h.copy_from_slice(&[b'E', l0, l1, l2, l3]);
            p.copy_from_slice(portal_bytes);
            tail.copy_from_slice(&[0, r0, r1, r2, r3]);
            out.extend_from_slice(full);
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
        if let Some((full, _)) = pkt.split_at_mut_checked(add)
            && let Some((h, rest)) = full.split_at_mut_checked(6)
            && let Some((n, tail)) = rest.split_at_mut_checked(name.len())
            && tail.len() == 1
        {
            h.copy_from_slice(&[b'C', l0, l1, l2, l3, kind]);
            n.copy_from_slice(name);
            out.extend_from_slice(full);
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
        return Err(Error::Limit("CopyData batch exceeds max_packet_bytes"));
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
            assert_eq!(out.get(11..13), Some(count_bytes.as_slice()));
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
            assert_eq!(out.get(11..13), Some(count_bytes.as_slice()));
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
        let cols_fmt = ResultFormats::Columns(Box::from([Format::Binary, Format::Text]));
        let all_formats = [ResultFormats::BINARY, ResultFormats::TEXT, cols_fmt];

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
        // 超过 16 槽栈缓存长度的参数组，覆盖动态回退路径。
        let p20: Vec<Parameter<'_>> = (0_i32..20).map(Parameter::from).collect();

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
                }
            }
        }
    }

    #[test]
    fn text_results_use_the_default_bind_format() {
        let mut out = Vec::new();
        encode_bind_validated(&mut out, b"", b"", &[], &ResultFormats::TEXT, 13).unwrap();
        assert_eq!(out.as_slice(), b"B\0\0\0\x0c\0\0\0\0\0\0\0\0");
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
        for (kind, name) in [
            (b'S', "cpg_s1"),
            (b'P', "cpg_p42"),
            (b'S', long_name.as_str()),
        ] {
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
}
