//! PostgreSQL 19 启动握手、严格协议 3.2 校验、SCRAM-SHA-256(+PLUS) 与 OAUTHBEARER 认证。
//!
//! SCRAM 使用 `SASLprep` 规范化密码，用 PBKDF2 和 HMAC 派生认证密钥，并以常量时间验证服务端签名。
//! - 支持 PG 19 原生 RFC 7628 `OAUTHBEARER` 认证与错误挑战收尾。
//! - 严格校验 `server_version` 主版本 `>= 19`（拒绝 `"19foo"` 等畸形串），缓存全部 `ParameterStatus`。

use std::{borrow::Cow, collections::VecDeque, fmt, io, iter::FusedIterator};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac, digest::CtOutput};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "tls-custom")]
use crate::transport::tls::ChannelBindingDigest;
use crate::{
    Error,
    client::boundary::{Notification, push_notification},
    config::{AuthenticationPolicy, NotificationPolicy, SessionLimits},
    error::DatabaseError,
    transport::WireTransport,
    wire::{
        Authentication, BackendMessage, PROTOCOL_VERSION, TransactionStatus, encode_sasl_initial,
        parse_backend,
    },
};

/// 启动握手认证通过后为连续参数缓冲预留的默认字节容量（覆盖典型 PostgreSQL 19 全部 14 项启动参数）。
const STARTUP_PARAM_BYTES_HINT: usize = 384;
/// 启动握手认证通过后为参数索引表预留的默认槽位数。
const STARTUP_PARAM_SLOTS_HINT: usize = 16;
/// RFC 7628 §3.2.2 固定非敏感 OAuth 错误挑战确认帧（`'p'` + 长度 5 + `0x01`）。
const OAUTH_FAILED_ACK: [u8; 6] = [b'p', 0, 0, 0, 5, 0x01];
/// 触发连续缓冲紧凑回收的最小容量门槛，避免小会话频繁搬移。
const PARAM_COMPACT_FLOOR_BYTES: usize = 1024;

/// 连续 UTF-8 缓冲中的单条参数键值区间（16 字节紧凑槽位）。
#[derive(Clone, Copy)]
struct ParamSlot {
    name_start: u32,
    name_end: u32,
    val_start: u32,
    val_end: u32,
}

/// 连续 UTF-8 缓冲存储的 PostgreSQL 会话参数表（`ParameterStatus` 键值缓存）。
///
/// 所有键名与参数值紧凑存放于单一 `String` 中并按键名升序索引，
/// 消除建连握手期逐项 `String` 堆分配，同时读取期零 `str::from_utf8` 重验；
/// 运行期参数更新支持零分配原地更新，并在产生显著空洞或缩容时自动紧凑回收。
#[derive(Clone)]
pub struct SessionParameters {
    data: String,
    entries: Vec<ParamSlot>,
    live_bytes: usize,
}

impl SessionParameters {
    /// 构造空会话参数表（零堆分配）。
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            data: String::new(),
            entries: Vec::new(),
            live_bytes: 0,
        }
    }

    /// 在收到 `AuthenticationOk` 且参数表仍为空时，按典型启动规模与配置上限一次性预留缓冲与索引槽。
    fn reserve_startup_capacity(&mut self, limits: SessionLimits) -> Result<(), Error> {
        if self.entries.is_empty() && self.data.is_empty() {
            let data_cap = limits.max_parameter_bytes.min(STARTUP_PARAM_BYTES_HINT);
            let entry_cap = limits.max_parameters.min(STARTUP_PARAM_SLOTS_HINT);
            if data_cap > 0 {
                self.data.try_reserve(data_cap)?;
            }
            if entry_cap > 0 {
                self.entries.try_reserve(entry_cap)?;
            }
        }
        Ok(())
    }

    /// 已缓存的参数条目数。
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 参数表是否为空。
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 按键名二分查找已缓存参数值（零分配、O(log N)）。
    #[must_use]
    #[inline]
    pub fn get(&self, name: &str) -> Option<&str> {
        let idx = self.find_index(name).ok()?;
        let slot = *self.entries.get(idx)?;
        Some(self.slice_str(slot.val_start, slot.val_end))
    }

    /// 判断参数表是否包含指定键名。
    #[must_use]
    #[inline]
    pub fn contains_key(&self, name: &str) -> bool {
        self.find_index(name).is_ok()
    }

    /// 按参数名升序遍历全部 `(name, value)` 对（精确长度熔断迭代器）。
    #[must_use]
    #[inline]
    pub fn iter(&self) -> SessionParametersIter<'_> {
        SessionParametersIter {
            data: &self.data,
            entries: self.entries.iter(),
        }
    }

    #[inline]
    fn slice_bytes(&self, start: u32, end: u32) -> &[u8] {
        let s = usize::try_from(start).unwrap_or(0);
        let e = usize::try_from(end).unwrap_or(0);
        self.data.as_bytes().get(s..e).unwrap_or_default()
    }

    #[inline]
    fn slice_str(&self, start: u32, end: u32) -> &str {
        decode_param_slice(&self.data, start, end)
    }

    #[inline]
    fn find_index(&self, name: &str) -> Result<usize, usize> {
        // UTF-8 字节字典序与标量值序严格一致，二分查找直接比对原始字节切片。
        let needle = name.as_bytes();
        self.entries
            .binary_search_by(|slot| self.slice_bytes(slot.name_start, slot.name_end).cmp(needle))
    }

    /// 按 `SessionLimits` 插入或更新参数，超限或内存不足时保持原表完整不变。
    pub(super) fn upsert(
        &mut self,
        name: &str,
        value: &str,
        limits: SessionLimits,
    ) -> Result<(), Error> {
        match self.find_index(name) {
            Ok(idx) => {
                let Some(old_slot) = self.entries.get(idx).copied() else {
                    return Ok(());
                };
                let old_val = self.slice_bytes(old_slot.val_start, old_slot.val_end);
                let new_live = self
                    .live_bytes
                    .saturating_sub(old_val.len())
                    .checked_add(value.len())
                    .filter(|&total| total <= limits.max_parameter_bytes)
                    .ok_or_else(|| Error::Limit("session exceeded max_parameter_bytes"))?;
                if old_val == value.as_bytes() {
                    return Ok(());
                }
                if value.len() <= old_val.len() {
                    let v_start = usize::try_from(old_slot.val_start).unwrap_or(0);
                    let v_old_end = usize::try_from(old_slot.val_end).unwrap_or(0);
                    let shrink = v_old_end.saturating_sub(v_start.saturating_add(value.len()));
                    let shrink_u32 = u32::try_from(shrink).unwrap_or(0);
                    let new_end_u32 = old_slot.val_end.saturating_sub(shrink_u32);
                    // 在已校验字符边界上原地替换并紧凑回缩，零堆分配、零空洞且全程保持 String 有效 UTF-8。
                    self.data.replace_range(v_start..v_old_end, value);
                    if let Some(slot) = self.entries.get_mut(idx) {
                        slot.val_end = new_end_u32;
                    }
                    if shrink_u32 > 0 {
                        for slot in &mut self.entries {
                            if slot.name_start >= old_slot.val_end {
                                slot.name_start = slot.name_start.saturating_sub(shrink_u32);
                                slot.name_end = slot.name_end.saturating_sub(shrink_u32);
                            }
                            if slot.val_start >= old_slot.val_end {
                                slot.val_start = slot.val_start.saturating_sub(shrink_u32);
                                slot.val_end = slot.val_end.saturating_sub(shrink_u32);
                            }
                        }
                    }
                    self.live_bytes = new_live;
                    // 缩短大参数值时尽力回收历史峰值容量，避免不同键轮番增长后长期滞留大缓冲。
                    if self.data.capacity()
                        > new_live.saturating_mul(2).max(PARAM_COMPACT_FLOOR_BYTES)
                    {
                        drop(self.compact_with(None, None, new_live));
                    }
                    return Ok(());
                }
                let append_end = self.data.len().checked_add(value.len());
                let need_compact = append_end.is_none_or(|end| {
                    u32::try_from(end).is_err()
                        || end > new_live.saturating_mul(2).max(PARAM_COMPACT_FLOOR_BYTES)
                });
                if need_compact {
                    return self.compact_with(Some((idx, value)), None, new_live);
                }
                let Some(end_usize) = append_end else {
                    return Err(Error::Limit("session exceeded max_parameter_bytes"));
                };
                let val_start = u32::try_from(self.data.len())
                    .map_err(|_| Error::Limit("session exceeded max_parameter_bytes"))?;
                let val_end = u32::try_from(end_usize)
                    .map_err(|_| Error::Limit("session exceeded max_parameter_bytes"))?;
                self.data.try_reserve(value.len())?;
                self.data.push_str(value);
                if let Some(slot) = self.entries.get_mut(idx) {
                    slot.val_start = val_start;
                    slot.val_end = val_end;
                }
                self.live_bytes = new_live;
                Ok(())
            }
            Err(insert_at) => {
                if self.entries.len() >= limits.max_parameters {
                    return Err(Error::Limit("session exceeded max_parameters"));
                }
                let add_bytes = name
                    .len()
                    .checked_add(value.len())
                    .ok_or_else(|| Error::Limit("session exceeded max_parameter_bytes"))?;
                let new_live = self
                    .live_bytes
                    .checked_add(add_bytes)
                    .filter(|&total| total <= limits.max_parameter_bytes)
                    .ok_or_else(|| Error::Limit("session exceeded max_parameter_bytes"))?;
                let append_end = self.data.len().checked_add(add_bytes);
                let need_compact = append_end.is_none_or(|end| {
                    u32::try_from(end).is_err()
                        || (self.data.len() > self.live_bytes
                            && end > new_live.saturating_mul(2).max(PARAM_COMPACT_FLOOR_BYTES))
                });
                if need_compact {
                    return self.compact_with(None, Some((insert_at, name, value)), new_live);
                }
                let name_start = u32::try_from(self.data.len())
                    .map_err(|_| Error::Limit("session exceeded max_parameter_bytes"))?;
                let name_end_usize = self
                    .data
                    .len()
                    .checked_add(name.len())
                    .ok_or_else(|| Error::Limit("session exceeded max_parameter_bytes"))?;
                let name_end = u32::try_from(name_end_usize)
                    .map_err(|_| Error::Limit("session exceeded max_parameter_bytes"))?;
                let val_end_usize = name_end_usize
                    .checked_add(value.len())
                    .ok_or_else(|| Error::Limit("session exceeded max_parameter_bytes"))?;
                let val_end = u32::try_from(val_end_usize)
                    .map_err(|_| Error::Limit("session exceeded max_parameter_bytes"))?;
                self.entries.try_reserve(1)?;
                self.data.try_reserve(add_bytes)?;
                self.data.push_str(name);
                self.data.push_str(value);
                self.entries.insert(
                    insert_at,
                    ParamSlot {
                        name_start,
                        name_end,
                        val_start: name_end,
                        val_end,
                    },
                );
                self.live_bytes = new_live;
                Ok(())
            }
        }
    }

    /// 重建紧凑 UTF-8 缓冲，在单一新缓冲中完成可选更新/插入并释放历史空洞（强异常安全）。
    fn compact_with(
        &mut self,
        update: Option<(usize, &str)>,
        insert: Option<(usize, &str, &str)>,
        new_live: usize,
    ) -> Result<(), Error> {
        let _ = u32::try_from(new_live)
            .map_err(|_| Error::Limit("session exceeded max_parameter_bytes"))?;
        let mut new_data = String::new();
        if new_live > 0 {
            new_data.try_reserve_exact(new_live)?;
        }
        if let Some((ins_idx, ins_k, ins_v)) = insert {
            let new_count = self.entries.len().saturating_add(1);
            let mut new_entries = Vec::new();
            new_entries.try_reserve_exact(new_count)?;
            let push_pair = |data: &mut String, entries: &mut Vec<ParamSlot>, k: &str, v: &str| {
                let name_start = u32::try_from(data.len()).unwrap_or(0);
                data.push_str(k);
                let name_end = u32::try_from(data.len()).unwrap_or(0);
                data.push_str(v);
                let val_end = u32::try_from(data.len()).unwrap_or(0);
                entries.push(ParamSlot {
                    name_start,
                    name_end,
                    val_start: name_end,
                    val_end,
                });
            };
            for (i, &slot) in self.entries.iter().enumerate() {
                if i == ins_idx {
                    push_pair(&mut new_data, &mut new_entries, ins_k, ins_v);
                }
                let k = self.slice_str(slot.name_start, slot.name_end);
                let v = match update {
                    Some((upd_idx, new_v)) if i == upd_idx => new_v,
                    _ => self.slice_str(slot.val_start, slot.val_end),
                };
                push_pair(&mut new_data, &mut new_entries, k, v);
            }
            if ins_idx >= self.entries.len() {
                push_pair(&mut new_data, &mut new_entries, ins_k, ins_v);
            }
            self.entries = new_entries;
        } else {
            // 纯更新或紧缩不改变条目数，原地改写偏移即可免除新的索引表堆分配。
            let old_data = self.data.as_str();
            for (i, slot) in self.entries.iter_mut().enumerate() {
                let k = decode_param_slice(old_data, slot.name_start, slot.name_end);
                let v = match update {
                    Some((upd_idx, new_v)) if i == upd_idx => new_v,
                    _ => decode_param_slice(old_data, slot.val_start, slot.val_end),
                };
                let name_start = u32::try_from(new_data.len()).unwrap_or(0);
                new_data.push_str(k);
                let name_end = u32::try_from(new_data.len()).unwrap_or(0);
                new_data.push_str(v);
                let val_end = u32::try_from(new_data.len()).unwrap_or(0);
                *slot = ParamSlot {
                    name_start,
                    name_end,
                    val_start: name_end,
                    val_end,
                };
            }
        }
        self.data = new_data;
        self.live_bytes = new_live;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn from_test_pairs(pairs: &[(&str, &str)]) -> Self {
        let mut params = Self::empty();
        let limits = SessionLimits::standard();
        for &(k, v) in pairs {
            drop(params.upsert(k, v, limits));
        }
        params
    }
}

#[inline]
fn decode_param_slice(data: &str, start: u32, end: u32) -> &str {
    let s = usize::try_from(start).unwrap_or(0);
    let e = usize::try_from(end).unwrap_or(0);
    data.get(s..e).unwrap_or_default()
}

impl fmt::Debug for SessionParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionParameters")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for SessionParameters {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for SessionParameters {}

impl<'a> IntoIterator for &'a SessionParameters {
    type Item = (&'a str, &'a str);
    type IntoIter = SessionParametersIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// 按参数名升序遍历 [`SessionParameters`] 的精确长度熔断迭代器。
#[derive(Clone)]
pub struct SessionParametersIter<'a> {
    data: &'a str,
    entries: std::slice::Iter<'a, ParamSlot>,
}

impl fmt::Debug for SessionParametersIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionParametersIter")
            .field("remaining", &self.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for SessionParametersIter<'a> {
    type Item = (&'a str, &'a str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let slot = *self.entries.next()?;
        Some((
            decode_param_slice(self.data, slot.name_start, slot.name_end),
            decode_param_slice(self.data, slot.val_start, slot.val_end),
        ))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

impl DoubleEndedIterator for SessionParametersIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let slot = *self.entries.next_back()?;
        Some((
            decode_param_slice(self.data, slot.name_start, slot.name_end),
            decode_param_slice(self.data, slot.val_start, slot.val_end),
        ))
    }
}

impl ExactSizeIterator for SessionParametersIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

impl FusedIterator for SessionParametersIter<'_> {}

/// 启动握手建立的服务端会话信息（含连续缓冲紧凑存储的 `ParameterStatus` 缓存）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    /// 解析得到的主版本号（保证 `>= 19`）。
    pub server_major_version: u32,
    /// 服务端后端进程号（可用于查询取消）。
    pub backend_pid: i32,
    /// 取消密钥长度（0 表示服务端未发送 `BackendKeyData`）。
    pub cancel_key_len: usize,
    /// 全部服务端 `ParameterStatus` 键值缓存（如 `server_version`、`client_encoding`、`in_hot_standby`、`TimeZone`）。
    pub parameters: SessionParameters,
}

impl ServerInfo {
    /// 服务端报告的原始 `server_version` 字符串。
    #[must_use]
    #[inline]
    pub fn server_version(&self) -> &str {
        self.parameters.get("server_version").unwrap_or_default()
    }

    /// 客户端字符编码（建连与运行期均严格验证为 `UTF8`）。
    #[must_use]
    #[inline]
    pub fn client_encoding(&self) -> &str {
        self.parameters.get("client_encoding").unwrap_or("UTF8")
    }

    /// 按键名查询已缓存的运行时参数（零往返读取主备状态、时区、只读模式等）。
    #[must_use]
    #[inline]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters.get(name)
    }

    /// 便捷判断当前连接是否位于热备只读实例（`in_hot_standby == "on"`）。
    #[must_use]
    #[inline]
    pub fn in_hot_standby(&self) -> bool {
        self.parameter("in_hot_standby") == Some("on")
    }

    #[cfg(test)]
    pub(crate) fn for_test(version: &str, major: u32, backend_pid: i32) -> Self {
        Self {
            server_major_version: major,
            backend_pid,
            cancel_key_len: 0,
            parameters: SessionParameters::from_test_pairs(&[
                ("server_version", version),
                ("client_encoding", "UTF8"),
            ]),
        }
    }
}

/// 握手输出结果（含受保护的取消密钥）。
pub(crate) struct StartupOutcome {
    pub(crate) server_info: ServerInfo,
    pub(super) parameter_budget: ParameterBudget,
    pub(crate) cancel_key: Option<super::cancel::CancelSecret>,
    pub(crate) notifications: VecDeque<Notification>,
    pub(crate) tx_status: TransactionStatus,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ParameterBudget {
    limits: SessionLimits,
}

impl ParameterBudget {
    pub(crate) const fn new(limits: SessionLimits) -> Self {
        Self { limits }
    }

    pub(super) fn update(
        &self,
        parameters: &mut SessionParameters,
        name: &str,
        value: &str,
    ) -> Result<(), Error> {
        parameters.upsert(name, value, self.limits)
    }
}

/// 严格校验 `server_version` 字符串：主版本必须是纯 ASCII 数字且 `>= 19`。
///
/// 接受标准发行版（如 `19.0`、`19.2 (Ubuntu ...)`）与官方预发布后缀（`19beta1`、`19rc1`、`19devel`），
/// 拒绝空串、低版本与非标准畸形后缀（如 `19foo`、`19beta`、`19.`）。
pub(crate) fn parse_pg19_major_version(version: &str) -> Result<u32, Error> {
    let token = version
        .split(|c: char| c.is_ascii_whitespace())
        .next()
        .unwrap_or_default();
    if token.is_empty() {
        return Err(Error::Unsupported("empty PostgreSQL server_version"));
    }
    let digit_end = token.bytes().take_while(u8::is_ascii_digit).count();
    let (major_str, rest) = token
        .split_at_checked(digit_end)
        .ok_or_else(|| Error::Unsupported("invalid PostgreSQL server_version format"))?;
    if major_str.is_empty() {
        return Err(Error::Unsupported(
            "invalid PostgreSQL server_version format",
        ));
    }
    if !rest.is_empty() {
        if let Some(after_dot) = rest.strip_prefix('.') {
            if after_dot.is_empty() || !after_dot.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Unsupported(
                    "invalid minor version in PostgreSQL server_version",
                ));
            }
        } else if let Some(num) = rest
            .strip_prefix("beta")
            .or_else(|| rest.strip_prefix("rc"))
        {
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Unsupported(
                    "invalid prerelease suffix in PostgreSQL server_version",
                ));
            }
        } else if rest != "devel" {
            return Err(Error::Unsupported(
                "invalid PostgreSQL server_version format",
            ));
        }
    }
    let major = major_str
        .parse::<u32>()
        .map_err(|_| Error::Unsupported("PostgreSQL server_version major overflow"))?;
    if major < 19 {
        return Err(Error::Unsupported(
            "compio-postgres requires PostgreSQL 19 or newer",
        ));
    }
    Ok(major)
}

/// 执行完整的 PostgreSQL 19 / 协议 3.2 启动与认证握手。
pub(crate) async fn perform_startup<T: WireTransport>(
    transport: &mut T,
    startup: Zeroizing<Vec<u8>>,
    startup_already_sent: bool,
    auth: &AuthenticationPolicy,
    limits: SessionLimits,
    notification_policy: NotificationPolicy,
) -> Result<StartupOutcome, Error> {
    let mut startup_guard =
        std::mem::DropGuard::new(transport, |t| t.as_transport_mut().break_connection());
    startup_guard.as_transport().check_owner()?;
    let max_request_len = {
        let tr = startup_guard.as_transport_mut();
        if startup_already_sent {
            drop(startup);
        } else {
            tr.send_sensitive(startup).await?;
        }
        tr.max_request_len()
    };

    let mut authenticated = false;
    let mut seen_negotiate = false;
    let mut scram_state: Option<ScramClientState<'_>> = None;
    let mut oauth_sent = false;
    let mut oauth_failed_ack = false;

    let mut parameters = SessionParameters::empty();
    let parameter_budget = ParameterBudget::new(limits);
    let mut notifications = VecDeque::new();
    let mut messages_left = limits.max_startup_messages;
    let mut backend_pid = 0_i32;
    let mut cancel_key: Option<super::cancel::CancelSecret> = None;

    loop {
        let tr = startup_guard.as_transport_mut();
        let _ = tr.next_frame_after_owner_check().await?;
        let mut pending_packet: Option<Zeroizing<Vec<u8>>> = None;
        while let Some(frame) = tr.try_current_frame()? {
            let mut sensitive_frame = false;
            let next_action = {
                let msg = parse_backend(frame)?;
                if !matches!(msg, BackendMessage::ErrorResponse(_)) {
                    messages_left = messages_left
                        .checked_sub(1)
                        .ok_or_else(|| Error::Limit("startup exceeded max_startup_messages"))?;
                }
                match msg {
                    BackendMessage::NegotiateProtocolVersion(neg) => {
                        if seen_negotiate || authenticated || scram_state.is_some() || oauth_sent {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "unexpected or duplicate NegotiateProtocolVersion during startup",
                            )));
                        }
                        seen_negotiate = true;
                        if (neg.protocol_version >> 16) != (PROTOCOL_VERSION >> 16) {
                            return Err(Error::Unsupported(
                                "server reported an incompatible PostgreSQL wire protocol major version",
                            ));
                        }
                        if neg.protocol_version < PROTOCOL_VERSION {
                            return Err(Error::Unsupported(
                                "server attempted to downgrade below PostgreSQL wire protocol 3.2",
                            ));
                        }
                        if neg.protocol_version > PROTOCOL_VERSION {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "server reported NegotiateProtocolVersion higher than requested 3.2",
                            )));
                        }
                        if !neg.unrecognized_options.is_empty() {
                            return Err(Error::Unsupported(
                                "server rejected one or more protocol 3.2 startup options",
                            ));
                        }
                        StartupStep::Continue
                    }
                    BackendMessage::Authentication(auth_msg) => {
                        if authenticated {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "unexpected Authentication message after AuthenticationOk",
                            )));
                        }
                        match auth_msg {
                            Authentication::Ok => {
                                if oauth_failed_ack {
                                    return Err(Error::Authentication(io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        "server sent AuthenticationOk after OAUTHBEARER error challenge",
                                    )));
                                }
                                if !matches!(auth, AuthenticationPolicy::AllowAuthenticationOk)
                                    && scram_state.is_none()
                                    && !oauth_sent
                                {
                                    return Err(Error::Authentication(io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        "server returned AuthenticationOk without satisfying configured SASL policy",
                                    )));
                                }
                                if let Some(ref st) = scram_state
                                    && !matches!(st.server_proof, ServerProof::Verified)
                                {
                                    return Err(Error::Authentication(io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        "server skipped SCRAM-SHA-256 server signature verification",
                                    )));
                                }
                                authenticated = true;
                                parameters.reserve_startup_capacity(limits)?;
                                StartupStep::Continue
                            }
                            Authentication::Sasl(mechanisms) => {
                                if scram_state.is_some() || oauth_sent {
                                    return Err(Error::Authentication(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "duplicate AuthenticationSASL message",
                                    )));
                                }
                                let mut offered = SaslOffered::default();
                                for mechanism in mechanisms.iter() {
                                    match mechanism {
                                        "SCRAM-SHA-256" => offered.has_scram = true,
                                        "SCRAM-SHA-256-PLUS" => offered.has_scram_plus = true,
                                        "OAUTHBEARER" => offered.has_oauth = true,
                                        _ => {}
                                    }
                                }
                                StartupStep::SaslInit(offered)
                            }
                            Authentication::SaslContinue(data) => {
                                if let Some(ref mut scram) = scram_state {
                                    let packet =
                                        scram.process_server_first(data, max_request_len)?;
                                    StartupStep::SendPacket(packet)
                                } else if oauth_sent && !oauth_failed_ack {
                                    // RFC 7628 §3.2.2：服务端返回 OAuth 错误 JSON，客户端发送单字节 0x01 确认帧以收取 ErrorResponse。
                                    if OAUTH_FAILED_ACK.len() > max_request_len {
                                        return Err(Error::Limit(
                                            "SASLResponse exceeds max_request_len",
                                        ));
                                    }
                                    oauth_failed_ack = true;
                                    let mut pkt = Vec::new();
                                    pkt.try_reserve_exact(OAUTH_FAILED_ACK.len())?;
                                    pkt.extend_from_slice(&OAUTH_FAILED_ACK);
                                    StartupStep::SendPacket(Zeroizing::new(pkt))
                                } else {
                                    return Err(Error::Authentication(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unexpected AuthenticationSASLContinue",
                                    )));
                                }
                            }
                            Authentication::SaslFinal(data) => {
                                let Some(ref mut scram) = scram_state else {
                                    return Err(Error::Authentication(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unexpected AuthenticationSASLFinal",
                                    )));
                                };
                                scram.verify_server_final(data)?;
                                StartupStep::Continue
                            }
                            Authentication::CleartextPassword
                            | Authentication::Md5Password(_)
                            | Authentication::KerberosV5
                            | Authentication::Gss
                            | Authentication::GssContinue(_)
                            | Authentication::Sspi => {
                                return Err(Error::Unsupported(
                                    "server requested an unsupported authentication mechanism (expected SCRAM-SHA-256, OAUTHBEARER, or AuthenticationOk)",
                                ));
                            }
                        }
                    }
                    BackendMessage::ParameterStatus { name, value } => {
                        if !authenticated {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "received ParameterStatus before AuthenticationOk",
                            )));
                        }
                        parameter_budget.update(&mut parameters, name, value)?;
                        StartupStep::Continue
                    }
                    BackendMessage::BackendKeyData(key) => {
                        if !authenticated {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "received BackendKeyData before AuthenticationOk",
                            )));
                        }
                        if cancel_key.is_some() {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "duplicate BackendKeyData during startup",
                            )));
                        }
                        backend_pid = key.process_id;
                        cancel_key = Some(super::cancel::CancelSecret::from_slice(key.secret_key));
                        sensitive_frame = true;
                        StartupStep::Continue
                    }
                    BackendMessage::NoticeResponse(_) => StartupStep::Continue,
                    BackendMessage::NotificationResponse {
                        process_id,
                        channel,
                        payload,
                    } => {
                        if !authenticated {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "received NotificationResponse before AuthenticationOk",
                            )));
                        }
                        push_notification(
                            &mut notifications,
                            notification_policy,
                            process_id,
                            channel,
                            payload,
                        )?;
                        StartupStep::Continue
                    }
                    BackendMessage::ErrorResponse(err) => {
                        let db_err = DatabaseError::from_response(err);
                        return Err(Error::Database(db_err));
                    }
                    BackendMessage::ReadyForQuery(tx_status) => {
                        if !authenticated {
                            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                                "received ReadyForQuery before AuthenticationOk",
                            )));
                        }
                        StartupStep::Ready(tx_status)
                    }
                    _ => {
                        return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                            "unexpected backend message during startup",
                        )));
                    }
                }
            };
            if sensitive_frame {
                tr.consume_sensitive_frame()?;
            } else {
                tr.consume_frame()?;
            }

            match next_action {
                StartupStep::Continue => continue,
                StartupStep::SaslInit(offered) => {
                    let (is_tls, gs2) = cfg_select! {
                        feature = "tls-custom" => {{
                            let tls_info = tr.tls_info();
                            let binding_available = tls_info
                                .is_some_and(|info| info.channel_binding_available);
                            let use_plus = offered.has_scram_plus
                                && matches!(
                                    auth,
                                    AuthenticationPolicy::ScramSha256Plus { .. }
                                        | AuthenticationPolicy::ScramSha256Auto { .. }
                                );
                            let mode = if use_plus && let Some(digest) = tr.tls_channel_binding() {
                                Gs2Mode::Required(digest)
                            } else if binding_available
                                && matches!(auth, AuthenticationPolicy::ScramSha256Auto { .. })
                            {
                                // 自动协商时用 y 标明客户端支持绑定，使服务端能检测机制列表被降级。
                                Gs2Mode::SupportedNotUsed
                            } else {
                                Gs2Mode::NotSupported
                            };
                            (tls_info.is_some(), mode)
                        }}
                        _ => (false, Gs2Mode::NotSupported),
                    };
                    if matches!(auth, AuthenticationPolicy::OAuthBearer { .. }) && !is_tls {
                        return Err(Error::Authentication(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "OAUTHBEARER requires TLS",
                        )));
                    }
                    pending_packet = Some(handle_sasl_init(
                        auth,
                        offered,
                        gs2,
                        max_request_len,
                        &mut scram_state,
                        &mut oauth_sent,
                    )?);
                    break;
                }
                StartupStep::SendPacket(packet) => {
                    pending_packet = Some(packet);
                    break;
                }
                StartupStep::Ready(tx_status) => {
                    let server_version = parameters.get("server_version").ok_or_else(|| {
                        Error::Unsupported("missing server_version ParameterStatus")
                    })?;
                    let server_major_version = parse_pg19_major_version(server_version)?;
                    let client_encoding = parameters.get("client_encoding").unwrap_or_default();
                    if !client_encoding.eq_ignore_ascii_case("UTF8") {
                        return Err(Error::Unsupported("server client_encoding must be UTF8"));
                    }
                    if tr.has_unsent() {
                        tr.flush_sends_after_owner_check().await?;
                    }
                    tr.finish_startup();
                    let _ = std::mem::DropGuard::dismiss(startup_guard);
                    let cancel_key_len = cancel_key.as_ref().map_or(0, |k| k.len());
                    return Ok(StartupOutcome {
                        parameter_budget,
                        server_info: ServerInfo {
                            server_major_version,
                            backend_pid,
                            cancel_key_len,
                            parameters,
                        },
                        cancel_key,
                        notifications,
                        tx_status,
                    });
                }
            }
        }
        let Some(packet) = pending_packet else {
            continue;
        };
        startup_guard
            .as_transport_mut()
            .send_sensitive(packet)
            .await?;
    }
}

#[derive(Default)]
struct SaslOffered {
    has_scram: bool,
    has_scram_plus: bool,
    has_oauth: bool,
}

enum StartupStep {
    Continue,
    SaslInit(SaslOffered),
    SendPacket(Zeroizing<Vec<u8>>),
    Ready(TransactionStatus),
}

fn handle_sasl_init<'p>(
    policy: &'p AuthenticationPolicy,
    offered: SaslOffered,
    gs2: Gs2Mode,
    max_request_len: usize,
    scram_slot: &mut Option<ScramClientState<'p>>,
    oauth_sent: &mut bool,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (password, iterations) = match policy {
        AuthenticationPolicy::AllowAuthenticationOk => {
            return Err(Error::Authentication(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SASL authentication is disabled by policy",
            )));
        }
        AuthenticationPolicy::OAuthBearer { token, host, port } => {
            if !offered.has_oauth {
                return Err(Error::Authentication(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "server does not advertise OAUTHBEARER",
                )));
            }
            let packet =
                encode_oauthbearer_initial_packet(token, host.as_deref(), *port, max_request_len)?;
            *oauth_sent = true;
            return Ok(packet);
        }
        AuthenticationPolicy::ScramSha256Plus { .. } if !gs2.has_channel_binding() => {
            return Err(Error::Authentication(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SCRAM-SHA-256-PLUS requires TLS channel binding and server support",
            )));
        }
        AuthenticationPolicy::ScramSha256 {
            password,
            max_iterations,
        }
        | AuthenticationPolicy::ScramSha256Plus {
            password,
            max_iterations,
        }
        | AuthenticationPolicy::ScramSha256Auto {
            password,
            max_iterations,
        } => (password, *max_iterations),
    };
    let mechanism = if offered.has_scram_plus && gs2.has_channel_binding() {
        "SCRAM-SHA-256-PLUS"
    } else if offered.has_scram {
        "SCRAM-SHA-256"
    } else {
        return Err(Error::Authentication(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "server did not offer an allowed SCRAM mechanism",
        )));
    };
    let (state, packet) =
        ScramClientState::start(password, iterations, gs2, mechanism, max_request_len)?;
    *scram_slot = Some(state);
    Ok(packet)
}

/// 将 RFC 7628 `OAUTHBEARER` 初始响应直接封装为 `SASLInitialResponse` 完整线帧（单次 `Zeroizing` 堆分配）。
fn encode_oauthbearer_initial_packet(
    token: &str,
    host: Option<&str>,
    port: Option<u16>,
    max_request_len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    const MECHANISM: &[u8] = b"OAUTHBEARER";
    let payload_len = crate::config::oauth_payload_len(token, host, port);
    let (_, total_len) = crate::wire::frontend::sasl_initial_size("OAUTHBEARER", payload_len)?;
    if total_len > max_request_len {
        return Err(Error::Limit("SASLInitialResponse exceeds max_request_len"));
    }
    let frame_len = i32::try_from(total_len.saturating_sub(1))
        .map_err(|_| Error::Limit("SASLInitialResponse frame overflow"))?;
    let payload_len_i32 = i32::try_from(payload_len)
        .map_err(|_| Error::Limit("SASLInitialResponse payload length overflow"))?;
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(total_len)?;
    out.push(b'p');
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.extend_from_slice(MECHANISM);
    out.push(0);
    out.extend_from_slice(&payload_len_i32.to_be_bytes());
    out.extend_from_slice(b"n,,\x01");
    if let Some(h) = host {
        out.extend_from_slice(b"host=");
        out.extend_from_slice(h.as_bytes());
        out.push(0x01);
    }
    if let Some(p) = port {
        out.extend_from_slice(b"port=");
        let mut digits = [0_u8; 5];
        let mut n = p;
        let mut pos = digits.len();
        loop {
            pos = pos.saturating_sub(1);
            if let Some(slot) = digits.get_mut(pos) {
                *slot = b'0' + u8::try_from(n % 10).unwrap_or(0);
            }
            n /= 10;
            if n == 0 {
                break;
            }
        }
        if let Some(port_bytes) = digits.get(pos..) {
            out.extend_from_slice(port_bytes);
        }
        out.push(0x01);
    }
    out.extend_from_slice(b"auth=Bearer ");
    out.extend_from_slice(token.as_bytes());
    out.extend_from_slice(b"\x01\x01");
    Ok(out)
}

type ScramTag = CtOutput<Hmac<Sha256>>;

enum Gs2Mode {
    NotSupported,
    #[cfg(feature = "tls-custom")]
    SupportedNotUsed,
    #[cfg(feature = "tls-custom")]
    Required(ChannelBindingDigest),
}

impl Gs2Mode {
    #[inline]
    const fn has_channel_binding(&self) -> bool {
        cfg_select! {
            feature = "tls-custom" => matches!(self, Self::Required(_)),
            _ => {{
                let _ = self;
                false
            }}
        }
    }
}

enum ServerProof {
    AwaitingChallenge,
    AwaitingVerifier(Zeroizing<[u8; 32]>),
    Verified,
}

struct ScramClientState<'p> {
    password: &'p str,
    max_iterations: u32,
    gs2_header: &'static str,
    #[cfg(feature = "tls-custom")]
    channel_binding: Option<ChannelBindingDigest>,
    client_nonce: [u8; 24],
    server_proof: ServerProof,
}

impl<'p> ScramClientState<'p> {
    const FIRST_PREFIX: &[u8] = b"n=,r=";

    fn start(
        password: &'p str,
        max_iterations: u32,
        gs2: Gs2Mode,
        mechanism: &'static str,
        max_request_len: usize,
    ) -> Result<(Self, Zeroizing<Vec<u8>>), Error> {
        let mut nonce_raw = [0_u8; 18];
        getrandom::fill(&mut nonce_raw).map_err(|_| {
            Error::Authentication(io::Error::other("failed to generate SCRAM random nonce"))
        })?;
        let mut client_nonce = [0_u8; 24];
        STANDARD
            .encode_slice(nonce_raw, &mut client_nonce)
            .map_err(|_| scram_err("invalid SCRAM nonce length"))?;
        nonce_raw.zeroize();

        #[cfg(feature = "tls-custom")]
        let (gs2_header, channel_binding) = match gs2 {
            Gs2Mode::NotSupported => ("n,,", None),
            Gs2Mode::SupportedNotUsed => ("y,,", None),
            Gs2Mode::Required(cb) => ("p=tls-server-end-point,,", Some(cb)),
        };
        #[cfg(not(feature = "tls-custom"))]
        let gs2_header = match gs2 {
            Gs2Mode::NotSupported => "n,,",
        };

        // GS2 头（最长 24 B）+ "n=,r="（5 B）+ client_nonce（24 B）总计 <= 53 B，
        // 在栈上拼装后直接编码进最终 SASLInitialResponse 线帧，省去中间载荷 Vec 堆分配。
        let mut initial_stack = Zeroizing::new([0_u8; 64]);
        let hdr_len = gs2_header.len();
        let pref_end = hdr_len.saturating_add(Self::FIRST_PREFIX.len());
        let total_payload = pref_end.saturating_add(client_nonce.len());
        if let Some(dst) = initial_stack.get_mut(..hdr_len) {
            dst.copy_from_slice(gs2_header.as_bytes());
        }
        if let Some(dst) = initial_stack.get_mut(hdr_len..pref_end) {
            dst.copy_from_slice(Self::FIRST_PREFIX);
        }
        if let Some(dst) = initial_stack.get_mut(pref_end..total_payload) {
            dst.copy_from_slice(&client_nonce);
        }
        let payload = initial_stack
            .get(..total_payload)
            .ok_or_else(|| scram_err("invalid SCRAM client-first length"))?;
        let mut packet = Zeroizing::new(Vec::new());
        encode_sasl_initial(&mut packet, mechanism, Some(payload), max_request_len)?;

        Ok((
            Self {
                password,
                max_iterations,
                gs2_header,
                #[cfg(feature = "tls-custom")]
                channel_binding,
                client_nonce,
                server_proof: ServerProof::AwaitingChallenge,
            },
            packet,
        ))
    }

    fn process_server_first(
        &mut self,
        data: &[u8],
        max_request_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !matches!(self.server_proof, ServerProof::AwaitingChallenge) {
            return Err(scram_err("duplicate AuthenticationSASLContinue in SCRAM"));
        }
        let server_first = std::str::from_utf8(data).map_err(|_| {
            Error::Authentication(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UTF-8 in SCRAM server-first-message",
            ))
        })?;

        // 按 RFC 5802 §7 协议语法定义：`server-first-message = [reserved-mext ","] r "," s "," i ["," extensions]`，
        // 每段必须严格满足 `attr-val = ALPHA "=" value`，且 `r=`、`s=`、`i=` 按序出现且不重复。
        let mut parts = server_first.split(',');
        let first = parts
            .next()
            .ok_or_else(|| scram_err("missing r= in SCRAM server-first"))?;
        let (first_attr, first_val) = parse_scram_attr_val(first)?;
        if first_attr == b'm' {
            return Err(scram_err(
                "unsupported mandatory SCRAM extension (m=) in server-first",
            ));
        }
        if first_attr != b'r' {
            return Err(scram_err("missing r= in SCRAM server-first"));
        }
        let server_nonce = first_val;

        let second = parts
            .next()
            .ok_or_else(|| scram_err("missing s= in SCRAM server-first"))?;
        let (second_attr, second_val) = parse_scram_attr_val(second)?;
        if second_attr == b'm' {
            return Err(scram_err(
                "unsupported mandatory SCRAM extension (m=) in server-first",
            ));
        }
        if second_attr == b'r' {
            return Err(scram_err("duplicate r= in SCRAM server-first"));
        }
        if second_attr != b's' {
            return Err(scram_err("missing s= in SCRAM server-first"));
        }
        let salt_b64 = second_val;

        let third = parts
            .next()
            .ok_or_else(|| scram_err("missing i= in SCRAM server-first"))?;
        let (third_attr, third_val) = parse_scram_attr_val(third)?;
        if third_attr == b'm' {
            return Err(scram_err(
                "unsupported mandatory SCRAM extension (m=) in server-first",
            ));
        }
        if third_attr == b'r' {
            return Err(scram_err("duplicate r= in SCRAM server-first"));
        }
        if third_attr == b's' {
            return Err(scram_err("duplicate s= in SCRAM server-first"));
        }
        if third_attr != b'i' {
            return Err(scram_err("missing i= in SCRAM server-first"));
        }
        // RFC 5802 §7 posit-number = %x31-39 *DIGIT，拒绝前导 '+' 或前导 '0'。
        let iter_bytes = third_val.as_bytes();
        let Some((&first_digit, rest_digits)) = iter_bytes.split_first() else {
            return Err(scram_err("invalid SCRAM iteration count"));
        };
        if !(b'1'..=b'9').contains(&first_digit) || !rest_digits.iter().all(u8::is_ascii_digit) {
            return Err(scram_err("invalid SCRAM iteration count"));
        }
        let iterations = third_val
            .parse::<u32>()
            .map_err(|_| scram_err("invalid SCRAM iteration count"))?;

        for ext in parts {
            let (attr, _) = parse_scram_attr_val(ext)?;
            match attr {
                b'r' => return Err(scram_err("duplicate r= in SCRAM server-first")),
                b's' => return Err(scram_err("duplicate s= in SCRAM server-first")),
                b'i' => return Err(scram_err("duplicate i= in SCRAM server-first")),
                b'm' => {
                    return Err(scram_err(
                        "unsupported mandatory SCRAM extension (m=) in server-first",
                    ));
                }
                _ => {}
            }
        }

        let Some(server_suffix) = server_nonce.as_bytes().strip_prefix(&self.client_nonce) else {
            return Err(scram_err("SCRAM server nonce does not extend client nonce"));
        };
        // RFC 5802 §7 printable = %x21-2B / %x2D-7E（可打印非逗号 ASCII），且服务端必须追加非空随机后缀。
        if server_suffix.is_empty()
            || !server_suffix
                .iter()
                .all(|&b| (0x21..=0x7E).contains(&b) && b != b',')
        {
            return Err(scram_err("SCRAM server nonce does not extend client nonce"));
        }
        if iterations == 0 || iterations > self.max_iterations {
            return Err(scram_err("SCRAM iteration count outside configured bounds"));
        }
        // 典型 PostgreSQL SCRAM 盐值为 16 字节，优先在 64 字节栈缓冲中解码；超长盐值再退回堆分配。
        let mut salt_stack = Zeroizing::new([0_u8; 64]);
        let mut salt_heap = Zeroizing::new(Vec::new());
        let est = base64::decoded_len_estimate(salt_b64.len());
        let salt: &[u8] = if est <= salt_stack.len() {
            let n = STANDARD
                .decode_slice(salt_b64, salt_stack.as_mut_slice())
                .map_err(|_| scram_err("invalid SCRAM salt encoding"))?;
            salt_stack
                .get(..n)
                .ok_or_else(|| scram_err("invalid SCRAM salt encoding"))?
        } else {
            salt_heap.try_reserve_exact(est)?;
            salt_heap.resize(est, 0);
            let n = STANDARD
                .decode_slice(salt_b64, salt_heap.as_mut_slice())
                .map_err(|_| scram_err("invalid SCRAM salt encoding"))?;
            salt_heap.truncate(n);
            salt_heap.as_slice()
        };
        if salt.is_empty() {
            return Err(scram_err("empty SCRAM salt in server-first"));
        }
        // GS2 头（最长 24 字节）与 SHA-224/256/384/512 通道绑定摘要（最长 64 字节）总计恒 <= 88 字节，
        // 始终在栈上完成拼接与 Base64 编码，零临时堆分配。
        let cb_bytes: &[u8] = cfg_select! {
            feature = "tls-custom" => self
                .channel_binding
                .as_ref()
                .map_or(&[][..], ChannelBindingDigest::as_slice),
            _ => &[],
        };
        let c_raw_len = self
            .gs2_header
            .len()
            .checked_add(cb_bytes.len())
            .ok_or_else(|| scram_err("SCRAM channel binding length overflow"))?;
        let mut c_b64_stack = Zeroizing::new([0_u8; 128]);
        let mut c_raw_stack = Zeroizing::new([0_u8; 96]);
        let hdr_len = self.gs2_header.len();
        if let Some(dst) = c_raw_stack.get_mut(..hdr_len) {
            dst.copy_from_slice(self.gs2_header.as_bytes());
        }
        if let Some(dst) = c_raw_stack.get_mut(hdr_len..c_raw_len) {
            dst.copy_from_slice(cb_bytes);
        }
        let raw = c_raw_stack
            .get(..c_raw_len)
            .ok_or_else(|| scram_err("invalid SCRAM channel binding buffer"))?;
        let n = STANDARD
            .encode_slice(raw, c_b64_stack.as_mut_slice())
            .map_err(|_| scram_err("invalid SCRAM channel binding encoding"))?;
        let c_b64_bytes = c_b64_stack
            .get(..n)
            .ok_or_else(|| scram_err("invalid SCRAM channel binding encoding"))?;

        let mut proof_b64 = Zeroizing::new([0_u8; 44]);
        // 先核对完整响应的线长并预留空间，再对密码执行 SASLprep 与 PBKDF2。
        let payload_len = 2_usize
            .checked_add(c_b64_bytes.len())
            .and_then(|v| v.checked_add(3))
            .and_then(|v| v.checked_add(server_nonce.len()))
            .and_then(|v| v.checked_add(3))
            .and_then(|v| v.checked_add(proof_b64.len()))
            .ok_or_else(|| Error::Limit("SASLResponse frame overflow"))?;
        let total_len = payload_len
            .checked_add(5)
            .ok_or_else(|| Error::Limit("SASLResponse frame overflow"))?;
        if total_len > max_request_len {
            return Err(Error::Limit("SASLResponse exceeds max_request_len"));
        }
        let frame_len = i32::try_from(payload_len.saturating_add(4))
            .map_err(|_| Error::Limit("SASLResponse frame overflow"))?;
        let mut packet = Zeroizing::new(Vec::new());
        packet.try_reserve_exact(total_len)?;

        let auth_message: &[&[u8]] = &[
            Self::FIRST_PREFIX,
            &self.client_nonce,
            b",",
            data,
            b",c=",
            c_b64_bytes,
            b",r=",
            server_nonce.as_bytes(),
        ];

        // PostgreSQL 在 SASLprep 拒绝输入时使用原密码；纯可打印 ASCII（0x20..=0x7E）在 RFC 4013 下恒等不变，
        // 直接跳过 Unicode 查表与 NFKC 规范化；仅规范化产生新字符串时额外清零。
        let normalized;
        let password = if self.password.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            self.password
        } else {
            match stringprep::saslprep(self.password) {
                Ok(Cow::Owned(s)) => {
                    normalized = Zeroizing::new(s);
                    normalized.as_str()
                }
                Ok(Cow::Borrowed(s)) => s,
                Err(_) => self.password,
            }
        };
        let salted_password = pbkdf2_hmac_sha256_32(password.as_bytes(), salt, iterations)?;
        let client_key = hmac_sha256(&*salted_password, &[b"Client Key"])?;
        let stored_key: Zeroizing<[u8; 32]> =
            Zeroizing::new(Sha256::digest(client_key.as_slice()).into());
        let client_signature = hmac_sha256(&*stored_key, auth_message)?;
        let mut client_proof = Zeroizing::new([0_u8; 32]);
        for ((dst, &ck), &cs) in client_proof
            .iter_mut()
            .zip(client_key.iter())
            .zip(client_signature.iter())
        {
            *dst = ck ^ cs;
        }
        let server_key = hmac_sha256(&*salted_password, &[b"Server Key"])?;
        let server_signature = hmac_sha256(&*server_key, auth_message)?;
        self.server_proof = ServerProof::AwaitingVerifier(server_signature);

        STANDARD
            .encode_slice(client_proof.as_slice(), &mut *proof_b64)
            .map_err(|_| scram_err("invalid SCRAM proof length"))?;
        packet.push(b'p');
        packet.extend_from_slice(&frame_len.to_be_bytes());
        packet.extend_from_slice(b"c=");
        packet.extend_from_slice(c_b64_bytes);
        packet.extend_from_slice(b",r=");
        packet.extend_from_slice(server_nonce.as_bytes());
        packet.extend_from_slice(b",p=");
        packet.extend_from_slice(&*proof_b64);
        Ok(packet)
    }

    fn verify_server_final(&mut self, data: &[u8]) -> Result<(), Error> {
        let server_final = std::str::from_utf8(data).map_err(|_| {
            Error::Authentication(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UTF-8 in SCRAM server-final-message",
            ))
        })?;
        let ServerProof::AwaitingVerifier(expected) = &self.server_proof else {
            return Err(scram_err("unexpected SCRAM server-final message"));
        };
        // 按 RFC 5802 §7 协议语法定义：`server-final-message = (server-error / verifier) ["," extensions]`。
        let mut parts = server_final.split(',');
        let first = parts
            .next()
            .ok_or_else(|| scram_err("missing v= in SCRAM server-final"))?;
        let (first_attr, first_val) = parse_scram_attr_val(first)?;
        let verifier_b64 = match first_attr {
            b'v' => first_val,
            b'e' => return Err(scram_err("server reported SCRAM authentication error")),
            b'm' => {
                return Err(scram_err(
                    "unsupported mandatory SCRAM extension (m=) in server-final",
                ));
            }
            _ => return Err(scram_err("missing v= in SCRAM server-final")),
        };
        for ext in parts {
            let (attr, _) = parse_scram_attr_val(ext)?;
            match attr {
                b'v' => return Err(scram_err("duplicate v= in SCRAM server-final")),
                b'e' => return Err(scram_err("server reported SCRAM authentication error")),
                b'm' => {
                    return Err(scram_err(
                        "unsupported mandatory SCRAM extension (m=) in server-final",
                    ));
                }
                _ => {}
            }
        }
        let mut actual = Zeroizing::new([0_u8; 32]);
        let len = STANDARD
            .decode_slice(verifier_b64, actual.as_mut_slice())
            .map_err(|_| scram_err("invalid SCRAM server signature"))?;
        if len != actual.len()
            || ScramTag::new((*actual).into()) != ScramTag::new((**expected).into())
        {
            return Err(Error::Authentication(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SCRAM server signature verification failed",
            )));
        }
        self.server_proof = ServerProof::Verified;
        Ok(())
    }
}

fn parse_scram_attr_val(part: &str) -> Result<(u8, &str), Error> {
    let bytes = part.as_bytes();
    let Some((&[attr, b'='], _)) = bytes.split_first_chunk::<2>() else {
        return Err(scram_err("malformed attribute in SCRAM message"));
    };
    if !attr.is_ascii_alphabetic() {
        return Err(scram_err("malformed attribute in SCRAM message"));
    }
    let val = part
        .get(2..)
        .ok_or_else(|| scram_err("malformed attribute in SCRAM message"))?;
    Ok((attr, val))
}

fn scram_err(msg: &'static str) -> Error {
    Error::Authentication(io::Error::new(io::ErrorKind::InvalidData, msg))
}

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[inline(always)]
fn write_u32x8_be(dst: &mut [u8], words: &[u32; 8]) {
    if let Some(chunks) = dst.as_chunks_mut::<4>().0.first_chunk_mut::<8>() {
        *chunks = [
            words[0].to_be_bytes(),
            words[1].to_be_bytes(),
            words[2].to_be_bytes(),
            words[3].to_be_bytes(),
            words[4].to_be_bytes(),
            words[5].to_be_bytes(),
            words[6].to_be_bytes(),
            words[7].to_be_bytes(),
        ];
    }
}

#[inline(always)]
fn read_u32x8_be(src: &[u8; 32]) -> [u32; 8] {
    let [c0, c1, c2, c3, c4, c5, c6, c7] = *src
        .as_chunks::<4>()
        .0
        .first_chunk::<8>()
        .unwrap_or(&[[0; 4]; 8]);
    [
        u32::from_be_bytes(c0),
        u32::from_be_bytes(c1),
        u32::from_be_bytes(c2),
        u32::from_be_bytes(c3),
        u32::from_be_bytes(c4),
        u32::from_be_bytes(c5),
        u32::from_be_bytes(c6),
        u32::from_be_bytes(c7),
    ]
}

struct Pbkdf2Scratch {
    key_block: [u8; 64],
    msg_blocks: [[u8; 64]; 1],
    ipad_state: [u32; 8],
    opad_state: [u32; 8],
    acc_words: [u32; 8],
    state: [u32; 8],
}

impl Zeroize for Pbkdf2Scratch {
    #[inline]
    fn zeroize(&mut self) {
        self.key_block.zeroize();
        self.msg_blocks[0].zeroize();
        self.ipad_state.zeroize();
        self.opad_state.zeroize();
        self.acc_words.zeroize();
        self.state.zeroize();
    }
}

/// 基于 `sha2::compress256` 中间态复用的 `PBKDF2-HMAC-SHA256`（固定 32 字节输出）。
///
/// 预计算一次 `ipad` / `opad` SHA-256 压缩中间态与固定 96 字节填充尾块，内层循环直接在单块栈缓冲上执行硬件加速压缩，
/// 消除通用 `Hmac<Sha256>` 在 `zeroize` 特性下每轮克隆并触发两次 `write_volatile` 析构清零屏障的开销；
/// 全部中间敏感栈状态合并于单一 `Zeroizing<Pbkdf2Scratch>`，在函数返回或异常展开时单点安全擦除。
fn pbkdf2_hmac_sha256_32(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let u1 = hmac_sha256(password, &[salt, &1_u32.to_be_bytes()])?;
    if iterations <= 1 {
        return Ok(u1);
    }

    let mut scratch = Zeroizing::new(Pbkdf2Scratch {
        key_block: [0_u8; 64],
        msg_blocks: [[0_u8; 64]; 1],
        ipad_state: SHA256_IV,
        opad_state: SHA256_IV,
        acc_words: read_u32x8_be(&u1),
        state: [0_u32; 8],
    });

    let s = &mut *scratch;
    if let Some(dst) = s.key_block.get_mut(..password.len()) {
        dst.copy_from_slice(password);
    } else {
        let hashed: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(password).into());
        if let Some(dst) = s.key_block.get_mut(..32) {
            dst.copy_from_slice(hashed.as_slice());
        }
    }

    {
        let [blk] = &mut s.msg_blocks;
        for (dst, &kb) in blk.iter_mut().zip(s.key_block.iter()) {
            *dst = kb ^ 0x36;
        }
    }
    sha2::block_api::compress256(&mut s.ipad_state, &s.msg_blocks);

    {
        let [blk] = &mut s.msg_blocks;
        for (dst, &kb) in blk.iter_mut().zip(s.key_block.iter()) {
            *dst = kb ^ 0x5c;
        }
    }
    sha2::block_api::compress256(&mut s.opad_state, &s.msg_blocks);

    // 64 字节 ipad/opad 块 + 32 字节摘要 = 96 字节 = 768 bit (0x0300)，先把 U_1 与固定填充写入 msg_blocks[0]。
    {
        let [blk] = &mut s.msg_blocks;
        blk.fill(0);
        if let Some(head) = blk.first_chunk_mut::<32>() {
            *head = *u1;
        }
        if let Some(slot) = blk.get_mut(32) {
            *slot = 0x80;
        }
        if let Some(slot) = blk.get_mut(62) {
            *slot = 0x03;
        }
    }

    let ipad = s.ipad_state;
    let opad = s.opad_state;
    for _ in 1..iterations {
        s.state = ipad;
        sha2::block_api::compress256(&mut s.state, &s.msg_blocks);

        {
            let [blk] = &mut s.msg_blocks;
            write_u32x8_be(blk, &s.state);
        }
        s.state = opad;
        sha2::block_api::compress256(&mut s.state, &s.msg_blocks);

        {
            let [blk] = &mut s.msg_blocks;
            write_u32x8_be(blk, &s.state);
        }
        let [w0, w1, w2, w3, w4, w5, w6, w7] = s.state;
        let [a0, a1, a2, a3, a4, a5, a6, a7] = &mut s.acc_words;
        *a0 ^= w0;
        *a1 ^= w1;
        *a2 ^= w2;
        *a3 ^= w3;
        *a4 ^= w4;
        *a5 ^= w5;
        *a6 ^= w6;
        *a7 ^= w7;
    }

    let mut out = Zeroizing::new([0_u8; 32]);
    write_u32x8_be(out.as_mut_slice(), &scratch.acc_words);
    Ok(out)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| scram_err("invalid SCRAM signing key"))?;
    for part in parts {
        mac.update(part);
    }
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "单元测试验证会话参数连续缓冲的容量、紧凑回收与边界语义"
)]
mod tests {
    use super::*;

    #[test]
    fn session_parameters_startup_prealloc_and_sorted_iter() {
        let limits = SessionLimits::standard();
        let mut params = SessionParameters::empty();
        params.reserve_startup_capacity(limits).unwrap();
        assert!(params.is_empty());
        assert_eq!(params.len(), 0);
        let initial_data_cap = params.data.capacity();
        let initial_entry_cap = params.entries.capacity();
        assert!(initial_data_cap >= STARTUP_PARAM_BYTES_HINT);
        assert!(initial_entry_cap >= STARTUP_PARAM_SLOTS_HINT);

        // 模拟 PostgreSQL 19 典型的 14 项乱序启动参数，验证单次预留零扩容。
        let startup_pairs = [
            ("in_hot_standby", "off"),
            ("integer_datetimes", "on"),
            ("TimeZone", "UTC"),
            ("IntervalStyle", "postgres"),
            ("is_superuser", "on"),
            ("application_name", ""),
            ("default_transaction_read_only", "off"),
            ("scram_iterations", "4096"),
            ("DateStyle", "ISO, MDY"),
            ("standard_conforming_strings", "on"),
            ("session_authorization", "postgres"),
            ("client_encoding", "UTF8"),
            ("server_version", "19.0"),
            ("server_encoding", "UTF8"),
        ];
        for (k, v) in startup_pairs {
            params.upsert(k, v, limits).unwrap();
        }

        assert_eq!(params.len(), startup_pairs.len());
        assert!(!params.is_empty());
        assert_eq!(
            params.data.capacity(),
            initial_data_cap,
            "典型 PG 19 启动参数不得触发连续缓冲扩容"
        );
        assert_eq!(
            params.entries.capacity(),
            initial_entry_cap,
            "典型 PG 19 启动参数不得触发索引槽扩容"
        );
        for (k, v) in startup_pairs {
            assert!(params.contains_key(k));
            assert_eq!(params.get(k), Some(v));
        }
        assert!(!params.contains_key("missing"));
        assert_eq!(params.get("missing"), None);

        // 验证升序遍历、ExactSizeIterator、DoubleEndedIterator、FusedIterator、Clone 与 PartialEq。
        let mut iter = params.iter();
        assert_eq!(iter.len(), 14);
        assert_eq!(iter.next(), Some(("DateStyle", "ISO, MDY")));
        assert_eq!(
            iter.next_back(),
            Some(("standard_conforming_strings", "on"))
        );
        assert_eq!(iter.len(), 12);
        let cloned_iter = iter.clone();
        assert_eq!(cloned_iter.count(), 12);
        let mut forward: Vec<(&str, &str)> = (&params).into_iter().collect();
        let mut backward: Vec<(&str, &str)> = params.iter().rev().collect();
        backward.reverse();
        assert_eq!(forward, backward);
        assert!(
            forward
                .windows(2)
                .all(|w| w.first().map(|p| p.0) < w.get(1).map(|p| p.0))
        );
        forward.clear();
        let mut fused = params.iter();
        for _ in 0..14 {
            assert!(fused.next().is_some());
        }
        assert_eq!(fused.next(), None);
        assert_eq!(fused.next(), None);
        assert_eq!(params, params.clone());
        assert!(format!("{params:?}").contains("count: 14"));
        assert!(format!("{:?}", params.iter()).contains("remaining: 14"));
        assert!(!format!("{params:?}").contains("UTC"));
    }

    #[test]
    fn session_parameters_inplace_overwrite_compaction_and_peak_reclaim() {
        let limits = SessionLimits::standard();
        let mut params = SessionParameters::empty();
        params.upsert("a", "中文参数", limits).unwrap();
        params.upsert("b", "keep-neighbor", limits).unwrap();
        let len_after_init = params.data.len();

        // 等长与更短值更新走原地替换回缩（含多字节 UTF-8 覆盖为更短 ASCII），零堆分配且零死字节。
        params.upsert("a", "ok", limits).unwrap();
        assert_eq!(
            params.data.len(),
            len_after_init - ("中文参数".len() - "ok".len())
        );
        assert_eq!(params.get("a"), Some("ok"));
        assert_eq!(params.get("b"), Some("keep-neighbor"));
        // 相同值重复写入零变动。
        let len_after_short = params.data.len();
        params.upsert("a", "ok", limits).unwrap();
        assert_eq!(params.data.len(), len_after_short);

        // 反复拉长单键触发紧凑回收，防止历史死字节无界累积。
        for i in 0..80 {
            let val = format!("timezone-value-{i:04}-{}", "x".repeat(32 + (i % 17)));
            params.upsert("TimeZone", &val, limits).unwrap();
            assert_eq!(params.get("TimeZone"), Some(val.as_str()));
            assert!(
                params.data.len()
                    <= params
                        .live_bytes
                        .saturating_mul(2)
                        .max(PARAM_COMPACT_FLOOR_BYTES),
                "紧凑后物理缓冲长度 {} 超过活跃字节 {} 的有界上限",
                params.data.len(),
                params.live_bytes
            );
        }

        // 先写入超大值再缩短回短值，触发峰值容量回收。
        let large = "L".repeat(4096);
        params.upsert("application_name", &large, limits).unwrap();
        assert!(params.data.capacity() >= 4096);
        params.upsert("application_name", "tiny", limits).unwrap();
        assert_eq!(params.get("application_name"), Some("tiny"));
        assert!(
            params.data.capacity() <= PARAM_COMPACT_FLOOR_BYTES,
            "缩短大参数值后应回收历史峰值容量，实际 {}",
            params.data.capacity()
        );
        assert_eq!(params.get("a"), Some("ok"));
        assert_eq!(params.get("b"), Some("keep-neighbor"));

        // 带空洞状态下插入新键触发紧凑插入并保持有序与完整。
        params.upsert("big", &"M".repeat(900), limits).unwrap();
        params.upsert("big", "s", limits).unwrap();
        params.upsert("c", &"N".repeat(200), limits).unwrap();
        assert_eq!(params.get("big"), Some("s"));
        assert_eq!(params.get("c").map(str::len), Some(200));
        let keys: Vec<&str> = params.iter().map(|(k, _)| k).collect();
        assert_eq!(
            keys,
            vec!["TimeZone", "a", "application_name", "b", "big", "c"]
        );
    }

    #[test]
    fn session_parameters_limits_preserve_existing_entries() {
        let limits = SessionLimits {
            max_startup_messages: 32,
            max_parameters: 2,
            max_parameter_bytes: 16,
        };
        let mut params = SessionParameters::empty();
        params.upsert("k1", "1234", limits).unwrap();
        params.upsert("k2", "5678", limits).unwrap();
        let snapshot = params.clone();

        // 超出 max_parameters。
        assert!(matches!(
            params.upsert("k3", "9", limits),
            Err(Error::Limit("session exceeded max_parameters"))
        ));
        assert_eq!(params, snapshot);

        // 更新超出 max_parameter_bytes。
        assert!(matches!(
            params.upsert("k1", "012345678901", limits),
            Err(Error::Limit("session exceeded max_parameter_bytes"))
        ));
        assert_eq!(params, snapshot);

        // 在允许范围内更新成功。
        params.upsert("k1", "123456", limits).unwrap();
        assert_eq!(params.get("k1"), Some("123456"));
        assert_eq!(params.get("k2"), Some("5678"));
    }

    #[test]
    fn server_info_accessors_reflect_session_parameters() {
        let mut info = ServerInfo::for_test("19.1", 19, 42);
        assert_eq!(info.server_version(), "19.1");
        assert_eq!(info.client_encoding(), "UTF8");
        assert!(!info.in_hot_standby());

        let budget = ParameterBudget::new(SessionLimits::standard());
        budget
            .update(&mut info.parameters, "in_hot_standby", "on")
            .unwrap();
        assert!(info.in_hot_standby());
        assert_eq!(info.parameter("in_hot_standby"), Some("on"));
    }

    #[test]
    fn scram_rfc5802_strict_attribute_grammar_and_ordering() {
        let make_client = || ScramClientState {
            password: "secret",
            gs2_header: "n,,",
            #[cfg(feature = "tls-custom")]
            channel_binding: None,
            client_nonce: *b"AAAAAAAAAAAAAAAAAAAAAAAA",
            max_iterations: 600_000,
            server_proof: ServerProof::AwaitingChallenge,
        };
        let nonce = "AAAAAAAAAAAAAAAAAAAAAAAAserver";
        let salt = "c2FsdHNhbHQ=";

        // 乱序字段、空尾段、缺少 '=' 或非法属性名均须被拒绝。
        for bad_first in [
            format!("s={salt},r={nonce},i=4096"),
            format!("r={nonce},i=4096,s={salt}"),
            format!("r={nonce},s={salt},i=4096,"),
            format!("r={nonce},s={salt},i=4096,garbage"),
            format!("r={nonce},s={salt},i=4096,1=bad"),
            format!("r={nonce},s={salt},i=4096,ab=bad"),
            format!("m=ext,r={nonce},s={salt},i=4096"),
            format!("r={nonce},s={salt},i=4096,m=ext"),
        ] {
            let mut client = make_client();
            assert!(
                matches!(
                    client.process_server_first(bad_first.as_bytes(), 4096),
                    Err(Error::Authentication(_))
                ),
                "畸形或乱序 server-first 必须报错: {bad_first}"
            );
        }

        // 合法有序消息与合法可选扩展可通过，随后校验畸形 server-final 被拒绝。
        let mut client = make_client();
        let valid_first = format!("r={nonce},s={salt},i=4096,x=opt");
        assert!(
            client
                .process_server_first(valid_first.as_bytes(), 4096)
                .is_ok()
        );

        for bad_final in ["v=AAAA,", "v=AAAA,garbage", "x=1,v=AAAA", "m=ext", "1=bad"] {
            assert!(
                matches!(
                    client.verify_server_final(bad_final.as_bytes()),
                    Err(Error::Authentication(_))
                ),
                "畸形 server-final 必须报错: {bad_final}"
            );
        }
    }

    #[test]
    fn pbkdf2_hmac_sha256_32_matches_standard_vector_and_hmac_oracle() {
        // 1. 标准 PBKDF2-HMAC-SHA256 测试向量（password="password", salt="salt", c=600_000，前 20 字节）。
        let derived = pbkdf2_hmac_sha256_32(b"password", b"salt", 600_000).unwrap();
        let expected_prefix: [u8; 20] = [
            0x66, 0x9c, 0xfe, 0x52, 0x48, 0x21, 0x16, 0xfd, 0xa1, 0xaa, 0x2c, 0xbe, 0x40, 0x9b,
            0x2f, 0x56, 0xc8, 0xe4, 0x56, 0x37,
        ];
        assert_eq!(derived.get(..20), Some(expected_prefix.as_slice()));

        // 2. 逐位对照独立 Hmac<Sha256> 参考实现：覆盖空串、短密钥、64B 边界、>64B 长密钥、长盐与多档轮数。
        let oracle = |password: &[u8], salt: &[u8], iterations: u32| -> [u8; 32] {
            let mut u = *hmac_sha256(password, &[salt, &1_u32.to_be_bytes()]).unwrap();
            let mut acc = u;
            for _ in 1..iterations {
                u = *hmac_sha256(password, &[&u]).unwrap();
                for (a, &b) in acc.iter_mut().zip(u.iter()) {
                    *a ^= b;
                }
            }
            acc
        };

        let long_pw = [0xA5_u8; 99];
        let exact_64 = [0x3C_u8; 64];
        let long_salt = [0x7E_u8; 80];
        for (pw, salt, iters) in [
            (b"".as_slice(), b"s".as_slice(), 1_u32),
            (b"password".as_slice(), b"salt".as_slice(), 1_u32),
            (b"password".as_slice(), b"salt".as_slice(), 2_u32),
            (b"password".as_slice(), b"salt".as_slice(), 4096_u32),
            (&exact_64, b"16-byte-salt-xyz".as_slice(), 17_u32),
            (&long_pw, &long_salt, 129_u32),
        ] {
            let got = pbkdf2_hmac_sha256_32(pw, salt, iters).unwrap();
            assert_eq!(*got, oracle(pw, salt, iters));
        }
    }
}
