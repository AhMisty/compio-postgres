//! 预备语句注册表与单条/批量 `Parse` / `Close` 管理。
//!
//! - 预备语句句柄直接持有栈上 [`StatementName`] 与共享列布局，执行期零额外模板堆分配。
//! - 发送 `Parse` 前完成语句数与元数据预算校验，防止向服务端发出超限声明。
//! - `close_statement` 在 `Idle`、`InTransaction` 与 `FailedTransaction` 状态下行为一致。

use std::{mem::DropGuard, sync::Arc};

use crate::{
    Error, OnError,
    client::boundary::{
        DrainCompletion, ManagementDrain, ProtocolCore, drain_management_to_ready,
        flush_trailing_sends, flush_trailing_sends_with_error, management_cleanup,
        yield_on_transport,
    },
    config::{QueryLimits, StatementLimits},
    error::DatabaseError,
    result::{ResultFormats, RowLayout},
    scheduler::ExecutionQuantum,
    transport::{DrainAction, WireTransport},
    types::{Format, Oid, Parameter},
    wire::{
        BackendMessage, BakedBindTemplate, StatementName, encode_close_statement_validated,
        encode_describe_statement_validated, encode_parse_validated,
        encode_prepared_bind_execute_staged, encode_sync, parse_backend, parse_row_description,
    },
};

/// 预备语句存储方式：命名语句跨多次执行复用计划，未命名语句不占用服务端命名槽位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreparedStatementStorage {
    /// 服务端命名预备语句（由本库分配唯一递增编号名）。
    Named,
    /// 服务端未命名语句（`""`）。下一次未命名预备、简单查询或显式关闭使其全部句柄失效。
    Unnamed,
}

/// 预备语句参数类型 OID 紧凑存储：0、1 或 2 个非零参数类型 OID 内联存储，零 `Arc<[Oid]>` 堆分配与指针解引用。
#[derive(Debug, Clone)]
pub(crate) enum ParamOids {
    /// 0..=2 个非零参数类型 OID（利用 `Arc<[Oid]>` 非空指针生态位与 `Many` 共享 16 字节布局；`Oid(0)` 标记空槽）。
    Inline([Oid; 2]),
    /// 3 个及以上参数（或含 `Oid(0)` 的合成描述），共享不可变 `Arc<[Oid]>`。
    Many(Arc<[Oid]>),
}

impl ParamOids {
    pub(crate) const EMPTY: Self = Self::Inline([Oid(0), Oid(0)]);

    fn from_desc(desc: crate::wire::ParameterDescription<'_>) -> Result<Self, Error> {
        let mut iter = desc.iter_trusted();
        let Some(first) = iter.next() else {
            return Ok(Self::EMPTY);
        };
        if first != Oid(0) {
            let Some(second) = iter.next() else {
                return Ok(Self::Inline([first, Oid(0)]));
            };
            if second != Oid(0) {
                let Some(third) = iter.next() else {
                    return Ok(Self::Inline([first, second]));
                };
                let mut oids = Vec::new();
                oids.try_reserve_exact(desc.len())?;
                oids.extend_from_slice(&[first, second, third]);
                oids.extend(iter);
                return Ok(Self::Many(Arc::from(oids)));
            }
            let mut oids = Vec::new();
            oids.try_reserve_exact(desc.len())?;
            oids.extend_from_slice(&[first, second]);
            oids.extend(iter);
            return Ok(Self::Many(Arc::from(oids)));
        }
        let mut oids = Vec::new();
        oids.try_reserve_exact(desc.len())?;
        oids.push(first);
        oids.extend(iter);
        Ok(Self::Many(Arc::from(oids)))
    }

    #[inline(always)]
    fn as_slice(&self) -> &[Oid] {
        match self {
            Self::Inline(oids) => {
                let [o0, o1] = *oids;
                if o0 == Oid(0) {
                    &[]
                } else if o1 == Oid(0) {
                    oids.get(..1).unwrap_or_default()
                } else {
                    oids.as_slice()
                }
            }
            Self::Many(oids) => oids,
        }
    }
}

/// 已解析的 PostgreSQL 预备语句句柄（轻量可克隆，3 缓存行 192 字节内联缓存列数、首列标量元数据、前 3 参数 OID 与双层预烘焙线模板）。
#[derive(Debug, Clone)]
pub struct PreparedStatement {
    pub(crate) conn_id: u64,
    pub(crate) id: u64,
    pub(crate) param_oids: ParamOids,
    pub(crate) layout: RowLayout,
    pub(crate) result_formats: ResultFormats,
    pub(crate) slot_idx: u32,
    pub(crate) metadata_bytes: u32,
    pub(crate) first_col_oid: Oid,
    pub(crate) col_count: u16,
    pub(crate) name: StatementName,
    pub(crate) storage: PreparedStatementStorage,
    pub(crate) has_rows: bool,
    pub(crate) first_col_format: Format,
    pub(crate) baked: BakedBindTemplate,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<ParamOids>() == 2 * size_of::<usize>());
    assert!(size_of::<PreparedStatement>() <= 192);
};

pub(crate) struct PreparedStatementParts {
    pub(crate) conn_id: u64,
    pub(crate) id: u64,
    pub(crate) slot_idx: u32,
    pub(crate) name: StatementName,
    pub(crate) storage: PreparedStatementStorage,
    pub(crate) param_oids: ParamOids,
    pub(crate) layout: RowLayout,
    pub(crate) has_rows: bool,
    pub(crate) result_formats: ResultFormats,
    pub(crate) metadata_bytes: usize,
}

impl PreparedStatement {
    pub(crate) fn build(parts: PreparedStatementParts) -> Result<Self, Error> {
        let PreparedStatementParts {
            conn_id,
            id,
            slot_idx,
            name,
            storage,
            param_oids,
            layout,
            has_rows,
            result_formats,
            metadata_bytes,
        } = parts;
        let col_count = u16::try_from(layout.len())
            .map_err(|_| Error::Limit("statement result column count exceeds u16::MAX"))?;
        let metadata_bytes = u32::try_from(metadata_bytes)
            .map_err(|_| Error::Limit("prepared statement metadata exceeds u32::MAX"))?;
        let (first_col_oid, first_col_format) = match layout.wire_specs().first() {
            Some(col) => (col.oid, col.format),
            None => (Oid(0), Format::Binary),
        };
        let wire_formats = if has_rows {
            &result_formats
        } else {
            &ResultFormats::TEXT
        };
        let baked = BakedBindTemplate::build(&name, param_oids.as_slice(), wire_formats);
        Ok(Self {
            conn_id,
            id,
            param_oids,
            layout,
            result_formats,
            slot_idx,
            metadata_bytes,
            first_col_oid,
            col_count,
            name,
            storage,
            has_rows,
            first_col_format,
            baked,
        })
    }

    /// 服务端语句名（未命名语句返回 `""`）。
    #[must_use]
    #[inline]
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    /// 预备语句存储类型。
    #[must_use]
    #[inline]
    pub const fn storage(&self) -> PreparedStatementStorage {
        self.storage
    }

    /// 服务端推断或客户端声明的参数类型 OID 切片。
    #[must_use]
    #[inline]
    pub fn param_oids(&self) -> &[Oid] {
        self.param_oids.as_slice()
    }

    /// 内联缓存的结果列数（免除热路径解引用 `Arc<RowLayoutInner>`）。
    #[inline(always)]
    pub(crate) fn col_count(&self) -> usize {
        usize::from(self.col_count)
    }

    #[inline(always)]
    pub(super) fn check_column_limit(&self, max_columns: usize) -> Result<(), Error> {
        if self.col_count() > max_columns {
            return Err(Error::Limit("statement result exceeds max_columns"));
        }
        Ok(())
    }

    /// Bind 帧不携带参数 OID。编码前逐项核对服务端描述，避免同宽类型被静默重新解释。
    #[inline]
    pub(super) fn validate_parameters(&self, params: &[Parameter<'_>]) -> Result<(), Error> {
        let expected = self.param_oids.as_slice();
        if params.len() != expected.len() {
            return Err(Error::InvalidInput(
                "parameter count does not match prepared statement",
            ));
        }
        for (position, (param, &expected_oid)) in params.iter().zip(expected.iter()).enumerate() {
            let actual = param.oid();
            if actual != expected_oid {
                return Err(Error::ParameterType {
                    position: position + 1,
                    expected: expected_oid,
                    actual,
                });
            }
        }
        Ok(())
    }

    /// 语句结果列布局（无结果集语句为空布局）。
    #[must_use]
    #[inline]
    pub fn layout(&self) -> &RowLayout {
        &self.layout
    }

    /// 语句是否返回结果行（`RowDescription` vs `NoData`）。
    #[must_use]
    #[inline]
    pub const fn has_rows(&self) -> bool {
        self.has_rows
    }

    /// 构造该语句时约定的默认结果格式。
    #[must_use]
    #[inline]
    pub fn result_formats(&self) -> &ResultFormats {
        &self.result_formats
    }

    /// 协议报文编码使用的结果格式：无结果列语句统一采用 2 字节全零结果格式头，节省线字节与后端分配。
    #[inline(always)]
    pub(crate) const fn wire_result_formats(&self) -> &ResultFormats {
        if self.has_rows {
            &self.result_formats
        } else {
            &ResultFormats::TEXT
        }
    }

    /// 单步合并完成参数校验与 `Bind("", stmt, params) + Execute("", 0) [+ Sync]` 编码：
    /// 命中 96 字节双层预烘焙模板时免除独立 `validate_parameters` 与包头重组，未命中时无损回退慢路径。
    #[inline(always)]
    pub(crate) fn validate_and_encode_staged(
        &self,
        out: &mut Vec<u8>,
        staged_read_offset: Option<usize>,
        params: &[Parameter<'_>],
        with_sync: bool,
        max_bytes: usize,
    ) -> Result<bool, Error> {
        if let Some(res) = self.baked.try_encode_staged(
            out,
            staged_read_offset,
            self.param_oids.as_slice(),
            params,
            with_sync,
            max_bytes,
        ) {
            return res;
        }
        self.validate_parameters(params)?;
        let before = out.len();
        let res = encode_prepared_bind_execute_staged(
            out,
            staged_read_offset,
            &self.name,
            params,
            self.wire_result_formats(),
            with_sync,
            max_bytes,
        );
        if res.is_err() {
            out.truncate(before);
        }
        res
    }

    /// 单发请求合并完成参数校验与 `Bind + Execute (+ Sync)` 编码。
    #[inline(always)]
    pub(crate) fn validate_and_encode(
        &self,
        out: &mut Vec<u8>,
        params: &[Parameter<'_>],
        with_sync: bool,
        max_bytes: usize,
    ) -> Result<(), Error> {
        let _ = self.validate_and_encode_staged(out, None, params, with_sync, max_bytes)?;
        Ok(())
    }

    /// 返回本语句在连接元数据预算中占用的估算字节数。
    #[must_use]
    #[inline]
    pub fn metadata_bytes(&self) -> usize {
        usize::try_from(self.metadata_bytes).unwrap_or(usize::MAX)
    }
}

/// 批量预备语句单项请求描述。
#[derive(Clone)]
pub struct PrepareSpec<'a> {
    /// SQL 文本。
    pub sql: &'a str,
    /// 显式参数类型 OID（空切片表示交由 PostgreSQL 服务端推断）。
    pub param_types: &'a [Oid],
    /// 结果传输格式。
    pub result_formats: ResultFormats,
}

impl<'a> PrepareSpec<'a> {
    /// 构造默认批量预备请求（参数类型交由服务端推断，结果采用二进制格式）。
    #[must_use]
    #[inline]
    pub const fn new(sql: &'a str) -> Self {
        Self {
            sql,
            param_types: &[],
            result_formats: ResultFormats::BINARY,
        }
    }

    /// 覆盖显式参数类型 OID 切片。
    #[must_use]
    #[inline]
    pub const fn with_param_types(mut self, param_types: &'a [Oid]) -> Self {
        self.param_types = param_types;
        self
    }

    /// 覆盖结果列传输格式。
    #[must_use]
    #[inline]
    pub fn with_result_formats(mut self, result_formats: ResultFormats) -> Self {
        self.result_formats = result_formats;
        self
    }
}

impl std::fmt::Debug for PrepareSpec<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrepareSpec")
            .field("sql_len", &self.sql.len())
            .field("param_types", &self.param_types)
            .field("result_formats", &self.result_formats)
            .finish_non_exhaustive()
    }
}

/// 16 字节紧凑语句注册槽：`id == 0` 表示空闲槽（`meta_or_next` 存下一空闲槽下标，`usize::MAX` 为空）；
/// `id != 0` 表示已占用槽（`meta_or_next` 存元数据估算字节数）。
#[derive(Debug, Clone, Copy)]
struct RegistrySlot {
    id: u64,
    meta_or_next: usize,
}

impl RegistrySlot {
    const FREE_NONE: usize = usize::MAX;

    #[inline]
    fn free(next_free: Option<u32>) -> Self {
        Self {
            id: 0,
            meta_or_next: match next_free {
                Some(idx) => usize::try_from(idx).unwrap_or(Self::FREE_NONE),
                None => Self::FREE_NONE,
            },
        }
    }

    #[inline]
    const fn occupied(id: u64, metadata_bytes: usize) -> Self {
        Self {
            id,
            meta_or_next: metadata_bytes,
        }
    }

    #[inline]
    fn next_free(self) -> Option<u32> {
        if self.id == 0 && self.meta_or_next != Self::FREE_NONE {
            u32::try_from(self.meta_or_next).ok()
        } else {
            None
        }
    }
}

/// 单连接命名预备语句 O(1) 索引槽注册表（零树遍历与单调 `id` 防 ABA 校验）。
#[derive(Debug)]
pub(crate) struct StatementRegistry {
    pub(crate) conn_id: u64,
    pub(crate) limits: StatementLimits,
    next_id: u64,
    unnamed: Option<(u64, usize)>,
    generation: u64,
    slots: Vec<RegistrySlot>,
    /// 命名语句槽上次匹配的流水线布局索引。每次使用均先校验句柄，再比较当前布局身份。
    pub(super) layout_hints: Vec<u16>,
    free_head: Option<u32>,
    active_count: usize,
    named_metadata_bytes: usize,
}

impl StatementRegistry {
    pub(crate) fn new(conn_id: u64, limits: StatementLimits) -> Self {
        Self {
            conn_id,
            limits,
            next_id: 1,
            unnamed: None,
            generation: 1,
            slots: Vec::new(),
            layout_hints: Vec::new(),
            free_head: None,
            active_count: 0,
            named_metadata_bytes: 0,
        }
    }

    #[inline]
    pub(crate) fn count(&self) -> usize {
        self.active_count
    }

    #[inline]
    pub(super) fn unnamed_metadata_bytes(&self) -> usize {
        self.unnamed.map_or(0, |(_, bytes)| bytes)
    }

    #[inline]
    pub(crate) fn used_metadata_bytes(&self) -> usize {
        self.named_metadata_bytes + self.unnamed_metadata_bytes()
    }

    #[inline]
    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub(crate) fn check_owner(&self, stmt: &PreparedStatement) -> Result<(), Error> {
        if stmt.conn_id != self.conn_id {
            return Err(Error::InvalidInput(
                "prepared statement belongs to a different connection",
            ));
        }
        let valid = match stmt.storage {
            PreparedStatementStorage::Named => usize::try_from(stmt.slot_idx)
                .ok()
                .and_then(|idx| self.slots.get(idx))
                .is_some_and(|slot| slot.id == stmt.id && stmt.id != 0),
            PreparedStatementStorage::Unnamed => self.unnamed.is_some_and(|(id, _)| id == stmt.id),
        };
        if !valid {
            return Err(Error::InvalidInput(
                "prepared statement has already been closed or invalidated",
            ));
        }
        Ok(())
    }

    /// 在发包前检查是否还有语句槽位与元数据剩余预算（避免先发 `Parse` 污染服务端）。
    pub(crate) fn ensure_capacity_for(&self, add_named: usize) -> Result<usize, Error> {
        let next_count = self
            .active_count
            .checked_add(add_named)
            .ok_or_else(|| Error::Limit("prepared statement count overflow"))?;
        if next_count > self.limits.max_statements {
            return Err(Error::Limit(
                "prepared statement count exceeds max_statements",
            ));
        }
        let remaining = self
            .limits
            .max_metadata_bytes
            .checked_sub(self.used_metadata_bytes())
            .ok_or_else(|| Error::Limit("prepared statement metadata budget exhausted"))?;
        if add_named > 0 && remaining == 0 {
            return Err(Error::Limit("prepared statement metadata budget exhausted"));
        }
        Ok(remaining)
    }

    #[cfg(test)]
    pub(crate) fn allocate_id(&mut self) -> Result<u64, Error> {
        let (id, next_id) = self.peek_id()?;
        self.next_id = next_id;
        Ok(id)
    }

    #[inline]
    fn peek_id(&self) -> Result<(u64, u64), Error> {
        let id = self.next_id;
        let next = id
            .checked_add(1)
            .ok_or_else(|| Error::Limit("statement ID exhausted"))?;
        Ok((id, next))
    }

    #[inline]
    fn peek_id_range(&self, count: usize) -> Result<(u64, u64), Error> {
        let count_u64 = u64::try_from(count).map_err(|_| Error::Limit("statement ID exhausted"))?;
        let start = self.next_id;
        let next = start
            .checked_add(count_u64)
            .ok_or_else(|| Error::Limit("statement ID exhausted"))?;
        Ok((start, next))
    }

    #[inline]
    pub(super) fn invalidate_unnamed(&mut self) {
        if self.unnamed.take().is_some() {
            self.generation = self.generation.wrapping_add(1).max(1);
        }
    }

    /// 预先为批量注册预留槽位容量，确保提交阶段不再因堆分配失败产生半注册状态。
    pub(crate) fn reserve_slots(&mut self, add_named: usize) -> Result<(), Error> {
        // 已关闭语句的槽位可直接复用，仅为超出空闲槽的部分扩容。
        let vacant = self.slots.len() - self.active_count;
        let growth = add_named.saturating_sub(vacant);
        let max_len = self
            .slots
            .len()
            .checked_add(growth)
            .ok_or_else(|| Error::Limit("statement slot table overflow"))?;
        let _ = u32::try_from(max_len)
            .map_err(|_| Error::Limit("statement slot table exceeds u32::MAX"))?;
        self.slots.try_reserve(growth)?;
        Ok(())
    }

    pub(crate) fn register(&mut self, id: u64, metadata_bytes: usize) -> Result<u32, Error> {
        let next_count = self
            .active_count
            .checked_add(1)
            .ok_or_else(|| Error::Limit("prepared statement count overflow"))?;
        if next_count > self.limits.max_statements {
            return Err(Error::Limit(
                "prepared statement count exceeds max_statements",
            ));
        }
        let next_bytes = self
            .named_metadata_bytes
            .checked_add(metadata_bytes)
            .ok_or_else(|| Error::Limit("statement metadata size overflow"))?;
        if next_bytes > self.limits.max_metadata_bytes - self.unnamed_metadata_bytes() {
            return Err(Error::Limit(
                "prepared statement metadata exceeds max_metadata_bytes",
            ));
        }
        let slot_idx = if let Some(free_idx) = self.free_head {
            let pos = usize::try_from(free_idx)
                .map_err(|_| Error::Limit("statement slot index overflow"))?;
            let slot = self
                .slots
                .get_mut(pos)
                .ok_or_else(|| Error::Limit("statement slot index out of bounds"))?;
            self.free_head = slot.next_free();
            *slot = RegistrySlot::occupied(id, metadata_bytes);
            free_idx
        } else {
            let new_idx = u32::try_from(self.slots.len())
                .map_err(|_| Error::Limit("statement slot table exceeds u32::MAX"))?;
            self.slots.try_reserve(1)?;
            self.slots.push(RegistrySlot::occupied(id, metadata_bytes));
            new_idx
        };
        self.active_count = next_count;
        self.named_metadata_bytes = next_bytes;
        Ok(slot_idx)
    }

    pub(crate) fn remove(&mut self, slot_idx: u32, id: u64) {
        if id != 0
            && let Ok(pos) = usize::try_from(slot_idx)
            && let Some(slot) = self.slots.get_mut(pos)
            && slot.id == id
        {
            let metadata_bytes = slot.meta_or_next;
            *slot = RegistrySlot::free(self.free_head);
            self.free_head = Some(slot_idx);
            self.active_count = self.active_count.saturating_sub(1);
            self.named_metadata_bytes = self.named_metadata_bytes.saturating_sub(metadata_bytes);
            self.generation = self.generation.wrapping_add(1).max(1);
        }
    }

    #[cold]
    pub(crate) fn clear_all(&mut self) {
        self.slots = Vec::new();
        self.layout_hints = Vec::new();
        self.free_head = None;
        self.active_count = 0;
        self.named_metadata_bytes = 0;
        self.generation = self.generation.wrapping_add(1).max(1);
    }

    /// 释放已缓存的流水线布局提示表与全空闲槽位表，供连接空闲裁剪调用。
    pub(crate) fn trim_caches(&mut self) {
        self.layout_hints = Vec::new();
        if self.active_count == 0 {
            self.slots = Vec::new();
            self.free_head = None;
        }
    }
}

/// 扣除句柄、逐列格式和参数 OID 后，剩余的预算才能用于列布局。
fn layout_budget(
    available: usize,
    formats: &ResultFormats,
    parameters: usize,
) -> Result<usize, Error> {
    let format_bytes = match formats {
        ResultFormats::All(_) => 0,
        ResultFormats::Columns(columns) => size_of_val(columns.as_ref()),
    };
    available
        .checked_sub(size_of::<PreparedStatement>())
        .and_then(|n| n.checked_sub(format_bytes))
        .and_then(|n| n.checked_sub(parameters.checked_mul(size_of::<Oid>())?))
        .ok_or_else(|| Error::Limit("prepared statement metadata exceeds max_metadata_bytes"))
}

fn no_data_format_error(formats: &ResultFormats) -> Option<Error> {
    matches!(formats, ResultFormats::Columns(columns) if !columns.is_empty()).then_some(
        Error::InvalidInput(
            "ResultFormats::Columns must be empty for a statement without result columns",
        ),
    )
}

/// 单条语句预备的内部参数组。
pub(crate) struct PrepareRequest<'s, 'p> {
    pub(crate) sql: &'s str,
    pub(crate) param_types: &'p [Oid],
    pub(crate) storage: PreparedStatementStorage,
    pub(crate) result_formats: ResultFormats,
    pub(crate) options: crate::QueryOptions,
}

/// 预备单条语句（`Parse` + `Describe('S')` + `Sync`）。
pub(crate) async fn prepare_single<const PREVALIDATED: bool, T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    req: PrepareRequest<'_, '_>,
) -> Result<PreparedStatement, Error> {
    let PrepareRequest {
        sql,
        param_types,
        storage,
        result_formats,
        options,
    } = req;
    let query_limits = options.limits;
    let scheduling = options.scheduling;
    let on_error = options.on_error;
    transport.as_transport().check_owner()?;
    let tr = transport.as_transport_mut();
    if core.broken || core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    if core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if !PREVALIDATED {
        query_limits.validate()?;
    }
    core.sync_statements(registry);

    let remaining_meta_budget = if storage == PreparedStatementStorage::Named {
        registry.ensure_capacity_for(1)?
    } else {
        // 新 Parse 会取代旧无名槽，命名语句继续占用其预算。
        registry
            .limits
            .max_metadata_bytes
            .saturating_sub(registry.named_metadata_bytes)
    };
    let mut column_budget =
        layout_budget(remaining_meta_budget, &result_formats, param_types.len())?;

    let (id, next_id) = registry.peek_id()?;
    let name = match storage {
        PreparedStatementStorage::Named => StatementName::numbered(id),
        PreparedStatementStorage::Unnamed => StatementName::UNNAMED,
    };

    tr.discard_staged();
    let raw_max = tr.max_request_len();
    let prep_res = {
        let (stage, read_offset) = tr.stage_with_read_offset();
        let max_req = read_offset.saturating_add(raw_max);
        encode_parse_validated(stage, name.as_bytes(), sql, param_types, max_req)
            .and_then(|()| encode_describe_statement_validated(stage, name.as_bytes(), max_req))
            .and_then(|()| encode_sync(stage, max_req))
    }
    .and_then(|()| tr.commit_staged().map(|_| ()));
    if let Err(err) = prep_res {
        tr.discard_staged();
        return Err(err);
    }
    registry.next_id = next_id;
    if storage == PreparedStatementStorage::Unnamed {
        registry.invalidate_unnamed();
    }
    tr.clear_optimistic_recv();
    core.submitted_prepares(1);

    // 取消等待后，命名语句是否已在服务端创建将无法确定，须标记丢弃；
    // 无名语句无孤儿句柄风险，按 on_error 标记丢弃或记录恢复排空限额。
    let mut pending = DropGuard::new(core, |core| {
        if storage == PreparedStatementStorage::Named {
            core.mark_discard_only();
        } else if core.remaining_boundaries > 0 && !core.broken && !core.discard_only {
            if on_error == OnError::Discard {
                core.mark_discard_only();
            } else {
                core.record_recovery_limits(query_limits);
            }
        }
    });
    let core = &mut **pending;

    let mut quantum = ExecutionQuantum::new(scheduling);
    let mut controls = 0;
    let mut parsed = false;
    let mut param_oids = ParamOids::EMPTY;
    let mut layout: Option<(RowLayout, bool)> = None;
    let mut db_error: Option<DatabaseError> = None;

    enum PrepareStop {
        None,
        Broken(Error),
        Immediate(Error),
        Local(Error),
    }

    while core.remaining_boundaries > 0 {
        if quantum.is_exhausted() {
            yield_on_transport(&mut quantum, transport, core).await?;
        }
        let suspended = transport
            .as_transport_mut()
            .next_frame_after_owner_check()
            .await
            .inspect_err(|_| core.mark_broken())?;
        quantum.refill_if(suspended);

        if core.remaining_boundaries > 0 {
            let mut stop = PrepareStop::None;
            let drain_res = transport.as_transport_mut().drain_buffered_frames(|frame| {
                let tag = frame.tag;
                if let Err(error) = core.check_query_response(tag) {
                    stop = PrepareStop::Broken(error);
                    return DrainAction::KeepAndStop;
                }
                let had_db_error = db_error.is_some();
                let frame_len = frame.payload.len().saturating_add(5);
                let local_err = if tag == b'T' {
                    match RowLayout::from_wire_payload(
                        frame.payload,
                        Some(&result_formats),
                        query_limits.max_columns,
                        column_budget,
                    ) {
                        Ok(l) => {
                            layout = Some((l, true));
                            None
                        }
                        Err(Error::Protocol(err)) => {
                            stop = PrepareStop::Broken(Error::Protocol(err));
                            return DrainAction::KeepAndStop;
                        }
                        Err(err) => Some(err),
                    }
                } else {
                    let msg = match parse_backend(frame) {
                        Ok(m) => m,
                        Err(err) => {
                            stop = PrepareStop::Broken(Error::protocol(err));
                            return DrainAction::KeepAndStop;
                        }
                    };
                    let handled_async = if matches!(tag, b'S' | b'N' | b'A') {
                        match core.handle_async_message(&msg) {
                            Ok(v) => v,
                            Err(err) => {
                                stop = if core.broken {
                                    PrepareStop::Broken(err)
                                } else {
                                    PrepareStop::Immediate(err)
                                };
                                return DrainAction::KeepAndStop;
                            }
                        }
                    } else {
                        false
                    };
                    if handled_async {
                        None
                    } else {
                        match msg {
                            BackendMessage::ParseComplete => {
                                parsed = true;
                                None
                            }
                            BackendMessage::ParameterDescription(desc) => {
                                match layout_budget(
                                    remaining_meta_budget,
                                    &result_formats,
                                    desc.len(),
                                ) {
                                    Ok(available) => match ParamOids::from_desc(desc) {
                                        Ok(oids) => {
                                            column_budget = available;
                                            param_oids = oids;
                                            None
                                        }
                                        Err(err) => Some(err),
                                    },
                                    Err(err) => Some(err),
                                }
                            }
                            BackendMessage::NoData => {
                                layout = Some((RowLayout::empty(), false));
                                no_data_format_error(&result_formats)
                            }
                            BackendMessage::ErrorResponse(err) => {
                                let dbe = DatabaseError::from_response(err);
                                if dbe.is_fatal() {
                                    stop = PrepareStop::Broken(Error::Database(dbe));
                                    return DrainAction::KeepAndStop;
                                }
                                let _ = db_error.get_or_insert(dbe);
                                None
                            }
                            BackendMessage::ReadyForQuery(status) => {
                                core.observe_ready(status);
                                core.remaining_boundaries =
                                    core.remaining_boundaries.saturating_sub(1);
                                None
                            }
                            _ => {
                                stop = PrepareStop::Broken(Error::protocol(
                                    crate::wire::ProtocolError::InvalidField(
                                        "unexpected message during Parse/Describe",
                                    ),
                                ));
                                return DrainAction::KeepAndStop;
                            }
                        }
                    }
                };

                quantum.spend_bytes(frame_len);
                if let Err(err) = core.charge_control_limit(
                    query_limits.max_control_messages,
                    &mut controls,
                    tag,
                    had_db_error,
                ) {
                    stop = PrepareStop::Immediate(err);
                    return DrainAction::ConsumeAndStop;
                }
                if let Some(err) = local_err {
                    stop = PrepareStop::Local(err);
                    return DrainAction::ConsumeAndStop;
                }
                if core.remaining_boundaries == 0 || quantum.is_exhausted() {
                    DrainAction::ConsumeAndStop
                } else {
                    DrainAction::Continue
                }
            });
            if let Err(err) = drain_res {
                core.mark_broken();
                return Err(err);
            }

            match stop {
                PrepareStop::None => {}
                PrepareStop::Broken(err) => {
                    core.mark_broken();
                    transport.as_transport_mut().break_connection();
                    return Err(err);
                }
                PrepareStop::Immediate(err) => return Err(err),
                PrepareStop::Local(err) => {
                    match on_error {
                        OnError::Discard => {
                            core.mark_discard_only();
                        }
                        OnError::RecoverExplicitly => {
                            if parsed && storage == PreparedStatementStorage::Named {
                                stage_single_prepare_close_for_recovery(
                                    transport,
                                    core,
                                    name,
                                    query_limits,
                                );
                            } else if core.remaining_boundaries > 0 {
                                core.record_recovery_limits(query_limits);
                            }
                        }
                        OnError::DrainToReady => {
                            // 先排空剩余响应以保持连接洁净，若已 ParseComplete 命名语句则同步在服务端关闭防泄漏。
                            if core.remaining_boundaries > 0 {
                                let management = ManagementDrain {
                                    limit: query_limits.max_control_messages,
                                    spent: controls,
                                    seen_nonfatal_error: db_error.is_some(),
                                };
                                if let Err(cleanup) = Box::pin(drain_management_to_ready(
                                    transport,
                                    core,
                                    query_limits,
                                    &mut quantum,
                                    None,
                                    management,
                                ))
                                .await
                                {
                                    core.mark_discard_only();
                                    return Err(management_cleanup(err, cleanup));
                                }
                            }
                            if parsed
                                && storage == PreparedStatementStorage::Named
                                && let Err(cleanup) = Box::pin(close_named_statements_raw(
                                    transport,
                                    core,
                                    std::iter::once(name),
                                    options,
                                ))
                                .await
                            {
                                core.mark_discard_only();
                                return Err(management_cleanup(err, cleanup));
                            }
                        }
                    }
                    let _ = DropGuard::dismiss(pending);
                    return Err(err);
                }
            }
        }
    }

    if let Some(dbe) = db_error {
        let primary = Error::Database(dbe);
        // 若 Parse 已成功而 Describe('S') 返回非致命错误，按 on_error 关闭或挂起回收服务端孤儿命名语句以防泄漏。
        if parsed && storage == PreparedStatementStorage::Named {
            match on_error {
                OnError::Discard => {
                    core.mark_discard_only();
                }
                OnError::RecoverExplicitly => {
                    stage_named_statement_closes_for_recovery(
                        transport,
                        core,
                        std::iter::once(name),
                        query_limits,
                    );
                }
                OnError::DrainToReady => {
                    if let Err(cleanup) = Box::pin(close_named_statements_raw(
                        transport,
                        core,
                        std::iter::once(name),
                        options,
                    ))
                    .await
                    {
                        core.mark_discard_only();
                        return Err(management_cleanup(primary, cleanup));
                    }
                }
            }
        } else if transport.as_transport().has_unsent() {
            match on_error {
                OnError::Discard => core.mark_discard_only(),
                OnError::RecoverExplicitly => core.record_recovery_limits(query_limits),
                OnError::DrainToReady => {
                    if let Err(cleanup) = transport
                        .as_transport_mut()
                        .flush_sends_after_owner_check()
                        .await
                    {
                        core.mark_discard_only();
                        return Err(management_cleanup(primary, cleanup));
                    }
                }
            }
        }
        let _ = DropGuard::dismiss(pending);
        return Err(primary);
    }
    if !parsed {
        core.mark_broken();
        transport.as_transport_mut().break_connection();
        return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
            "missing ParseComplete before ReadyForQuery",
        )));
    }

    let Some((layout, has_rows)) = layout else {
        core.mark_broken();
        transport.as_transport_mut().break_connection();
        return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
            "missing statement result description",
        )));
    };
    flush_trailing_sends(transport, core, None).await?;
    let metadata_bytes = remaining_meta_budget
        .saturating_sub(column_budget)
        .saturating_add(layout.metadata_bytes());
    let mut stmt = match PreparedStatement::build(PreparedStatementParts {
        conn_id: registry.conn_id,
        id,
        slot_idx: 0,
        name,
        storage,
        param_oids,
        layout,
        has_rows,
        result_formats,
        metadata_bytes,
    }) {
        Ok(stmt) => stmt,
        Err(err) => {
            if storage == PreparedStatementStorage::Named {
                match on_error {
                    OnError::Discard => core.mark_discard_only(),
                    OnError::RecoverExplicitly => stage_named_statement_closes_for_recovery(
                        transport,
                        core,
                        std::iter::once(name),
                        query_limits,
                    ),
                    OnError::DrainToReady => {
                        if let Err(cleanup) = Box::pin(close_named_statements_raw(
                            transport,
                            core,
                            std::iter::once(name),
                            options,
                        ))
                        .await
                        {
                            core.mark_discard_only();
                            return Err(management_cleanup(err, cleanup));
                        }
                    }
                }
            }
            let _ = DropGuard::dismiss(pending);
            return Err(err);
        }
    };

    let slot_idx = if storage == PreparedStatementStorage::Named {
        match registry.register(id, metadata_bytes) {
            Ok(idx) => idx,
            Err(err) => {
                match on_error {
                    OnError::Discard => core.mark_discard_only(),
                    OnError::RecoverExplicitly => stage_named_statement_closes_for_recovery(
                        transport,
                        core,
                        std::iter::once(name),
                        query_limits,
                    ),
                    OnError::DrainToReady => {
                        if let Err(cleanup) = Box::pin(close_named_statements_raw(
                            transport,
                            core,
                            std::iter::once(name),
                            options,
                        ))
                        .await
                        {
                            core.mark_discard_only();
                            return Err(management_cleanup(err, cleanup));
                        }
                    }
                }
                let _ = DropGuard::dismiss(pending);
                return Err(err);
            }
        }
    } else {
        registry.unnamed = Some((id, metadata_bytes));
        0
    };
    stmt.slot_idx = slot_idx;

    let _ = DropGuard::dismiss(pending);
    Ok(stmt)
}

fn encode_statement_closes_step<T, I>(transport: &mut T, names: I) -> Result<usize, Error>
where
    T: WireTransport,
    I: Iterator<Item = StatementName>,
{
    let tr = transport.as_transport_mut();
    tr.discard_staged();
    let raw_max = tr.max_request_len();
    let (stage, read_offset) = tr.stage_with_read_offset();
    let max_req = read_offset.saturating_add(raw_max);
    let mut count = 0_usize;
    for name in names {
        encode_close_statement_validated(stage, name.as_bytes(), max_req)?;
        count += 1;
    }
    if count == 0 {
        return Ok(0);
    }
    encode_sync(stage, max_req)?;
    Ok(count)
}

fn try_stage_statement_closes<T, I>(transport: &mut T, names: I) -> Result<usize, Error>
where
    T: WireTransport,
    I: Iterator<Item = StatementName> + Clone,
{
    let first_attempt = encode_statement_closes_step(transport, names.clone()).and_then(|count| {
        if count > 0 {
            transport.as_transport_mut().commit_staged()?;
        }
        Ok(count)
    });
    match first_attempt {
        Ok(count) => {
            if count > 0 {
                transport.as_transport_mut().clear_optimistic_recv();
            }
            Ok(count)
        }
        Err(Error::Limit(_)) if transport.as_transport().has_committed_tail() => {
            let tr = transport.as_transport_mut();
            tr.discard_staged();
            tr.tx_mut().seal_committed_tail()?;
            let retry = encode_statement_closes_step(transport, names).and_then(|count| {
                if count > 0 {
                    transport.as_transport_mut().commit_staged()?;
                }
                Ok(count)
            });
            match retry {
                Ok(count) => {
                    if count > 0 {
                        transport.as_transport_mut().clear_optimistic_recv();
                    }
                    Ok(count)
                }
                Err(err) => {
                    transport.as_transport_mut().discard_staged();
                    Err(err)
                }
            }
        }
        Err(err) => {
            transport.as_transport_mut().discard_staged();
            Err(err)
        }
    }
}

async fn stage_and_commit_statement_closes<T, I>(
    transport: &mut T,
    names: I,
) -> Result<usize, Error>
where
    T: WireTransport,
    I: Iterator<Item = StatementName> + Clone,
{
    match try_stage_statement_closes(transport, names.clone()) {
        Ok(count) => Ok(count),
        Err(Error::Busy | Error::Limit(_)) if transport.as_transport().has_tx_unsent() => {
            let tr = transport.as_transport_mut();
            tr.discard_staged();
            tr.flush_sends_after_owner_check().await?;
            try_stage_statement_closes(transport, names)
        }
        Err(err) => Err(err),
    }
}

#[cold]
fn stage_single_prepare_close_for_recovery<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    name: StatementName,
    limits: QueryLimits,
) {
    if try_stage_statement_closes(transport, std::iter::once(name)).is_ok() {
        core.submitted_prepare_cleanup_close();
        let mut recovery = limits;
        recovery.max_control_messages = recovery.max_control_messages.saturating_mul(2).max(2);
        core.record_recovery_limits(recovery);
    } else {
        core.mark_discard_only();
    }
}

#[cold]
fn stage_named_statement_closes_for_recovery<T, I>(
    transport: &mut T,
    core: &mut ProtocolCore,
    names: I,
    limits: QueryLimits,
) where
    T: WireTransport,
    I: IntoIterator<Item = StatementName>,
    I::IntoIter: Clone,
{
    match try_stage_statement_closes(transport, names.into_iter()) {
        Ok(0) => {}
        Ok(count) => {
            core.submitted_closes(count);
            let mut recovery = limits;
            recovery.max_control_messages = recovery
                .max_control_messages
                .saturating_mul(count)
                .max(count);
            core.record_recovery_limits(recovery);
        }
        Err(_) => {
            core.mark_discard_only();
        }
    }
}

/// 关闭因本地限额或批预备失败而在服务端残留的命名语句，避免连接上泄漏孤儿语句。
#[cold]
async fn close_named_statements_raw<T, I>(
    transport: &mut T,
    core: &mut ProtocolCore,
    names: I,
    options: crate::QueryOptions,
) -> Result<(), Error>
where
    T: WireTransport,
    I: IntoIterator<Item = StatementName>,
    I::IntoIter: Clone,
{
    let iter = names.into_iter();
    if iter.clone().next().is_none() {
        return Ok(());
    }
    let tr = transport.as_transport();
    if core.broken || core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    let count = stage_and_commit_statement_closes(transport, iter).await?;
    await_statement_closes(transport, core, count, options).await
}

async fn await_statement_closes<T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    count: usize,
    options: crate::QueryOptions,
) -> Result<(), Error> {
    core.submitted_closes(count);
    let on_error = options.on_error;
    let limits = options.limits;
    let mut guard = DropGuard::new(core, |core| {
        if core.remaining_boundaries > 0 && !core.broken && !core.discard_only {
            if on_error == OnError::Discard {
                core.mark_discard_only();
            } else {
                let mut recovery = limits;
                recovery.max_control_messages = recovery
                    .max_control_messages
                    .saturating_mul(count)
                    .max(count);
                core.record_recovery_limits(recovery);
            }
        }
    });
    let mut quantum = ExecutionQuantum::new(options.scheduling);
    let mut completion = DrainCompletion::default();
    let management = ManagementDrain {
        limit: limits.max_control_messages,
        spent: 0,
        seen_nonfatal_error: false,
    };
    let res = drain_management_to_ready(
        transport,
        &mut guard,
        limits,
        &mut quantum,
        Some(&mut completion),
        management,
    )
    .await;
    if let Err(err) = res {
        if on_error == OnError::Discard {
            guard.mark_discard_only();
        }
        return Err(err);
    }
    drop(guard);
    if let Some(error) = completion.error {
        return Err(Error::Database(error));
    }
    Ok(())
}

/// 单次提交批量流水线预备多条命名语句（每条附带独立 `Sync` 隔离单条 SQL 错误；发送前校验总语句与元数据预算）。
///
/// 全批验证通过后才原子提交进本地注册表；若任一条失败，自动关闭同批已在服务端创建成功的命名语句，避免孤儿语句泄漏。
pub(crate) async fn prepare_batch<const PREVALIDATED: bool, T: WireTransport>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    specs: &[PrepareSpec<'_>],
    options: crate::QueryOptions,
) -> Result<Vec<PreparedStatement>, Error> {
    let query_limits = options.limits;
    let scheduling = options.scheduling;
    let on_error = options.on_error;
    transport.as_transport().check_owner()?;
    let tr = transport.as_transport_mut();
    if core.broken || core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    if core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if !PREVALIDATED {
        query_limits.validate()?;
    }
    core.sync_statements(registry);
    if specs.is_empty() {
        return Ok(Vec::new());
    }

    let mut remaining_meta = registry.ensure_capacity_for(specs.len())?;

    let mut preflight = remaining_meta;
    for spec in specs {
        preflight = layout_budget(preflight, &spec.result_formats, spec.param_types.len())?;
    }

    let mut results: Vec<PreparedStatement> = Vec::new();
    results.try_reserve_exact(specs.len())?;
    let (start_id, next_id) = registry.peek_id_range(specs.len())?;
    tr.discard_staged();
    let raw_max = tr.max_request_len();
    let batch_enc_res = {
        let (stage, read_offset) = tr.stage_with_read_offset();
        let max_req = read_offset.saturating_add(raw_max);
        let mut res = Ok(());
        for (idx, spec) in specs.iter().enumerate() {
            let id = start_id.saturating_add(u64::try_from(idx).unwrap_or(0));
            let name = StatementName::numbered(id);
            res =
                encode_parse_validated(stage, name.as_bytes(), spec.sql, spec.param_types, max_req)
                    .and_then(|()| {
                        encode_describe_statement_validated(stage, name.as_bytes(), max_req)
                    })
                    .and_then(|()| encode_sync(stage, max_req));
            if res.is_err() {
                break;
            }
        }
        res
    }
    .and_then(|()| tr.commit_staged().map(|_| ()));
    if let Err(err) = batch_enc_res {
        tr.discard_staged();
        return Err(err);
    }
    registry.next_id = next_id;
    tr.clear_optimistic_recv();
    core.submitted_prepares(specs.len());
    let mut pending = DropGuard::new(core, ProtocolCore::mark_discard_only);
    let core = &mut **pending;

    let mut quantum = ExecutionQuantum::new(scheduling);
    // 仅在异常分支记录已 Parse 但未进入 results 的语句名，正常路径零回滚分配。
    let mut unregistered_to_close: Vec<StatementName> = Vec::new();
    let mut first_error: Option<Error> = None;

    for (idx, spec) in specs.iter().enumerate() {
        let id = start_id.saturating_add(u64::try_from(idx).unwrap_or(0));
        let name = StatementName::numbered(id);
        let spec_formats = &spec.result_formats;
        let mut controls = 0;
        let mut seen_nonfatal_error = false;
        let mut parsed = false;
        let mut param_oids = ParamOids::EMPTY;
        let mut layout: Option<(RowLayout, bool)> = None;
        let initial_budget = layout_budget(remaining_meta, spec_formats, spec.param_types.len());
        let mut column_budget = initial_budget.as_ref().copied().unwrap_or(0);
        let mut item_err = initial_budget.err();

        enum BatchStop {
            None,
            Broken(Error),
            Immediate(Error),
        }

        let target_remaining = core.remaining_boundaries.saturating_sub(1);
        while core.remaining_boundaries > target_remaining {
            if quantum.is_exhausted() {
                yield_on_transport(&mut quantum, transport, core).await?;
            }
            let suspended = transport
                .as_transport_mut()
                .next_frame_after_owner_check()
                .await
                .inspect_err(|_| core.mark_broken())?;
            quantum.refill_if(suspended);
            if core.remaining_boundaries > target_remaining {
                let mut stop = BatchStop::None;
                let drain_res = transport.as_transport_mut().drain_buffered_frames(|frame| {
                    let tag = frame.tag;
                    if let Err(error) = core.check_query_response(tag) {
                        stop = BatchStop::Broken(error);
                        return DrainAction::KeepAndStop;
                    }
                    let had_nonfatal_error = seen_nonfatal_error;
                    let frame_len = frame.payload.len().saturating_add(5);
                    if tag == b'T' {
                        if first_error.is_some() || item_err.is_some() {
                            // 批次已失败：仅校验线帧合法性，跳过无用的 RowLayout/Box<str> 堆分配。
                            if let Err(err) = parse_row_description(frame.payload) {
                                stop = BatchStop::Broken(Error::protocol(err));
                                return DrainAction::KeepAndStop;
                            }
                        } else {
                            match RowLayout::from_wire_payload(
                                frame.payload,
                                Some(spec_formats),
                                query_limits.max_columns,
                                column_budget,
                            ) {
                                Ok(l) => layout = Some((l, true)),
                                Err(Error::Protocol(err)) => {
                                    stop = BatchStop::Broken(Error::Protocol(err));
                                    return DrainAction::KeepAndStop;
                                }
                                Err(err) => {
                                    if item_err.is_none() {
                                        item_err = Some(err);
                                    }
                                }
                            }
                        }
                    } else {
                        let msg = match parse_backend(frame) {
                            Ok(m) => m,
                            Err(err) => {
                                stop = BatchStop::Broken(Error::protocol(err));
                                return DrainAction::KeepAndStop;
                            }
                        };
                        let handled_async = if matches!(tag, b'S' | b'N' | b'A') {
                            match core.handle_async_message(&msg) {
                                Ok(v) => v,
                                Err(err) => {
                                    stop = if core.broken {
                                        BatchStop::Broken(err)
                                    } else {
                                        BatchStop::Immediate(err)
                                    };
                                    return DrainAction::KeepAndStop;
                                }
                            }
                        } else {
                            false
                        };
                        if !handled_async {
                            match msg {
                                BackendMessage::ParseComplete => parsed = true,
                                BackendMessage::ParameterDescription(desc) => {
                                    if first_error.is_none() && item_err.is_none() {
                                        match layout_budget(
                                            remaining_meta,
                                            spec_formats,
                                            desc.len(),
                                        ) {
                                            Ok(available) => match ParamOids::from_desc(desc) {
                                                Ok(oids) => {
                                                    column_budget = available;
                                                    param_oids = oids;
                                                }
                                                Err(err) => item_err = Some(err),
                                            },
                                            Err(err) => item_err = Some(err),
                                        }
                                    }
                                }
                                BackendMessage::NoData => {
                                    layout = Some((RowLayout::empty(), false));
                                    if item_err.is_none() {
                                        item_err = no_data_format_error(spec_formats);
                                    }
                                }
                                BackendMessage::ErrorResponse(err) => {
                                    let dbe = DatabaseError::from_response(err);
                                    if dbe.is_fatal() {
                                        stop = BatchStop::Broken(Error::Database(dbe));
                                        return DrainAction::KeepAndStop;
                                    }
                                    seen_nonfatal_error = true;
                                    if item_err.is_none() {
                                        item_err = Some(Error::Database(dbe));
                                    }
                                }
                                BackendMessage::ReadyForQuery(status) => {
                                    core.observe_ready(status);
                                    core.remaining_boundaries =
                                        core.remaining_boundaries.saturating_sub(1);
                                }
                                _ => {
                                    stop = BatchStop::Broken(Error::protocol(
                                        crate::wire::ProtocolError::InvalidField(
                                            "unexpected message during prepare_batch",
                                        ),
                                    ));
                                    return DrainAction::KeepAndStop;
                                }
                            }
                        }
                    }

                    quantum.spend_bytes(frame_len);
                    if let Err(err) = core.charge_control_limit(
                        query_limits.max_control_messages,
                        &mut controls,
                        tag,
                        had_nonfatal_error,
                    ) {
                        stop = BatchStop::Immediate(err);
                        return DrainAction::ConsumeAndStop;
                    }
                    if core.remaining_boundaries <= target_remaining || quantum.is_exhausted() {
                        DrainAction::ConsumeAndStop
                    } else {
                        DrainAction::Continue
                    }
                });
                if let Err(err) = drain_res {
                    core.mark_broken();
                    return Err(err);
                }

                match stop {
                    BatchStop::None => {}
                    BatchStop::Broken(err) => {
                        core.mark_broken();
                        transport.as_transport_mut().break_connection();
                        return Err(err);
                    }
                    BatchStop::Immediate(err) => return Err(err),
                }
            }
        }

        if let Some(err) = item_err {
            if on_error == OnError::Discard {
                core.mark_discard_only();
                let _ = DropGuard::dismiss(pending);
                return Err(first_error.unwrap_or(err));
            }
            if parsed {
                unregistered_to_close.try_reserve(1)?;
                unregistered_to_close.push(name);
            }
            if first_error.is_none() {
                first_error = Some(err);
            }
            continue;
        }
        if !parsed {
            // 服务端未回 ParseComplete 也未报 ErrorResponse 即发送 ReadyForQuery，属于协议错乱，立刻毒化连接。
            core.mark_broken();
            transport.as_transport_mut().break_connection();
            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                "missing ParseComplete in prepare_batch",
            )));
        }
        if first_error.is_some() {
            unregistered_to_close.try_reserve(1)?;
            unregistered_to_close.push(name);
            continue;
        }
        let Some((layout, has_rows)) = layout else {
            core.mark_broken();
            transport.as_transport_mut().break_connection();
            return Err(Error::protocol(crate::wire::ProtocolError::InvalidField(
                "missing statement result description",
            )));
        };
        let meta = remaining_meta
            .saturating_sub(column_budget)
            .saturating_add(layout.metadata_bytes());
        match PreparedStatement::build(PreparedStatementParts {
            conn_id: registry.conn_id,
            id,
            slot_idx: 0,
            name,
            storage: PreparedStatementStorage::Named,
            param_oids,
            layout,
            has_rows,
            result_formats: spec_formats.clone(),
            metadata_bytes: meta,
        }) {
            Ok(stmt) => {
                remaining_meta = remaining_meta.saturating_sub(meta);
                results.push(stmt);
            }
            Err(err) => {
                if on_error == OnError::Discard {
                    core.mark_discard_only();
                    let _ = DropGuard::dismiss(pending);
                    return Err(first_error.unwrap_or(err));
                }
                unregistered_to_close.try_reserve(1)?;
                unregistered_to_close.push(name);
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    if first_error.is_none()
        && let Err(err) = registry.reserve_slots(results.len())
    {
        first_error = Some(err);
    }

    if let Some(err) = first_error {
        match on_error {
            OnError::Discard => {
                core.mark_discard_only();
                let _ = DropGuard::dismiss(pending);
                return Err(err);
            }
            OnError::RecoverExplicitly => {
                let total_close = results.len().saturating_add(unregistered_to_close.len());
                if total_close > 0 {
                    let names_iter = results
                        .iter()
                        .map(|s| s.name)
                        .chain(unregistered_to_close.iter().copied());
                    stage_named_statement_closes_for_recovery(
                        transport,
                        core,
                        names_iter,
                        query_limits,
                    );
                } else if core.remaining_boundaries > 0 || transport.as_transport().has_unsent() {
                    core.record_recovery_limits(query_limits);
                }
                let _ = DropGuard::dismiss(pending);
                return Err(err);
            }
            OnError::DrainToReady => {
                let total_close = results.len().saturating_add(unregistered_to_close.len());
                if total_close > 0 {
                    let names_iter = results
                        .iter()
                        .map(|s| s.name)
                        .chain(unregistered_to_close.iter().copied());
                    if let Err(cleanup) = Box::pin(close_named_statements_raw(
                        transport, core, names_iter, options,
                    ))
                    .await
                    {
                        core.mark_discard_only();
                        return Err(management_cleanup(err, cleanup));
                    }
                } else {
                    let err = flush_trailing_sends_with_error(transport, core, err).await;
                    let _ = DropGuard::dismiss(pending);
                    return Err(err);
                }
                let _ = DropGuard::dismiss(pending);
                return Err(err);
            }
        }
    }

    flush_trailing_sends(transport, core, None).await?;
    // 全部预备与预算校验通过后再原子提交注册表，彻底消除失败批次导致的注册表脏写与回滚。
    for stmt in &mut results {
        stmt.slot_idx = registry.register(stmt.id, stmt.metadata_bytes())?;
    }
    let _ = DropGuard::dismiss(pending);
    Ok(results)
}

/// 关闭单条或多条命名预备语句（在 `FailedTransaction` 下同样合法执行，连接与事务保持对称）。
pub(crate) async fn close_statements<const PREVALIDATED: bool, T, S>(
    transport: &mut T,
    core: &mut ProtocolCore,
    registry: &mut StatementRegistry,
    statements: &[S],
    options: crate::QueryOptions,
) -> Result<(), Error>
where
    T: WireTransport,
    S: std::borrow::Borrow<PreparedStatement>,
{
    transport.as_transport().check_owner()?;
    let tr = transport.as_transport_mut();
    if core.broken || core.discard_only || tr.is_broken() {
        return Err(Error::Broken);
    }
    if core.has_pending_exchange() {
        return Err(Error::Busy);
    }
    if !PREVALIDATED {
        options.validate()?;
    }
    core.sync_statements(registry);
    if statements.is_empty() {
        return Ok(());
    }

    for item in statements {
        registry.check_owner(item.borrow())?;
    }

    let count = stage_and_commit_statement_closes(
        transport,
        statements.iter().map(|item| item.borrow().name),
    )
    .await?;
    // Close 已经进入发送队列。即使等待响应的 Future 被取消，也不能再次使用这些句柄。
    for item in statements {
        let stmt = item.borrow();
        match stmt.storage {
            PreparedStatementStorage::Named => registry.remove(stmt.slot_idx, stmt.id),
            PreparedStatementStorage::Unnamed => registry.invalidate_unnamed(),
        }
    }
    await_statement_closes(transport, core, count, options).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(clippy::expect_used, reason = "测试中预留、登记和回收一批命名语句")]
    fn reserving_a_replacement_batch_reuses_closed_slots() {
        let mut registry = StatementRegistry::new(1, StatementLimits::standard());
        let mut entries = Vec::new();
        for _ in 0..32 {
            let id = registry.allocate_id().expect("分配语句 ID");
            let slot = registry.register(id, 0).expect("登记语句");
            entries.push((id, slot));
        }
        let capacity = registry.slots.capacity();
        for (id, slot) in entries {
            registry.remove(slot, id);
        }
        registry.reserve_slots(32).expect("预留下一批语句");
        assert_eq!(registry.slots.capacity(), capacity);
    }
}
