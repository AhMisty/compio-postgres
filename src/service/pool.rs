//! 单线程 worker 本地连接池：索引槽指针搬运、O(1) 侵入式等待槽异步 `acquire().await` 与并发 `prewarm()`。
//!
//! 设计要点：
//! - 每条连接及其随附状态（如预备语句集合）在安装时一起装箱，
//!   租借与归还仅搬运指针，避免大结构体按值搬移。
//! - 异步等待队列采用定长侵入式双向链表 Slab，高并发等待、归还直传与中途取消均严格 O(1) 且零稳态堆分配。
//! - [`LocalPool::prewarm`] 在当前 worker 上并发驱动多个建连 Future，支持借用局部变量、严格校验 runtime 归属并具备取消安全回收。
//! - 建连、租借及安装操作校验 Compio runtime 归属，归还时复核连接身份。池内部状态通过 `Rc<RefCell<_>>`
//!   协作，严禁跨越 `.await` 或 `Waker::wake` 持有 `RefCell` 借用。

use std::{
    cell::{Cell, RefCell},
    fmt,
    future::poll_fn,
    mem::DropGuard,
    num::{NonZeroU32, NonZeroUsize},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use crate::{
    Error,
    client::{Connection, ReuseState},
    transport::{IoOwner, WireTransport},
};

/// 供本地派发器独占访问一条连接及其随附状态的租约。
///
/// 实现须在显式归还和意外析构时维护池的槽位及协议健康状态。
pub trait PoolLease<T: WireTransport, S> {
    /// 同时借用该租约的连接及与连接绑定的状态。
    fn connection_and_state(&mut self) -> (&mut Connection<T>, &mut S);

    /// 按业务操作报告的会话洁净度归还租约。
    fn release(self, hygiene: SessionHygiene);
}

/// 为同一 worker 的派发器提供连接。实现自行管理连接、租约与有界等待队列。
pub trait LocalPoolBackend<T: WireTransport, S: 'static>: Clone + fmt::Debug + 'static {
    /// 独占连接的租约，无需跨线程移动。
    type Lease: PoolLease<T, S>;

    /// 返回池最大连接槽位数。
    fn capacity(&self) -> usize;

    /// 非阻塞租借一条空闲连接。
    fn try_acquire(&self) -> Result<Option<Self::Lease>, Error>;

    /// 异步等待并租借一条空闲连接（支持有界背压与取消安全回收）。
    fn acquire(&self) -> impl Future<Output = Result<Self::Lease, Error>>;

    /// 当前可立即租出的连接数，供多个 worker 分担积压请求。
    fn ready_connections(&self) -> usize;

    /// 校验当前调用线程是否归属本连接池绑定的 Compio runtime。
    fn check_owner(&self) -> Result<(), Error>;
}

/// 绑定在同一连接生命周期上的连接与随附状态（例如该连接预热好的 [`crate::PreparedStatement`]）。
pub struct PoolEntry<T: WireTransport, S = ()> {
    /// 数据库连接。
    pub connection: Connection<T>,
    /// 与该连接绑定的用户状态。
    pub state: S,
}

impl<T: WireTransport, S> fmt::Debug for PoolEntry<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoolEntry")
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

impl<T: WireTransport, S> PoolEntry<T, S> {
    /// 组合连接与随附状态。
    #[must_use]
    pub fn new(connection: Connection<T>, state: S) -> Self {
        Self { connection, state }
    }

    /// 解构取出连接与随附状态。
    #[must_use]
    pub fn into_parts(self) -> (Connection<T>, S) {
        (self.connection, self.state)
    }
}

/// 归还本 runtime 连接时的会话复用核验策略。换入其他 runtime 的连接时，两种策略都会退役该槽位中的连接。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PoolReuse {
    /// 调用方须显式以 [`SessionHygiene::Verified`] 归还协议空闲连接。直接丢弃租约会将会话隔离。
    VerifyOnRelease,
    /// 丢弃租约时自动归还协议空闲连接。显式要求隔离的连接进入维护队列。
    IdleOnly,
}

/// 调用方在归还租约时声明的会话洁净度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionHygiene {
    /// 调用方已确认连接处于安全可复用态（池仍会复核协议空闲态）。
    Verified,
    /// 要求隔离会话，待维护流程恢复或关闭。
    Quarantine,
}

/// 归还租约后的实际去向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReleaseOutcome {
    /// 连接健康，已放回空闲热栈或直接转交下一等待方。
    Returned,
    /// 连接协议未空闲、已损坏或调用方要求隔离，已转入隔离区待维护。
    Quarantined,
    /// 池已关闭，或租借、维护期间换入了其他 runtime 的连接。连接已从池中移除。
    Retired,
}

/// 预热单项建连失败的分类。
#[derive(Debug)]
pub enum PrewarmFailure<E> {
    /// 建连前即可确认未建立远端连接，槽位可直接释放。
    NotConnected(E),
    /// 建连或语句预备中途失败，连接状态不确定。
    Uncertain(E),
    /// 调用线程或工厂返回的连接不属于本连接池绑定的 Compio runtime。
    WrongRuntime,
    /// 连接池已关闭，拒绝或中止本次预热。
    Closed,
    /// 工厂返回的连接不处于 `ProtocolIdle` 态，已移入隔离区待显式维护。
    Quarantined,
}

/// 并发预热完成后的错误报告（保留已成功预热的连接数与首项错误）。
#[derive(Debug)]
pub struct PrewarmError<E> {
    /// 本次预热中已成功安装入池的连接数。
    pub installed: usize,
    /// 首次失败的错误详情。
    pub first_error: PrewarmFailure<E>,
}

impl<E: fmt::Display> fmt::Display for PrewarmError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.first_error {
            PrewarmFailure::NotConnected(err) => write!(
                f,
                "pool prewarm failed after installing {} connection(s) (not connected): {err}",
                self.installed
            ),
            PrewarmFailure::Uncertain(err) => write!(
                f,
                "pool prewarm failed after installing {} connection(s): {err}",
                self.installed
            ),
            PrewarmFailure::WrongRuntime => write!(
                f,
                "pool prewarm accessed or produced connection on a different Compio runtime after installing {} connection(s)",
                self.installed
            ),
            PrewarmFailure::Closed => write!(
                f,
                "pool was closed during prewarm after installing {} connection(s)",
                self.installed
            ),
            PrewarmFailure::Quarantined => write!(
                f,
                "pool prewarm received a non-idle connection (moved to quarantine) after installing {} connection(s)",
                self.installed
            ),
        }
    }
}

impl<E: fmt::Debug + fmt::Display + std::error::Error + 'static> std::error::Error
    for PrewarmError<E>
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.first_error {
            PrewarmFailure::NotConnected(err) | PrewarmFailure::Uncertain(err) => Some(err),
            PrewarmFailure::WrongRuntime | PrewarmFailure::Closed | PrewarmFailure::Quarantined => {
                None
            }
        }
    }
}

/// 安装新连接或替换连接的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InstallOutcome {
    /// 成功安装到空闲槽位（或直接交付给正在 `acquire().await` 的等待方）。
    Installed,
    /// 连接本身已非空闲，已移入隔离区。
    Quarantined,
}

/// 连接池当前槽位占用统计。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Occupancy {
    /// 池总容量（最大槽位数）。
    pub capacity: usize,
    /// 空闲可直接租借的热连接数。
    pub ready: usize,
    /// 处于借出状态的连接数，包含已移交给等待者、尚待其再次轮询领取的连接。
    pub leased: usize,
    /// 正在隔离区等待恢复或关闭的连接数。
    pub quarantined: usize,
    /// 已通过 [`LocalPool::try_acquire_quarantined`] 取出、正在由应用显式维护中的连接数。
    pub maintenance: usize,
    /// 并发预热以及从开始退役旧连接到安装或取消替换期间的保留槽位数。
    pub connecting: usize,
    /// 正在 `acquire().await` 队列中等待的调用方数量。
    pub waiters: usize,
}

/// 当前池内的维护槽位标识；替换连接后同一槽位可复用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MaintenanceId(u32);

/// 槽位下标与连接载荷在整个租约生命周期共享同一个堆节点。
struct SlotNode<T: WireTransport, S> {
    slot_idx: u32,
    installed_conn_id: u64,
    entry: PoolEntry<T, S>,
}

struct MaintenanceParts<T: WireTransport, S> {
    pool: Rc<PoolShared<T, S>>,
    node: Box<SlotNode<T, S>>,
}

fn release_maintenance_on_drop<T: WireTransport, S>(parts: MaintenanceParts<T, S>) {
    let mut inner = parts.pool.inner.borrow_mut();
    inner.maintenance_count = inner.maintenance_count.saturating_sub(1);
    let retired = inner.retire_on_return(&parts.pool, &parts.node);
    if !retired {
        inner.park_quarantined(parts.node);
        return;
    }
    drop(inner);
    drop(parts.node);
}

type MaintenanceGuard<T, S> = DropGuard<MaintenanceParts<T, S>, fn(MaintenanceParts<T, S>)>;

/// 从隔离区取出等待恢复或确认退役的连接封装。
pub struct PendingMaintenance<T: WireTransport, S = ()> {
    guard: MaintenanceGuard<T, S>,
}

impl<T: WireTransport, S> fmt::Debug for PendingMaintenance<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingMaintenance")
            .field("id", &self.id())
            .field("entry", &self.guard.node.entry)
            .finish()
    }
}

impl<T: WireTransport, S> PendingMaintenance<T, S> {
    #[inline]
    fn new(pool: Rc<PoolShared<T, S>>, node: Box<SlotNode<T, S>>) -> Self {
        Self {
            guard: DropGuard::new(
                MaintenanceParts { pool, node },
                release_maintenance_on_drop::<T, S>,
            ),
        }
    }

    /// 返回维护槽位标识。
    #[must_use]
    #[inline]
    pub fn id(&self) -> MaintenanceId {
        MaintenanceId(self.guard.node.slot_idx)
    }

    /// 只读借用连接与随附状态。
    #[must_use]
    #[inline]
    pub fn entry(&self) -> &PoolEntry<T, S> {
        &self.guard.node.entry
    }

    /// 可变借用连接与状态以执行显式恢复（例如 `recover_to_ready` 或 `rollback`）。
    #[inline]
    pub fn entry_mut(&mut self) -> &mut PoolEntry<T, S> {
        &mut self.guard.node.entry
    }

    /// 当前连接是否仍有可能恢复后归还本池。池已关闭或连接所属 runtime 不符时返回 `false`。
    #[must_use]
    #[inline]
    pub fn is_recoverable(&self) -> bool {
        let parts = &*self.guard;
        !parts.pool.closed.get()
            && (parts.node.entry.connection.conn_id() == parts.node.installed_conn_id
                || parts
                    .pool
                    .owner
                    .same_owner(parts.node.entry.connection.owner()))
            && matches!(
                parts.node.entry.connection.reuse_state(),
                ReuseState::ProtocolIdle | ReuseState::Recoverable
            )
    }

    /// 归还已恢复的连接。所属 runtime 的协议空闲连接可交给等待者，已关闭的池或异属连接返回 [`ReleaseOutcome::Retired`]。
    pub fn return_repaired(self) -> Result<ReleaseOutcome, Error> {
        self.guard.pool.owner.check()?;
        let parts = DropGuard::dismiss(self.guard);
        let (outcome, wake) = {
            let mut inner = parts.pool.inner.borrow_mut();
            inner.maintenance_count = inner.maintenance_count.saturating_sub(1);
            if inner.retire_on_return(&parts.pool, &parts.node) {
                drop(inner);
                drop(parts.node);
                return Ok(ReleaseOutcome::Retired);
            }
            if parts.node.entry.connection.reuse_state() == ReuseState::ProtocolIdle {
                let waker = inner.return_healthy_node(&parts.pool.ready_count, parts.node);
                (ReleaseOutcome::Returned, waker)
            } else {
                inner.park_quarantined(parts.node);
                (ReleaseOutcome::Quarantined, None)
            }
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(outcome)
    }

    /// 确认旧连接已关闭退役并转为 [`Replacement`] 槽位预约，供应用异步新建替代连接。
    pub async fn retire_for_replacement(self) -> Result<Replacement<T, S>, Error> {
        self.guard.pool.owner.check()?;
        if self.guard.pool.closed.get() {
            return Err(Error::Broken);
        }
        let parts = DropGuard::dismiss(self.guard);
        let slot_idx = parts.node.slot_idx;
        let pool = parts.pool;
        let node = parts.node;
        {
            let mut inner = pool.inner.borrow_mut();
            inner.maintenance_count = inner.maintenance_count.saturating_sub(1);
            if inner.retire_on_return(&pool, &node) {
                drop(inner);
                drop(node);
                return if pool.closed.get() {
                    Err(Error::Broken)
                } else {
                    Err(Error::WrongRuntime)
                };
            }
            inner.connecting_count = inner.connecting_count.saturating_add(1);
        }
        // 先创建槽位预约守卫再异步关闭旧连接：即使 close_local 失败或被取消，
        // Replacement 析构时仍能释放空槽位。
        let replacement = Replacement::new(Rc::clone(&pool), slot_idx);
        let SlotNode {
            entry: PoolEntry { connection, state },
            ..
        } = *node;
        drop(state);
        connection.close_local().await?;
        if pool.closed.get() {
            drop(replacement);
            return Err(Error::Broken);
        }
        Ok(replacement)
    }
}

struct ReplacementParts<T: WireTransport, S> {
    pool: Rc<PoolShared<T, S>>,
    slot_idx: u32,
}

fn release_replacement_on_drop<T: WireTransport, S>(parts: ReplacementParts<T, S>) {
    let mut inner = parts.pool.inner.borrow_mut();
    inner.release_connecting_slot(parts.slot_idx);
}

type ReplacementGuard<T, S> = DropGuard<ReplacementParts<T, S>, fn(ReplacementParts<T, S>)>;

/// 预留用于安装新替代连接的池槽位凭证（丢弃时自动归还为空槽）。
pub struct Replacement<T: WireTransport, S = ()> {
    guard: ReplacementGuard<T, S>,
}

impl<T: WireTransport, S> fmt::Debug for Replacement<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replacement")
            .field("slot_idx", &self.guard.slot_idx)
            .finish_non_exhaustive()
    }
}

impl<T: WireTransport, S> Replacement<T, S> {
    #[inline]
    fn new(pool: Rc<PoolShared<T, S>>, slot_idx: u32) -> Self {
        Self {
            guard: DropGuard::new(
                ReplacementParts { pool, slot_idx },
                release_replacement_on_drop::<T, S>,
            ),
        }
    }

    /// 将新建立并预热好的 [`PoolEntry`] 安装至本预约槽位（若已有等待方则立刻直传并唤醒）。
    pub fn install(self, entry: PoolEntry<T, S>) -> Result<InstallOutcome, Error> {
        self.guard.pool.owner.check()?;
        if self.guard.pool.closed.get() {
            return Err(Error::Broken);
        }
        if !self.guard.pool.owner.same_owner(entry.connection.owner()) {
            return Err(Error::WrongRuntime);
        }
        let parts = DropGuard::dismiss(self.guard);
        let (outcome, wake) = {
            let mut inner = parts.pool.inner.borrow_mut();
            inner.connecting_count = inner.connecting_count.saturating_sub(1);
            let installed_conn_id = entry.connection.conn_id();
            let node = Box::new(SlotNode {
                slot_idx: parts.slot_idx,
                installed_conn_id,
                entry,
            });
            if node.entry.connection.reuse_state() == ReuseState::ProtocolIdle {
                let waker = inner.return_healthy_node(&parts.pool.ready_count, node);
                (InstallOutcome::Installed, waker)
            } else {
                inner.park_quarantined(node);
                (InstallOutcome::Quarantined, None)
            }
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(outcome)
    }

    /// 显式放弃本次替换，释放槽位回空闲槽栈。
    pub fn cancel(self) {
        drop(self);
    }
}

struct LeaseParts<T: WireTransport, S> {
    pool: Rc<PoolShared<T, S>>,
    node: Box<SlotNode<T, S>>,
}

impl<T: WireTransport, S> LeaseParts<T, S> {
    fn release(self, hygiene: Option<SessionHygiene>) -> ReleaseOutcome {
        let mut inner = self.pool.inner.borrow_mut();
        inner.leased_count = inner.leased_count.saturating_sub(1);
        if inner.retire_on_return(&self.pool, &self.node) {
            drop(inner);
            return ReleaseOutcome::Retired;
        }
        let (outcome, wake) = inner.finish_lease(&self.pool, self.node, hygiene);
        drop(inner);
        if let Some(waker) = wake {
            waker.wake();
        }
        outcome
    }
}

fn release_lease_on_drop<T: WireTransport, S>(parts: LeaseParts<T, S>) {
    parts.release(None);
}

type LeaseGuard<T, S> = DropGuard<LeaseParts<T, S>, fn(LeaseParts<T, S>)>;

/// 单连接租约。连接和随附状态可以跨 `.await` 使用。未显式归还时，池按 [`PoolReuse`] 决定复用或隔离。
pub struct Lease<T: WireTransport, S = ()> {
    guard: LeaseGuard<T, S>,
}

impl<T: WireTransport, S> fmt::Debug for Lease<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("slot_idx", &self.guard.node.slot_idx)
            .field("entry", &self.guard.node.entry)
            .finish()
    }
}

impl<T: WireTransport, S> Lease<T, S> {
    #[inline]
    fn new(pool: Rc<PoolShared<T, S>>, node: Box<SlotNode<T, S>>) -> Self {
        Self {
            guard: DropGuard::new(LeaseParts { pool, node }, release_lease_on_drop::<T, S>),
        }
    }

    /// 返回关联的槽位下标（可用于诊断或固定槽位绑定）。
    #[must_use]
    #[inline]
    pub fn slot_index(&self) -> u32 {
        self.guard.node.slot_idx
    }

    /// 同时可变借用连接与随附状态（零开销解引用，不持任何 `RefCell` 守卫）。
    #[inline]
    pub fn connection_and_state(&mut self) -> (&mut Connection<T>, &mut S) {
        let entry = &mut self.guard.node.entry;
        (&mut entry.connection, &mut entry.state)
    }

    /// 可变借用连接。
    #[inline]
    pub fn connection_mut(&mut self) -> &mut Connection<T> {
        &mut self.guard.node.entry.connection
    }

    /// 不可变借用连接。
    #[must_use]
    #[inline]
    pub fn connection(&self) -> &Connection<T> {
        &self.guard.node.entry.connection
    }

    /// 可变借用随附状态。
    #[inline]
    pub fn state_mut(&mut self) -> &mut S {
        &mut self.guard.node.entry.state
    }

    /// 不可变借用随附状态。
    #[must_use]
    #[inline]
    pub fn state(&self) -> &S {
        &self.guard.node.entry.state
    }

    /// 显式按给定洁净度归还租约至连接池。
    #[expect(
        clippy::must_use_candidate,
        reason = "归还租约本身完成回收动作，调用方可按需忽略归还去向摘要"
    )]
    #[inline]
    pub fn release(self, hygiene: SessionHygiene) -> ReleaseOutcome {
        DropGuard::dismiss(self.guard).release(Some(hygiene))
    }
}

impl<T: WireTransport, S> PoolLease<T, S> for Lease<T, S> {
    #[inline]
    fn connection_and_state(&mut self) -> (&mut Connection<T>, &mut S) {
        self.connection_and_state()
    }

    #[inline]
    fn release(self, hygiene: SessionHygiene) {
        self.release(hygiene);
    }
}

#[inline]
fn encode_waiter(idx: usize) -> Option<NonZeroU32> {
    let val = u32::try_from(idx).ok()?.checked_add(1)?;
    NonZeroU32::new(val)
}

#[inline]
fn decode_waiter(handle: NonZeroU32) -> usize {
    usize::try_from(handle.get().saturating_sub(1)).unwrap_or(0)
}

/// 代次直接保存在各等待槽状态中，等待者内联持有自己的唤醒器。
enum WaiterSlot<T: WireTransport, S> {
    Free {
        generation: u32,
        next_free: Option<NonZeroU32>,
    },
    Waiting {
        generation: u32,
        prev: Option<NonZeroU32>,
        next: Option<NonZeroU32>,
        waker: Waker,
    },
    Handed {
        generation: u32,
        node: Box<SlotNode<T, S>>,
    },
}

/// 池共享句柄：将只读元数据与高频只读计数提升至 `RefCell` 之外，免除热路径借用开销。
struct PoolShared<T: WireTransport, S> {
    owner: IoOwner,
    reuse: PoolReuse,
    capacity: usize,
    ready_count: Cell<usize>,
    has_free_waiter: Cell<bool>,
    closed: Cell<bool>,
    inner: RefCell<PoolInner<T, S>>,
}

impl<T: WireTransport, S> fmt::Debug for PoolShared<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("PoolInner");
        s.field("capacity", &self.capacity);
        if let Ok(inner) = self.inner.try_borrow() {
            s.field("ready", &inner.ready_stack.len())
                .field("leased", &inner.leased_count)
                .field("quarantined", &inner.quarantined_stack.len())
                .field("maintenance", &inner.maintenance_count)
                .field("connecting", &inner.connecting_count)
                .field("waiters", &inner.waiting_count)
                .field("closed", &self.closed.get())
                .finish()
        } else {
            s.field("closed", &self.closed.get())
                .field("borrowed", &true)
                .finish_non_exhaustive()
        }
    }
}

struct PoolInner<T: WireTransport, S> {
    // 热路径租借/归还/等待队列字段集中排布在前。
    ready_stack: Vec<Box<SlotNode<T, S>>>,
    leased_count: usize,
    waiter_head: Option<NonZeroU32>,
    waiter_tail: Option<NonZeroU32>,
    waiter_free_head: Option<NonZeroU32>,
    waiting_count: usize,
    handed_count: usize,
    waiter_slots: Box<[WaiterSlot<T, S>]>,
    // 低频维护与预热字段置于后部。
    quarantined_stack: Vec<Box<SlotNode<T, S>>>,
    empty_indices: Vec<u32>,
    maintenance_count: usize,
    connecting_count: usize,
    prewarm_waiters: Vec<Rc<Cell<Option<Waker>>>>,
}

impl<T: WireTransport, S> PoolInner<T, S> {
    #[inline]
    fn occupancy(&self, capacity: usize) -> Occupancy {
        Occupancy {
            capacity,
            ready: self.ready_stack.len(),
            leased: self.leased_count,
            quarantined: self.quarantined_stack.len(),
            maintenance: self.maintenance_count,
            connecting: self.connecting_count,
            waiters: self.waiting_count,
        }
    }

    #[inline]
    fn take_ready(&mut self, ready_count: &Cell<usize>) -> Option<Box<SlotNode<T, S>>> {
        let item = self.ready_stack.pop()?;
        ready_count.set(self.ready_stack.len());
        self.leased_count = self.leased_count.saturating_add(1);
        Some(item)
    }

    /// O(1) 入队一个等待方至侵入式链表尾，满时返回 `None`。
    #[inline]
    fn enqueue_waiter(
        &mut self,
        has_free_waiter: &Cell<bool>,
        pending: &mut Option<Waker>,
    ) -> Option<(NonZeroU32, u32)> {
        let handle = self.waiter_free_head?;
        let idx = decode_waiter(handle);
        let slot = self.waiter_slots.get_mut(idx)?;
        let WaiterSlot::Free {
            generation,
            next_free,
        } = *slot
        else {
            return None;
        };
        let waker = pending.take()?;
        self.waiter_free_head = next_free;
        has_free_waiter.set(next_free.is_some());

        let prev_tail = self.waiter_tail;
        *slot = WaiterSlot::Waiting {
            generation,
            prev: prev_tail,
            next: None,
            waker,
        };
        if let Some(tail_h) = prev_tail {
            if let Some(WaiterSlot::Waiting { next, .. }) =
                self.waiter_slots.get_mut(decode_waiter(tail_h))
            {
                *next = Some(handle);
            }
        } else {
            self.waiter_head = Some(handle);
        }
        self.waiter_tail = Some(handle);
        self.waiting_count = self.waiting_count.saturating_add(1);
        Some((handle, generation))
    }

    /// O(1) 从双向链表中摘除指定 `Waiting` 节点（不释放槽位本身）。
    #[inline]
    fn unlink_waiting(&mut self, prev: Option<NonZeroU32>, next: Option<NonZeroU32>) {
        if let Some(prev_h) = prev {
            if let Some(WaiterSlot::Waiting { next: p_next, .. }) =
                self.waiter_slots.get_mut(decode_waiter(prev_h))
            {
                *p_next = next;
            }
        } else {
            self.waiter_head = next;
        }
        if let Some(next_h) = next {
            if let Some(WaiterSlot::Waiting { prev: n_prev, .. }) =
                self.waiter_slots.get_mut(decode_waiter(next_h))
            {
                *n_prev = prev;
            }
        } else {
            self.waiter_tail = prev;
        }
        self.waiting_count = self.waiting_count.saturating_sub(1);
    }

    /// 返回健康的连接：若存在等待方，O(1) 摘取队首等待方并把 `Box<SlotNode>` 直传交付，返回其 `Waker`。
    #[inline]
    fn return_healthy_node(
        &mut self,
        ready_count: &Cell<usize>,
        node: Box<SlotNode<T, S>>,
    ) -> Option<Waker> {
        if let Some(head_h) = self.waiter_head {
            let w_idx = decode_waiter(head_h);
            if let Some(waiter_slot) = self.waiter_slots.get_mut(w_idx)
                && let WaiterSlot::Waiting { generation, .. } = *waiter_slot
            {
                let body = std::mem::replace(waiter_slot, WaiterSlot::Handed { generation, node });
                if let WaiterSlot::Waiting { next, waker, .. } = body {
                    self.waiter_head = next;
                    if let Some(next_h) = next {
                        if let Some(WaiterSlot::Waiting { prev, .. }) =
                            self.waiter_slots.get_mut(decode_waiter(next_h))
                        {
                            *prev = None;
                        }
                    } else {
                        self.waiter_tail = None;
                    }
                    self.waiting_count = self.waiting_count.saturating_sub(1);
                    self.handed_count = self.handed_count.saturating_add(1);
                    self.leased_count = self.leased_count.saturating_add(1);
                    return Some(waker);
                }
                return None;
            }
        }

        self.ready_stack.push(node);
        ready_count.set(self.ready_stack.len());
        None
    }

    #[inline]
    fn park_quarantined(&mut self, node: Box<SlotNode<T, S>>) {
        self.quarantined_stack.push(node);
    }

    #[inline]
    fn release_empty_slot(&mut self, slot_idx: u32) {
        self.empty_indices.push(slot_idx);
    }

    #[inline]
    fn release_connecting_slot(&mut self, slot_idx: u32) {
        self.connecting_count = self.connecting_count.saturating_sub(1);
        self.empty_indices.push(slot_idx);
    }

    /// 连接可经租约或维护句柄的可变借用被替换。其他 runtime 的连接必须释放槽位，
    /// 不能交给本池的等待者或维护队列。载荷由调用方在结束池借用后析构。
    #[inline]
    fn retire_on_return(&mut self, shared: &PoolShared<T, S>, node: &SlotNode<T, S>) -> bool {
        if shared.closed.get() {
            return true;
        }
        if node.entry.connection.conn_id() == node.installed_conn_id
            || shared.owner.same_owner(node.entry.connection.owner())
        {
            return false;
        }
        self.release_empty_slot(node.slot_idx);
        true
    }

    #[inline]
    fn finish_lease(
        &mut self,
        shared: &PoolShared<T, S>,
        node: Box<SlotNode<T, S>>,
        hygiene: Option<SessionHygiene>,
    ) -> (ReleaseOutcome, Option<Waker>) {
        let may_reuse = match hygiene {
            Some(SessionHygiene::Verified) => true,
            Some(SessionHygiene::Quarantine) => false,
            None => shared.reuse == PoolReuse::IdleOnly,
        };
        if may_reuse && node.entry.connection.reuse_state() == ReuseState::ProtocolIdle {
            let waker = self.return_healthy_node(&shared.ready_count, node);
            (ReleaseOutcome::Returned, waker)
        } else {
            self.park_quarantined(node);
            (ReleaseOutcome::Quarantined, None)
        }
    }
}

/// 绑定于当前 Compio worker 的定容连接池。
pub struct LocalPool<T: WireTransport, S = ()> {
    shared: Rc<PoolShared<T, S>>,
}

impl<T: WireTransport, S> fmt::Debug for LocalPool<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPool")
            .field("inner", &self.shared)
            .finish()
    }
}

impl<T: WireTransport, S> Clone for LocalPool<T, S> {
    fn clone(&self) -> Self {
        Self {
            shared: Rc::clone(&self.shared),
        }
    }
}

impl<T: WireTransport, S: 'static> LocalPool<T, S> {
    /// 构造当前 worker 的连接池，同时为最多 `max_waiters` 个等待租约的任务预留槽位。
    /// 取 0 时仍可租借就绪连接，没有就绪连接时 `acquire().await` 立即返回限额错误。
    pub fn try_new(
        capacity: NonZeroUsize,
        max_waiters: usize,
        reuse: PoolReuse,
    ) -> Result<Self, Error> {
        let cap = capacity.get();
        let cap_u32 =
            u32::try_from(cap).map_err(|_| Error::Limit("LocalPool capacity exceeds u32::MAX"))?;
        if !u32::try_from(max_waiters).is_ok_and(|n| n < u32::MAX) {
            return Err(Error::Limit("LocalPool max_waiters exceeds u32::MAX - 1"));
        }
        let owner = IoOwner::current_bound()?;

        let mut ready_stack = Vec::new();
        ready_stack.try_reserve_exact(cap)?;
        let mut quarantined_stack = Vec::new();
        quarantined_stack.try_reserve_exact(cap)?;
        let mut empty_indices = Vec::new();
        empty_indices.try_reserve_exact(cap)?;
        for idx in (0..cap_u32).rev() {
            empty_indices.push(idx);
        }

        let mut waiter_slots = Vec::new();
        waiter_slots.try_reserve_exact(max_waiters)?;
        for idx in 0..max_waiters {
            let next_free = if idx + 1 < max_waiters {
                encode_waiter(idx + 1)
            } else {
                None
            };
            waiter_slots.push(WaiterSlot::Free {
                generation: 1,
                next_free,
            });
        }
        let waiter_free_head = if max_waiters > 0 {
            encode_waiter(0)
        } else {
            None
        };

        let inner = PoolInner {
            ready_stack,
            leased_count: 0,
            waiter_head: None,
            waiter_tail: None,
            waiter_free_head,
            waiting_count: 0,
            handed_count: 0,
            waiter_slots: waiter_slots.into_boxed_slice(),
            quarantined_stack,
            empty_indices,
            maintenance_count: 0,
            connecting_count: 0,
            prewarm_waiters: Vec::new(),
        };
        Ok(Self {
            shared: Rc::new(PoolShared {
                owner,
                reuse,
                capacity: cap,
                ready_count: Cell::new(0),
                has_free_waiter: Cell::new(max_waiters > 0),
                closed: Cell::new(false),
                inner: RefCell::new(inner),
            }),
        })
    }

    /// 返回池最大槽位容量。
    #[must_use]
    #[inline]
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    /// 返回当前占用统计快照。
    #[must_use]
    #[inline]
    pub fn occupancy(&self) -> Occupancy {
        self.shared.inner.borrow().occupancy(self.shared.capacity)
    }

    /// 返回当前可立即无阻塞租出的空闲热连接数。
    #[must_use]
    #[inline]
    pub fn ready_connections(&self) -> usize {
        self.shared.ready_count.get()
    }

    /// 校验当前调用线程是否归属本连接池绑定的 Compio runtime。
    #[inline]
    pub fn check_owner(&self) -> Result<(), Error> {
        self.shared.owner.check()
    }

    /// 返回连接池是否已关闭。
    #[must_use]
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.shared.closed.get()
    }

    /// 非阻塞热路径租借一条空闲连接（LIFO 复用最近活跃连接）。
    #[inline]
    pub fn try_acquire(&self) -> Result<Option<Lease<T, S>>, Error> {
        self.shared.owner.check()?;
        if self.shared.closed.get() {
            return Err(Error::Broken);
        }
        if self.shared.ready_count.get() == 0 {
            return Ok(None);
        }
        let node = self
            .shared
            .inner
            .borrow_mut()
            .take_ready(&self.shared.ready_count);
        Ok(node.map(|node| Lease::new(Rc::clone(&self.shared), node)))
    }

    /// 租借一条空闲连接。没有空闲连接时按成功登记的顺序排队，连接归还时直接移交给队首。
    /// 就绪租借不克隆唤醒器。首次等待在唤醒器克隆结束后登记，并重新检查关闭、空闲与排队容量。
    #[inline]
    pub fn acquire(&self) -> AcquireFuture<T, S> {
        AcquireFuture {
            pool: Some(Rc::clone(&self.shared)),
            waiter: None,
        }
    }

    /// 将已建立的单条 [`PoolEntry`] 直接安装至池的空槽位中。
    pub fn install(&self, entry: PoolEntry<T, S>) -> Result<InstallOutcome, Error> {
        self.shared.owner.check()?;
        if self.shared.closed.get() {
            return Err(Error::Broken);
        }
        if !self.shared.owner.same_owner(entry.connection.owner()) {
            return Err(Error::WrongRuntime);
        }
        let (outcome, wake) = {
            let mut inner = self.shared.inner.borrow_mut();
            let Some(slot_idx) = inner.empty_indices.pop() else {
                return Err(Error::Limit("LocalPool has no empty slot for install"));
            };
            let installed_conn_id = entry.connection.conn_id();
            let node = Box::new(SlotNode {
                slot_idx,
                installed_conn_id,
                entry,
            });
            if node.entry.connection.reuse_state() == ReuseState::ProtocolIdle {
                let waker = inner.return_healthy_node(&self.shared.ready_count, node);
                (InstallOutcome::Installed, waker)
            } else {
                inner.park_quarantined(node);
                (InstallOutcome::Quarantined, None)
            }
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(outcome)
    }

    /// 在当前 worker 并发预热所有空槽位。关闭池会唤醒等待中的预热并取消未完成的建连，
    /// 返回已安装数量或已发生的首个错误。
    pub async fn prewarm<F, Fut, E>(&self, mut factory: F) -> Result<usize, PrewarmError<E>>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<PoolEntry<T, S>, PrewarmFailure<E>>>,
    {
        struct PrewarmSlot<F> {
            slot_idx: u32,
            settled: bool,
            fut: Option<Pin<Box<F>>>,
        }

        enum PrewarmStorage<F> {
            Inline([PrewarmSlot<F>; 1]),
            Heap(Vec<PrewarmSlot<F>>),
        }

        impl<F> PrewarmStorage<F> {
            #[inline]
            fn as_slice(&self) -> &[PrewarmSlot<F>] {
                match self {
                    Self::Inline(arr) => arr.as_slice(),
                    Self::Heap(vec) => vec.as_slice(),
                }
            }

            #[inline]
            fn as_mut_slice(&mut self) -> &mut [PrewarmSlot<F>] {
                match self {
                    Self::Inline(arr) => arr.as_mut_slice(),
                    Self::Heap(vec) => vec.as_mut_slice(),
                }
            }
        }

        if self.shared.owner.check().is_err() {
            return Err(PrewarmError {
                installed: 0,
                first_error: PrewarmFailure::WrongRuntime,
            });
        }
        if self.shared.closed.get() {
            return Err(PrewarmError {
                installed: 0,
                first_error: PrewarmFailure::Closed,
            });
        }

        let mut installed = 0_usize;
        let mut first_error: Option<PrewarmFailure<E>> = None;
        let mut fallback_remaining = 0_usize;
        let mut first_pass = true;

        loop {
            if !first_pass {
                if fallback_remaining == 0 || first_error.is_some() {
                    break;
                }
                fallback_remaining -= 1;
            }
            first_pass = false;

            let Some(pending_init) = ({
                let mut inner = self.shared.inner.borrow_mut();
                let needed = inner.empty_indices.len();
                if needed == 0 {
                    None
                } else if fallback_remaining > 0 || needed == 1 {
                    inner.empty_indices.pop().map(|idx| {
                        inner.connecting_count = inner.connecting_count.saturating_add(1);
                        PrewarmStorage::Inline([PrewarmSlot {
                            slot_idx: idx,
                            settled: false,
                            fut: None,
                        }])
                    })
                } else {
                    let mut tasks = Vec::new();
                    if tasks.try_reserve_exact(needed).is_ok() {
                        while let Some(idx) = inner.empty_indices.pop() {
                            inner.connecting_count = inner.connecting_count.saturating_add(1);
                            tasks.push(PrewarmSlot {
                                slot_idx: idx,
                                settled: false,
                                fut: None,
                            });
                        }
                        Some(PrewarmStorage::Heap(tasks))
                    } else {
                        inner.empty_indices.pop().map(|idx| {
                            inner.connecting_count = inner.connecting_count.saturating_add(1);
                            fallback_remaining = needed - 1;
                            PrewarmStorage::Inline([PrewarmSlot {
                                slot_idx: idx,
                                settled: false,
                                fut: None,
                            }])
                        })
                    }
                }
            }) else {
                break;
            };

            // 在调用 factory() 前先为已预约槽位挂上单一 DropGuard，确保 factory() 展开或 Future 取消时均完整归还槽位且先释放借用再析构用户 Future。
            let pool_for_drop = Rc::clone(&self.shared);
            let mut pending = DropGuard::new(pending_init, move |entries| {
                {
                    let mut inner = pool_for_drop.inner.borrow_mut();
                    for entry in entries.as_slice() {
                        if !entry.settled {
                            inner.release_connecting_slot(entry.slot_idx);
                        }
                    }
                }
                drop(entries);
            });
            for entry in pending.as_mut_slice() {
                entry.fut = Some(Box::pin(factory()));
            }

            let mut remaining = pending.as_slice().len();
            // 已完成或失败的预约可供另一批预热使用，每一批独立登记关闭通知。
            let notification = Rc::new(Cell::new(None::<Waker>));
            self.shared
                .inner
                .borrow_mut()
                .prewarm_waiters
                .push(Rc::clone(&notification));
            let notification = DropGuard::new(notification, |slot| {
                self.shared
                    .inner
                    .borrow_mut()
                    .prewarm_waiters
                    .retain(|registered| !Rc::ptr_eq(registered, &slot));
            });

            poll_fn(|cx| {
                if self.shared.owner.check().is_err() {
                    first_error.get_or_insert(PrewarmFailure::WrongRuntime);
                    return Poll::Ready(());
                }
                if self.shared.closed.get() {
                    first_error.get_or_insert(PrewarmFailure::Closed);
                    return Poll::Ready(());
                }
                for item in pending.as_mut_slice() {
                    if self.shared.closed.get() {
                        first_error.get_or_insert(PrewarmFailure::Closed);
                        return Poll::Ready(());
                    }
                    let slot_idx = &item.slot_idx;
                    let Some(fut) = item.fut.as_mut() else {
                        continue;
                    };
                    if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                        let completed = item.fut.take();
                        item.settled = true;
                        remaining = remaining.saturating_sub(1);
                        match res {
                            Ok(entry) => {
                                let (wake, rejected_entry) = {
                                    let mut inner = self.shared.inner.borrow_mut();
                                    if self.shared.closed.get() {
                                        inner.release_connecting_slot(*slot_idx);
                                        first_error.get_or_insert(PrewarmFailure::Closed);
                                        (None, Some(entry))
                                    } else if !self
                                        .shared
                                        .owner
                                        .same_owner(entry.connection.owner())
                                    {
                                        inner.release_connecting_slot(*slot_idx);
                                        first_error.get_or_insert(PrewarmFailure::WrongRuntime);
                                        (None, Some(entry))
                                    } else {
                                        inner.connecting_count =
                                            inner.connecting_count.saturating_sub(1);
                                        let installed_conn_id = entry.connection.conn_id();
                                        let node = Box::new(SlotNode {
                                            slot_idx: *slot_idx,
                                            installed_conn_id,
                                            entry,
                                        });
                                        if node.entry.connection.reuse_state()
                                            == ReuseState::ProtocolIdle
                                        {
                                            installed = installed.saturating_add(1);
                                            (
                                                inner.return_healthy_node(
                                                    &self.shared.ready_count,
                                                    node,
                                                ),
                                                None,
                                            )
                                        } else {
                                            inner.park_quarantined(node);
                                            first_error.get_or_insert(PrewarmFailure::Quarantined);
                                            (None, None)
                                        }
                                    }
                                };
                                drop(rejected_entry);
                                if let Some(waker) = wake {
                                    waker.wake();
                                }
                            }
                            Err(err) => {
                                self.shared
                                    .inner
                                    .borrow_mut()
                                    .release_connecting_slot(*slot_idx);
                                first_error.get_or_insert(err);
                            }
                        }
                        // 用户 Future 的析构可能重入或展开，此时预约必须已经结清且池借用已经释放。
                        drop(completed);
                    }
                }
                if remaining == 0 {
                    return Poll::Ready(());
                }
                let previous = notification.take();
                if previous.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    notification.set(previous);
                } else {
                    notification.set(Some(cx.waker().clone()));
                    drop(previous);
                }
                // 建连、唤醒器克隆或析构都可能重入 close；在发布唤醒器后再核对状态。
                if self.shared.closed.get() {
                    first_error.get_or_insert(PrewarmFailure::Closed);
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            drop(notification);
            drop(pending);
        }

        if let Some(err) = first_error {
            Err(PrewarmError {
                installed,
                first_error: err,
            })
        } else {
            Ok(installed)
        }
    }

    /// 从隔离区取出一条待维护连接以进行显式恢复或退役替换。
    pub fn try_acquire_quarantined(&self) -> Result<Option<PendingMaintenance<T, S>>, Error> {
        self.shared.owner.check()?;
        if self.shared.closed.get() {
            return Err(Error::Broken);
        }
        let mut inner = self.shared.inner.borrow_mut();
        let Some(node) = inner.quarantined_stack.pop() else {
            return Ok(None);
        };
        inner.maintenance_count = inner.maintenance_count.saturating_add(1);
        Ok(Some(PendingMaintenance::new(Rc::clone(&self.shared), node)))
    }

    /// 关闭池：拒绝新租借，唤醒等待租借及预热的任务，并优雅关闭池中全部空闲与隔离连接。
    pub async fn close(&self) -> Result<(), Error> {
        self.shared.owner.check()?;
        let (nodes, had_waiters, prewarm_waiters) = {
            let mut inner = self.shared.inner.borrow_mut();
            let extra_nodes = inner
                .quarantined_stack
                .len()
                .saturating_add(inner.handed_count);
            // 先完成全部可失败预留再修改 closed 状态，确保 OOM 时池状态完整不被半关闭破坏；
            // 直接复用 ready_stack（已按满容量预留）容纳所有连接节点，零额外堆分配。
            inner.ready_stack.try_reserve(extra_nodes)?;

            self.shared.closed.set(true);
            self.shared.ready_count.set(0);
            let mut nodes = std::mem::take(&mut inner.ready_stack);
            nodes.append(&mut inner.quarantined_stack);

            if inner.handed_count > 0 {
                let mut remaining_handed = inner.handed_count;
                let waiter_len = inner.waiter_slots.len();
                for idx in 0..waiter_len {
                    let next_free = inner.waiter_free_head;
                    if let Some(slot) = inner.waiter_slots.get_mut(idx)
                        && let WaiterSlot::Handed { generation, .. } = *slot
                    {
                        let next_gen = generation.wrapping_add(1).max(1);
                        let body = std::mem::replace(
                            slot,
                            WaiterSlot::Free {
                                generation: next_gen,
                                next_free,
                            },
                        );
                        inner.waiter_free_head = encode_waiter(idx);
                        self.shared.has_free_waiter.set(true);
                        if let WaiterSlot::Handed { node, .. } = body {
                            inner.leased_count = inner.leased_count.saturating_sub(1);
                            nodes.push(node);
                        }
                        remaining_handed = remaining_handed.saturating_sub(1);
                        if remaining_handed == 0 {
                            break;
                        }
                    }
                }
                inner.handed_count = 0;
            }

            let had_waiters = inner.waiting_count > 0;
            (
                nodes,
                had_waiters,
                std::mem::take(&mut inner.prewarm_waiters),
            )
        };

        for slot in prewarm_waiters {
            if let Some(waker) = slot.take() {
                waker.wake();
            }
        }
        if had_waiters {
            loop {
                let wake = {
                    let mut inner = self.shared.inner.borrow_mut();
                    let Some(head_h) = inner.waiter_head else {
                        break;
                    };
                    let idx = decode_waiter(head_h);
                    let next_free = inner.waiter_free_head;
                    if let Some(slot) = inner.waiter_slots.get_mut(idx)
                        && let WaiterSlot::Waiting { generation, .. } = *slot
                    {
                        let next_gen = generation.wrapping_add(1).max(1);
                        let body = std::mem::replace(
                            slot,
                            WaiterSlot::Free {
                                generation: next_gen,
                                next_free,
                            },
                        );
                        inner.waiter_free_head = Some(head_h);
                        self.shared.has_free_waiter.set(true);
                        if let WaiterSlot::Waiting {
                            prev, next, waker, ..
                        } = body
                        {
                            inner.unlink_waiting(prev, next);
                            Some(waker)
                        } else {
                            None
                        }
                    } else {
                        inner.waiter_head = None;
                        inner.waiter_tail = None;
                        inner.waiting_count = 0;
                        break;
                    }
                };
                if let Some(waker) = wake {
                    waker.wake();
                }
            }
        }
        let mut first_err = None;
        for node in nodes {
            if let Err(err) = node.entry.connection.close().await
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

impl<T: WireTransport, S: 'static> LocalPoolBackend<T, S> for LocalPool<T, S> {
    type Lease = Lease<T, S>;

    #[inline]
    fn capacity(&self) -> usize {
        self.capacity()
    }

    #[inline]
    fn try_acquire(&self) -> Result<Option<Lease<T, S>>, Error> {
        self.try_acquire()
    }

    #[inline]
    fn acquire(&self) -> impl Future<Output = Result<Self::Lease, Error>> {
        self.acquire()
    }

    #[inline]
    fn ready_connections(&self) -> usize {
        self.ready_connections()
    }

    #[inline]
    fn check_owner(&self) -> Result<(), Error> {
        self.check_owner()
    }
}

/// [`LocalPool::acquire`] 返回的 O(1) 有界可取消租借 Future（就绪时把池句柄移交给租约）。
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct AcquireFuture<T: WireTransport, S = ()> {
    pool: Option<Rc<PoolShared<T, S>>>,
    waiter: Option<(NonZeroU32, u32)>,
}

impl<T: WireTransport, S> fmt::Debug for AcquireFuture<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcquireFuture")
            .field("waiting", &self.waiter.is_some())
            .finish_non_exhaustive()
    }
}

impl<T: WireTransport, S> Future for AcquireFuture<T, S> {
    type Output = Result<Lease<T, S>, Error>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().poll_with_waker(cx.waker(), Waker::clone)
    }
}

impl<T: WireTransport, S> AcquireFuture<T, S> {
    #[inline(always)]
    fn poll_with_waker(
        &mut self,
        requested: &Waker,
        mut clone_waker: impl FnMut(&Waker) -> Waker,
    ) -> Poll<Result<Lease<T, S>, Error>> {
        let Some(pool_shared) = self.pool.as_ref() else {
            return Poll::Ready(Err(Error::Broken));
        };
        if let Err(err) = pool_shared.owner.check() {
            let (wake, deferred) = if let Some((handle, generation)) = self.waiter.take() {
                let mut inner = pool_shared.inner.borrow_mut();
                cancel_waiter_slot(
                    &mut inner,
                    &pool_shared.ready_count,
                    &pool_shared.has_free_waiter,
                    handle,
                    generation,
                )
            } else {
                (None, None)
            };
            self.pool = None;
            drop(deferred);
            if let Some(waker) = wake {
                waker.wake();
            }
            return Poll::Ready(Err(err));
        }
        let Some((w_handle, w_gen)) = self.waiter else {
            if pool_shared.closed.get() {
                self.pool = None;
                return Poll::Ready(Err(Error::Broken));
            }
            // 非竞争热路径：池内已有热连接，直接弹出并移交 Rc，不触碰唤醒器槽位。
            if pool_shared.ready_count.get() > 0 {
                let node = pool_shared
                    .inner
                    .borrow_mut()
                    .take_ready(&pool_shared.ready_count);
                if let Some(node) = node {
                    if let Some(pool) = self.pool.take() {
                        return Poll::Ready(Ok(Lease::new(pool, node)));
                    }
                    return Poll::Ready(Err(Error::Broken));
                }
            }
            // 外部克隆回调可归还连接、关闭池或先登记其他等待者；先凭 Cell 镜像免 RefCell 借用快判队满，重新借用后再决定是否入队。
            if !pool_shared.has_free_waiter.get() {
                self.pool = None;
                return Poll::Ready(Err(Error::Limit("LocalPool acquire waiter queue is full")));
            }
            let mut pending = Some(clone_waker(requested));
            if pool_shared.closed.get() {
                self.pool = None;
                drop(pending);
                return Poll::Ready(Err(Error::Broken));
            }
            let mut inner = pool_shared.inner.borrow_mut();
            if let Some(node) = inner.take_ready(&pool_shared.ready_count) {
                drop(inner);
                if let Some(pool) = self.pool.take() {
                    let lease = Lease::new(pool, node);
                    // 回调可能在析构未登记的唤醒器时展开，此时连接仍由租约负责归还。
                    drop(pending);
                    return Poll::Ready(Ok(lease));
                }
                return Poll::Ready(Err(Error::Broken));
            }

            let Some(handle) = inner.enqueue_waiter(&pool_shared.has_free_waiter, &mut pending)
            else {
                drop(inner);
                self.pool = None;
                drop(pending);
                return Poll::Ready(Err(Error::Limit("LocalPool acquire waiter queue is full")));
            };
            drop(inner);
            self.waiter = Some(handle);
            return Poll::Pending;
        };

        let pos = decode_waiter(w_handle);
        let mut pending = None;
        let mut inner = pool_shared.inner.borrow_mut();
        loop {
            let is_closed = pool_shared.closed.get();
            enum WaitPoll<T: WireTransport, S> {
                Handed(Box<SlotNode<T, S>>),
                StillWaiting,
                CloneWaker,
                Gone,
            }
            let next_free_head = inner.waiter_free_head;
            let action = match inner.waiter_slots.get_mut(pos) {
                Some(slot) => match slot {
                    WaiterSlot::Handed { generation, .. } if *generation == w_gen => {
                        let next_gen = w_gen.wrapping_add(1).max(1);
                        let body = std::mem::replace(
                            slot,
                            WaiterSlot::Free {
                                generation: next_gen,
                                next_free: next_free_head,
                            },
                        );
                        match body {
                            WaiterSlot::Handed { node, .. } => WaitPoll::Handed(node),
                            _ => WaitPoll::Gone,
                        }
                    }
                    WaiterSlot::Waiting {
                        generation, waker, ..
                    } if *generation == w_gen && !is_closed => {
                        if waker.will_wake(requested) {
                            WaitPoll::StillWaiting
                        } else if let Some(new) = pending.take() {
                            pending = Some(std::mem::replace(waker, new));
                            WaitPoll::StillWaiting
                        } else {
                            WaitPoll::CloneWaker
                        }
                    }
                    _ => WaitPoll::Gone,
                },
                None => WaitPoll::Gone,
            };
            match action {
                WaitPoll::Handed(node) => {
                    inner.waiter_free_head = Some(w_handle);
                    pool_shared.has_free_waiter.set(true);
                    inner.handed_count = inner.handed_count.saturating_sub(1);
                    drop(inner);
                    self.waiter = None;
                    if let Some(pool) = self.pool.take() {
                        let lease = Lease::new(pool, node);
                        drop(pending);
                        return Poll::Ready(Ok(lease));
                    }
                    return Poll::Ready(Err(Error::Broken));
                }
                WaitPoll::StillWaiting => {
                    drop(inner);
                    drop(pending);
                    return Poll::Pending;
                }
                WaitPoll::CloneWaker => {
                    drop(inner);
                    pending = Some(clone_waker(requested));
                    inner = pool_shared.inner.borrow_mut();
                    continue;
                }
                WaitPoll::Gone => {
                    drop(inner);
                    self.waiter = None;
                    self.pool = None;
                    return Poll::Ready(Err(Error::Broken));
                }
            }
        }
    }
}

fn cancel_waiter_slot<T: WireTransport, S>(
    inner: &mut PoolInner<T, S>,
    ready_count: &Cell<usize>,
    has_free_waiter: &Cell<bool>,
    w_handle: NonZeroU32,
    w_gen: u32,
) -> (Option<Waker>, Option<Waker>) {
    let pos = decode_waiter(w_handle);
    let next_free_head = inner.waiter_free_head;
    let Some(slot) = inner.waiter_slots.get_mut(pos) else {
        return (None, None);
    };
    let matched = match *slot {
        WaiterSlot::Waiting { generation, .. } | WaiterSlot::Handed { generation, .. } => {
            generation == w_gen
        }
        WaiterSlot::Free { .. } => false,
    };
    if !matched {
        return (None, None);
    }
    let next_gen = w_gen.wrapping_add(1).max(1);
    let body = std::mem::replace(
        slot,
        WaiterSlot::Free {
            generation: next_gen,
            next_free: next_free_head,
        },
    );
    inner.waiter_free_head = Some(w_handle);
    has_free_waiter.set(true);
    match body {
        WaiterSlot::Waiting {
            prev, next, waker, ..
        } => {
            inner.unlink_waiting(prev, next);
            (None, Some(waker))
        }
        WaiterSlot::Handed { node, .. } => {
            // 连接已转交但调用方被取消或跨 runtime 误用：立刻退还给空闲栈或直传下一等待方，绝不泄漏！
            inner.handed_count = inner.handed_count.saturating_sub(1);
            inner.leased_count = inner.leased_count.saturating_sub(1);
            (inner.return_healthy_node(ready_count, node), None)
        }
        WaiterSlot::Free { .. } => (None, None),
    }
}

impl<T: WireTransport, S> Drop for AcquireFuture<T, S> {
    #[inline]
    fn drop(&mut self) {
        let Some((w_handle, w_gen)) = self.waiter else {
            return;
        };
        let Some(pool) = self.pool.as_ref() else {
            return;
        };
        let (wake, deferred_waker) = {
            let mut inner = pool.inner.borrow_mut();
            cancel_waiter_slot(
                &mut inner,
                &pool.ready_count,
                &pool.has_free_waiter,
                w_handle,
                w_gen,
            )
        };
        drop(deferred_waker);
        if let Some(w) = wake {
            w.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TcpTransport;

    #[test]
    fn waiter_slot_and_pool_handles_layout_contracts() {
        assert!(size_of::<WaiterSlot<TcpTransport, ()>>() <= 32);
        assert_eq!(
            size_of::<AcquireFuture<TcpTransport, ()>>(),
            size_of::<usize>() + 2 * size_of::<u32>()
        );
        assert_eq!(size_of::<Lease<TcpTransport, ()>>(), 3 * size_of::<usize>());
    }

    #[derive(Default)]
    struct CountWakes(std::sync::atomic::AtomicUsize);

    use std::{
        sync::{Arc, atomic::Ordering},
        task::Wake,
    };

    impl Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn reentrant_register_preserves_admission_order_and_closure() {
        let result = compio::runtime::Runtime::new()
            .map_err(Error::from)
            .and_then(|runtime| {
                runtime.enter(|| {
                    let pool = LocalPool::<TcpTransport>::try_new(
                        NonZeroUsize::MIN,
                        2,
                        PoolReuse::IdleOnly,
                    )?;
                    let wakes = Arc::new(CountWakes::default());
                    let waker = Waker::from(Arc::clone(&wakes));
                    let mut cx = Context::from_waker(&waker);
                    let mut first = pool.acquire();
                    let mut second = pool.acquire();

                    let pending = second.poll_with_waker(&waker, |_| {
                        assert!(Pin::new(&mut first).poll(&mut cx).is_pending());
                        waker.clone()
                    });
                    assert!(pending.is_pending());
                    {
                        let inner = pool.shared.inner.borrow();
                        assert_eq!(inner.waiter_head, first.waiter.map(|(handle, _)| handle));
                        assert_eq!(inner.waiter_tail, second.waiter.map(|(handle, _)| handle));
                        assert_eq!(inner.waiting_count, 2);
                    }
                    drop(second);
                    let mut third = pool.acquire();
                    let mut fourth = pool.acquire();
                    let full = fourth.poll_with_waker(&waker, |_| {
                        assert!(Pin::new(&mut third).poll(&mut cx).is_pending());
                        waker.clone()
                    });
                    assert!(matches!(full, Poll::Ready(Err(Error::Limit(_)))));
                    assert_eq!(pool.occupancy().waiters, 2);
                    drop(third);
                    let closing = first.poll_with_waker(Waker::noop(), |_| {
                        let mut close = std::pin::pin!(pool.close());
                        assert!(matches!(close.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
                        Waker::noop().clone()
                    });
                    assert!(matches!(closing, Poll::Ready(Err(Error::Broken))));
                    assert_eq!(pool.occupancy().waiters, 0);

                    let fresh = LocalPool::<TcpTransport>::try_new(
                        NonZeroUsize::MIN,
                        1,
                        PoolReuse::IdleOnly,
                    )?;
                    let closed = fresh.acquire().poll_with_waker(&waker, |_| {
                        let mut close = std::pin::pin!(fresh.close());
                        assert!(matches!(close.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
                        waker.clone()
                    });
                    assert!(matches!(closed, Poll::Ready(Err(Error::Broken))));
                    assert_eq!(fresh.occupancy().waiters, 0);
                    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
                    Ok(())
                })
            });
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn reentrant_clone_claims_returned_or_handed_connection() {
        use super::super::test_peer::{
            MockPeer, complete_pg19_startup, read_frontend_msg, run_local,
        };
        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let result = run_local(async {
            let pool = LocalPool::try_new(NonZeroUsize::MIN, 2, PoolReuse::IdleOnly)?;
            let conn = Connection::connect_tcp(peer.config()).await?;
            pool.install(PoolEntry::new(conn, ()))?;

            let mut held = Some(pool.acquire().await?);
            let mut first = pool.acquire();
            let acquired = first.poll_with_waker(Waker::noop(), |_| {
                drop(held.take());
                Waker::noop().clone()
            });
            let Poll::Ready(acquired) = acquired else {
                return Err(Error::Broken);
            };
            let mut held = Some(acquired?);
            assert_eq!(pool.occupancy().waiters, 0);

            let mut first = pool.acquire();
            let mut next = pool.acquire();
            let wakes = Arc::new(CountWakes::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&waker);
            assert!(Pin::new(&mut first).poll(&mut cx).is_pending());
            let handed = first.poll_with_waker(Waker::noop(), |_| {
                assert!(Pin::new(&mut next).poll(&mut cx).is_pending());
                drop(held.take());
                assert_eq!(pool.occupancy().waiters, 1);
                assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
                Waker::noop().clone()
            });
            let Poll::Ready(handed) = handed else {
                return Err(Error::Broken);
            };
            let handed = handed?;
            assert!(Pin::new(&mut next).poll(&mut cx).is_pending());
            drop(handed);
            assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
            drop(next.await?);
            assert_eq!(pool.occupancy().ready, 1);
            pool.close().await
        });
        assert!(result.is_ok(), "{result:?}");
        peer.join();
    }

    #[test]
    fn replacing_waiter_publishes_the_new_waker_before_dropping_the_old_one() {
        use super::super::test_peer::{
            MockPeer, complete_pg19_startup, read_frontend_msg, run_local,
        };

        thread_local! {
            static ON_LAST_DROP: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        }
        struct ObserveDrop(Arc<CountWakes>);
        impl Wake for ObserveDrop {
            fn wake(self: Arc<Self>) {
                self.0.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        impl Drop for ObserveDrop {
            fn drop(&mut self) {
                if let Some(callback) = ON_LAST_DROP.with_borrow_mut(Option::take) {
                    callback();
                }
            }
        }

        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let result = run_local(async {
            let pool = LocalPool::try_new(NonZeroUsize::MIN, 1, PoolReuse::IdleOnly)?;
            let conn = Connection::connect_tcp(peer.config()).await?;
            pool.install(PoolEntry::new(conn, ()))?;
            let held = pool.acquire().await?;
            let mut waiting = pool.acquire();
            let previous = Arc::new(CountWakes::default());
            let next = Arc::new(CountWakes::default());
            {
                let old = Waker::from(Arc::new(ObserveDrop(Arc::clone(&previous))));
                assert!(
                    Pin::new(&mut waiting)
                        .poll(&mut Context::from_waker(&old))
                        .is_pending()
                );
            }
            ON_LAST_DROP.with_borrow_mut(|slot| *slot = Some(Box::new(move || drop(held))));
            let new = Waker::from(Arc::clone(&next));
            assert!(
                Pin::new(&mut waiting)
                    .poll(&mut Context::from_waker(&new))
                    .is_pending()
            );
            assert_eq!(previous.0.load(Ordering::Relaxed), 0);
            assert_eq!(next.0.load(Ordering::Relaxed), 1);
            assert_eq!(pool.occupancy().waiters, 0);
            drop(waiting.await?);

            // 外部克隆期间连接已经移交。若临时唤醒器在析构时展开，形成的租约仍负责归还。
            #[cfg(panic = "unwind")]
            for already_queued in [false, true] {
                let mut held = Some(pool.acquire().await?);
                let mut waiting = pool.acquire();
                if already_queued {
                    assert!(
                        Pin::new(&mut waiting)
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                }
                ON_LAST_DROP.with_borrow_mut(|slot| {
                    *slot = Some(Box::new(|| std::panic::resume_unwind(Box::new(()))));
                });
                let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    waiting.poll_with_waker(&new, |_| {
                        drop(held.take());
                        Waker::from(Arc::new(ObserveDrop(Arc::clone(&next))))
                    })
                }));
                assert!(unwind.is_err());
                assert_eq!(pool.occupancy().leased, 0);
                assert_eq!(pool.occupancy().ready, 1);
            }
            pool.close().await
        });
        assert!(result.is_ok(), "{result:?}");
        peer.join();
    }

    #[test]
    fn cancelling_a_handed_lease_wakes_the_next_waiter_with_updated_occupancy() {
        use super::super::test_peer::{
            MockPeer, complete_pg19_startup, read_frontend_msg, run_local,
        };
        thread_local! {
            static ON_HANDOFF: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        }
        struct HandoffObserver;
        impl Wake for HandoffObserver {
            fn wake(self: Arc<Self>) {
                if let Some(observe) = ON_HANDOFF.with_borrow_mut(Option::take) {
                    observe();
                }
            }
        }

        let peer = MockPeer::start(|socket| {
            complete_pg19_startup(socket)?;
            assert_eq!(read_frontend_msg(socket)?.0, b'X');
            Ok(())
        });
        let result = run_local(async {
            let pool = LocalPool::try_new(NonZeroUsize::MIN, 2, PoolReuse::IdleOnly)?;
            pool.install(PoolEntry::new(
                Connection::connect_tcp(peer.config()).await?,
                (),
            ))?;
            let held = pool.acquire().await?;
            let mut first = pool.acquire();
            let mut next = pool.acquire();
            assert!(
                Pin::new(&mut first)
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            let waker = Waker::from(Arc::new(HandoffObserver));
            assert!(
                Pin::new(&mut next)
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(held);
            let observed = pool.clone();
            ON_HANDOFF.with_borrow_mut(|slot| {
                *slot = Some(Box::new(move || {
                    let state = observed.occupancy();
                    assert_eq!((state.ready, state.leased, state.waiters), (0, 1, 0));
                }));
            });
            drop(first);
            assert!(ON_HANDOFF.with_borrow(|slot| slot.is_none()));
            drop(next.await?);
            assert_eq!(pool.occupancy().ready, 1);
            pool.close().await
        });
        assert!(result.is_ok(), "{result:?}");
        peer.join();
    }

    #[test]
    fn unchanged_waker_and_full_queue_need_no_clone() {
        let result = compio::runtime::Runtime::new()
            .map_err(Error::from)
            .and_then(|runtime| {
                runtime.enter(|| {
                    let pool = LocalPool::<TcpTransport>::try_new(
                        NonZeroUsize::MIN,
                        1,
                        PoolReuse::IdleOnly,
                    )?;
                    let clones = Cell::new(0usize);
                    let clone = |waker: &Waker| {
                        clones.set(clones.get() + 1);
                        waker.clone()
                    };
                    // 使用同一个 runtime 任务唤醒器。独立的 noop 构造点可能使用不同的虚表地址。
                    let waker = runtime.waker();
                    let no_wait = LocalPool::<TcpTransport>::try_new(
                        NonZeroUsize::MIN,
                        0,
                        PoolReuse::IdleOnly,
                    )?;
                    assert!(matches!(
                        no_wait.acquire().poll_with_waker(&waker, clone),
                        Poll::Ready(Err(Error::Limit(_)))
                    ));
                    assert!(no_wait.try_acquire()?.is_none());
                    assert_eq!((clones.get(), no_wait.occupancy().waiters), (0, 0));

                    let mut first = pool.acquire();
                    assert!(first.poll_with_waker(&waker, clone).is_pending());
                    assert!(first.poll_with_waker(&waker, clone).is_pending());
                    let mut full = pool.acquire();
                    assert!(matches!(
                        full.poll_with_waker(&waker, clone),
                        Poll::Ready(Err(Error::Limit(_)))
                    ));
                    assert_eq!(clones.get(), 1);
                    assert_eq!(pool.occupancy().waiters, 1);
                    drop(first);
                    let mut next = pool.acquire();
                    assert!(next.poll_with_waker(&waker, clone).is_pending());
                    assert_eq!(clones.get(), 2);
                    Ok::<(), Error>(())
                })
            });
        assert!(result.is_ok(), "{result:?}");
    }
}
