# 服务层组件指南

启用 `service` 特性（默认启用）后，`compio_postgres::service` 提供三套面向单线程 Compio worker 的开箱即用组件。
每套组件均遵循严格的有界资源控制与零跨线程同步设计，并暴露清晰契约以便使用方按需替换（完整可运行示例见 [examples/service.rs](../examples/service.rs)）。

## 选型边界

在 `compio` 的 share-nothing（每核单线程 runtime）模型下，
在每个 worker 的 runtime 内构造连接池与派发器，并在同一 runtime 上驱动请求。

| 组件 | 适用场景 | 并发模型 | 延迟与吞吐特征 |
| --- | --- | --- | --- |
| `LocalPool<T, S>` | 短事务、交互式多步查询、需要独占连接或事务句柄 | 异步任务租借/归还热连接 | 零排队时 O(1) 获取空闲槽位，支持原生 `acquire().await` |
| `BatchDispatcher<T, S, P, O>` | 高并发独立异步任务（如 HTTP/RPC handler）共享少量连接 | 各任务同步尝试入队，已接纳的请求异步等待答复 | 入队、出队和任意排队项取消均为 O(1)，已独立确认的结果可逐项交付 |
| `BatchRing<Req, Resp, E>` | 自研事件循环、网关或状态机批处理 | 同步提交与收割，连接 I/O 由异步驱动推进 | 预热后的单项压入与收割无需堆分配，每个请求无需独立的 `Future` 或 `Waker` |

对需要确认提交的写入，使用 `BatchRing` 完成回调或 `BatchDeliverer::deliver` 时应遵循[流水线事务边界](guide.md#双环流水线执行)。
共享 Sync 的执行器须保留成员结果，待整组结果确定后再向调用方确认提交；显式事务还需等待 COMMIT。

## 本地热连接池：`LocalPool`

构造时通过 `LocalPool::try_new(capacity, max_waiters, reuse)` 分别指定连接数和等待者数。
等待槽一次性按 `max_waiters` 预留；达到等待上限时，`acquire().await` 立即返回 `Error::Limit`。

当 `max_waiters` 取 `0` 时只租借当前就绪的连接。`try_acquire()` 始终直接查询空闲连接，无连接时返回 `Ok(None)`。

池按后进先出顺序复用空闲连接。租约独占连接与随附状态，可跨 `.await` 执行多步操作。

### 核心操作

- **并发预热**：
  - 调用 `pool.prewarm(factory).await` 并发填满所有空槽位并初始化随附状态（如预备常用 SQL 语句）；取消预热会释放未完成的预约。
  - 预热中途关闭池会唤醒预热任务并记录 `PrewarmFailure::Closed`；
    若工厂返回的连接已非 `ReuseState::ProtocolIdle`，池会隔离该连接并记录 `PrewarmFailure::Quarantined`，出错时返回已安装数量与最早发生的错误。
- **获取租约与状态观测**：
  - `pool.try_acquire()`：非阻塞热路径，有空闲连接立即返回 `Ok(Some(Lease))`；
    `pool.ready_connections()`、`pool.is_closed()` 与 `pool.check_owner()` 提供同步状态与归属观测。
  - `pool.acquire()` 在首次轮询时尝试租借。没有空闲连接时按 FIFO 排队。
    丢弃等待中的 Future 会摘除该项；若连接已移交但尚未取走，则转交下一位等待者或归还池。
- **状态绑定**：
  每个 `PoolEntry<T, S>` 允许随连接绑定专属状态 `S`（例如已预备语句集合），
  通过 `lease.connection_and_state()` 同时借用连接与语句，免去查询期的语句表查找。
- **健康隔离与维护替换**：
  - **归还策略**：`PoolReuse::VerifyOnRelease` 仅在调用方核验会话并显式 `release(SessionHygiene::Verified)` 后复用连接，
    直接丢弃或取消租约将转入隔离队列；`PoolReuse::IdleOnly` 允许丢弃租约时自动复用协议空闲连接。
    两者均检查协议空闲态与所属 runtime，并遵从显式 `SessionHygiene::Quarantine`。
  - **异属连接与池关闭**：通过租约或维护句柄换入异属 runtime 连接时，归还释放槽位并由显式归还返回 `ReleaseOutcome::Retired`；
    关闭池时结束排队并关闭在池连接，已租出连接归还时释放并返回 `ReleaseOutcome::Retired`。
  - **维护与替换**：通过 `try_acquire_quarantined()` 取出隔离连接
    （槽位计入 `Occupancy::maintenance`，可通过 `entry()` / `entry_mut()` 访问底层 `PoolEntry`，丢弃句柄则退回 `quarantined`），
    可修复后 `return_repaired()` 归还，或 `retire_for_replacement().await` 关闭旧连接（槽位转为 `Occupancy::connecting`）
    再以 `Replacement::install()` 补入新连接。
- **自定义替换契约**：
  实现 `LocalPoolBackend`（须显式实现 `check_owner`、`capacity`、`ready_connections`、`try_acquire` 与 `acquire`）可提供自有连接池与等待策略。
  派发器在构造时校验归属 runtime，通过 `capacity` 和 `ready_connections` 分配工作，通过 `try_acquire` 或可取消的 `acquire` 取得独占租约。
  租约实现 `PoolLease`，提供连接与随附状态，并负责正常归还和析构时的槽位回收。

## 批式流水线派发器：`BatchDispatcher`

当单个 worker 上的并发请求远大于可用数据库连接数时，
`BatchDispatcher` 汇集多个异步请求并向业务操作提供连接租约。业务操作可调用 `pipeline_window` 成批提交请求，摊薄每项请求的网络往返与系统调用开销。

### 核心操作

- **侵入式双向链表 Slab FIFO**：
  等待队列直接嵌入定长回复槽数组中，单项入队、摘取以及调用方超时丢弃请求时的中段取消均为 O(1)，
  避免队列旋转搬移。
- **多连接分担、持续拉取与逐项交付**：
  - `BatchOperation::execute_batch` 接收不可变共享引用 `&BatchDeliverer`，内部维护在途槽映射：
    `pipeline_window` 的请求源回调可通过 `deliverer.try_pull()` 持续拉取新积压请求，
    并在相应同步边界确定结果后调用 `deliverer.deliver(batch_index, outcome)`
    （首次交付返回 `true`，未拉取下标或重复交付返回 `false`）。
  - 操作通过 `fail_remaining` 给出的错误会被保留；已拉取却未作答的请求在操作结束、取消或展开后返回 `DispatchError::MissingReply`。
  - 多个并发 worker 按全局在途项与待处理队列的公平分片比例启动并持续补位，
    避免单 worker 一次性抽干队列导致其他空闲连接饥饿，同时常驻 worker 复用内部请求与标记缓冲。
- **严格背压与重入安全**：
  - `submit(request).await` 直接借用当前派发器句柄并在首轮轮询中单次合并入队与 `Waker` 登记
    （零 `Rc` 引用计数克隆，且所有 `Waker` 克隆与析构均在内部可变借用作用域外执行），
    适合当前协程就地等待答复；接纳阶段被拒时返回 `SubmitError::Rejected(Rejected { reason, item })`，
    排队或执行阶段出错返回 `SubmitError::Dispatch(DispatchError)`。
  - `try_submit(request)` 同步检查接纳条件并返回拥有型 `ReplyFuture`（适合先批量入队再延后等待）；
    队列条数、字节（`QueueLimits::new` / `DispatchLimits::validate`）或回复槽到达上限、派发器已关闭或 runtime 不符时，
    返回 `Rejected { reason, item }` 并原样退回请求，运行期可通过 `dispatcher.occupancy()` 与 `dispatcher.is_closed()` 观测占用与关闭状态。
  - 成功入队时按需唤醒或启动 worker，已就绪的 `SubmitFuture` 或 `ReplyFuture` 若被再次轮询均稳定返回 `DispatchError::MissingReply`；
    丢弃句柄会按 O(1) 撤回排队请求，已经交给业务操作的请求可以继续执行。
- **连接固定、runtime 校验与关闭**：
  - 本地池与派发器只能在创建它们的线程上使用。即使在同一线程内，
    `BatchDispatcher::try_new` 和 `BatchDispatcher::close` 也会核对当前 runtime，归属不符时返回 `Error::WrongRuntime`。
  - worker 数同时受 `max_workers`、池容量及回复槽数限制；单 worker 在途表按批深度和回复槽数中的较小值向上取整到 2 的幂分配。
  - 活跃 worker 仅在业务报告 `Verified` 且协议空闲时保留租约处理下一批；业务操作被取消或展开时自动以 `Quarantine` 归还租约。
  - 所有 worker 均已退出时，尚未交给业务操作的请求返回 `DispatchError::WorkerUnavailable`；
    显式关闭或释放最后一个派发器句柄时，排队中请求返回 `DispatchError::Closed`，等待连接的 worker 会撤回租借。

## 同步双环队列：`BatchRing`

对于已经拥有外层事件循环（如代理网关、批量写入器、实时风控引擎）的场景，
为每条数据库子请求构造独立的 Rust `Future` 和 `Waker` 会引入不必要的内存与调度开销。

`BatchRing<Req, Resp, E>` 在构造时通过 `BatchRing::try_new`（限额可经 `BatchRingLimits::validate` 预检，
并经 `sq_capacity()`、`cq_capacity()` 与 `max_batch_size()` 读取）一次性分配定长切片（`Box<[T]>`）作为提交环（SQ）与完成环（CQ）存储，
单项提交和收割的时间复杂度均为 O(1)，运行期严禁扩容或重分配。这些操作同步完成，每个请求无需单独的 `Future` 或 `Waker`。
连接 I/O 由调用方等待 `drive_once` 或 `drive_streaming` 推进。

### 核心操作

- **同步压入 SQ**：
  - 用 `try_push(user_data, req)` 提交单项，或用 `push_batch(&mut iter)` 批量提交（遇到背压即停止，下次可用同一迭代器继续提交）。
  - 配置的 SQ/CQ 容量即各自可接纳的条目上限（支持非二次幂）；若 `cq_capacity < sq_capacity` 或 `max_batch_size > sq_capacity`，构造时返回 `Error::InvalidInput`。
- **有界背压不变量**：
  每个已接纳的请求占用一个完成名额，收割后释放。
  当 SQ 满时返回 `RejectReason::QueueFull`，当 CQ 预留空间不足时返回 `RejectReason::CompletionBackpressure`，原样退回请求载荷。
- **单批或连续流式流水线驱动**：
  - `ring.drive_once(conn, &mut state, &mut op).await` 在检查连接就绪后，通过 `SqBatch` 零拷贝原地借用 SQ 中至多 `ring.max_batch_size()` 条请求
    （连接检查失败时请求留在 SQ 内；跨越物理环尾的批次通过 `request`、`request_mut`、`get`、`get_mut`、`iter`、`iter_mut` 原位跨段访问，无需暂存缓冲拼合或搬移）。
    业务操作可选择流水线，并须通过 `BatchRingCompleter::complete` 为每个摘取的请求写回一次结果；操作失败、遗漏结果或驱动被取消时，本批已出队，调用方可收割已写回的结果。
  - `ring.drive_streaming(conn, &mut state, options, encode, on_row, on_done, on_cq).await`
    （纯流式场景可用 `BatchRingLimits::streaming(sq_capacity, cq_capacity)` 构造）：
    由 `options.max_inflight` 与 CQ 剩余额度决定在途上限，在单次 `Executor::pipeline_window` 内直接原位读取 SQ 并编码请求，全程零动态分配。
    每完成一条即刻在 `on_cq` 中收割结果并通过 `BatchRingSubmitter::try_push` 或 `push_batch`（可配合 `sq_capacity()` / `sq_available()` 观测余量）
    同步补推新请求，有待发请求且仍有在途额度时继续发送，无需等整批完成。
- **同步批量收割 CQ**：
  `try_pop()` 返回 `Option<CqEntry<Resp, E>>`，可通过 `user_data` 和 `result` 字段读取提交标识与结果
  （另提供 `sq_len()` / `sq_is_empty()`、`cq_len()` / `cq_is_empty()` 与 `sq_available()` 状态观测辅助）；
  `drain()` 返回零堆分配双向迭代器 `CqDrain`（实现 `DoubleEndedIterator`），适合在调用方原地逐条消费并在析构时自动释放未遍历条目；
  `drain_completions(&mut out)` 将条目追加到调用方的 `Vec<CqEntry<Resp, E>, A>`（支持 `Vec::with_capacity_in` 等自定义分配器容器），预留失败时返回错误并完整保留 CQ。
