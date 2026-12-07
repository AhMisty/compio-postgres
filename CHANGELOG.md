# 更新日志

## 0.3.1

### 问题修复与兼容增强

- 修复 `PreparedStatement` 第 2 层预烘焙 `Bind` 模板在绑定指定 `Format::Text` 的强类型 SQL `NULL` 参数（如仅提供文本输入函数的 `aclitem`）时误发二进制格式码的问题，回退保留逐参数文本格式码，并在二进制变长热路径上消去每参数冗余空值分支。
- 为非 64 位 Linux 编译目标（如 `i686-unknown-linux-gnu`）启用 `compio/polling` 驱动回退，同时在 64 位 Linux（`x86_64`、`aarch64`、`riscv64`、`loongarch64`、`powerpc64`）上保持纯 `compio/io-uring` 驱动零额外开销。
- 升级 `serde_json 1.0.156`。

## 0.3.0

### 破坏性变更（相对 0.2.0）

- **收敛跨平台对称完成式传输驱动与建连配置命名**：
  - 移除仅限 Unix 的独立就绪式传输封装（`Connection::connect_tcp_readiness`、`connect_tls_readiness`、`connect_unix_readiness`、
    `TcpReadinessTransport`、`TlsReadinessTransport`、`UnixReadinessTransport`、
    `TcpReadinessConnection`、`TlsReadinessConnection`、`UnixReadinessConnection` 及 `transport::readiness` 模块）；
  - 全平台统一使用完成式连接入口 `Connection::connect_tcp`、`Connection::connect_tls` 与 `Connection::connect_unix`
    （均支持传入拥有型或借用型配置模板以在重连与池预热中零克隆复用凭证；Linux `io_uring` 依据 `IORING_CQE_F_SOCK_NONEMPTY` 判定后续可读数据并支持 `ReceiveMode::PreferMultishot`，
    其余 Unix 平台在单次读满请求窗口后触发非阻塞 `MSG_DONTWAIT` 乐观续读）；
  - `TcpConfig::plaintext` 重命名为 `TcpConfig::new`，新增与 `TcpOptions` 对称的 `UnixOptions`
    （提供 `low_latency()`、`high_throughput()` 及 `with_send_policy`、`with_recv_buffer`、`with_send_buffer`、`with_receive_mode`），
    `UnixConfig::new` 第 5 参数接收 `UnixOptions`，与 `TcpConfig::new`、`TlsConnectConfig::new` 保持构造入口对称，
    且 `TcpConfig`、`TlsConnectConfig` 与 `UnixConfig` 均补齐对称的套接字选项 `with_*` 链式配置方法。
- **类型、复制、执行契约与服务层对称化**：
  - `PgTimestampTz` 与 `PgInterval` 统一采用三变体枚举（`NegativeInfinity`、`Finite`、`PositiveInfinity`），
    与 `PgDate`、`PgTimestamp` 保持对称，全部 6 种时间类型
    （`PgDate`、`PgTime`、`PgTimeTz`、`PgTimestamp`、`PgTimestampTz`、`PgInterval`）公开 `const fn validate()`；
  - `JsonText` 移除隐式 `TypedParameter` / `From<JsonText> for Parameter`，由调用方显式调用 `as_json_parameter()` 或 `as_jsonb_parameter()` 选择目标 OID；
    `EncodedValue` 移除隐式不可失败 `Clone`，提供显式可失败 `try_clone` 与 `try_into_bytes`；
    `TlsSecurityPolicy`、`TransactionOptions`、`SessionParameters`、`CopyColumnFormats`、
    `Occupancy`、`DispatchOccupancy` 与 `diagnostics::Counters`
    移除隐式 `Default`，使全库零公开类型实现 `Default`，统一使用具名显式构造入口
    （`CopyColumnFormats` 提供 `CopyColumnFormats::empty()` / `EMPTY` 并实现 `Hash`，`SessionParameters` 提供 `const fn SessionParameters::empty()`，
    `Counters` 提供常量 `Counters::ZERO` 与 `const fn Counters::zero()`，配合 `diagnostics::snapshot()` 读取当前线程诊断快照）；
  - `CopyIn::finish_with` 重命名为 `CopyIn::send_and_finish`，使全库 `*_with` 后缀严格限定为显式选项或限额入口；
    `Connection::copy_in_with` 与 `Transaction::copy_in_with` 第 3 参数由 `ExecutionScheduling` 统一调整为 `QueryOptions`
    （与 `copy_out_with`、`copy_in_prepared_with`、`copy_out_prepared_with` 对称）；
  - `TsVector::Binary` 持有可复制的 `BinaryTsVector<'a>` 视图（提供 `len`、`is_empty`、`lexemes` 与 `IntoIterator`），
    `TsQuery::Binary` 持有可复制的 `BinaryTsQuery<'a>` 视图，使 `TsVector<'a>` 与 `TsQuery<'a>` 整体均实现 `Copy`；
  - `BitString<'a>` 派生序按字节前缀优先比较，与 PostgreSQL `bitcmp` 语义对齐；
    `Network` 派生序按地址族与全位长前缀优先逐位比较，与 PostgreSQL `network_cmp_internal` 语义对齐；
  - `ScaledNumeric::view(&self)` 直接返回已预校验的 `NumericView<'_>`（不再包裹 `Result`）；
  - 公开 `Executor` trait 新增语句管理、零分配流水线收集、显式恢复与连接状态观测方法
    （`prepare_with_options`、`prepare_batch_with`、`close_statement_with`、`close_statements_with`、
    `pipeline_collect_into`、`recover_to_ready`、`recover_to_ready_with`、`options`、`socket_buffer_snapshot`、
    `tls_info`、`prepared_statement_count`、`prepared_metadata_bytes`、`cancel_handle`、`try_next_notification`），
    并将 `close_statements` 参数泛化为 `&[S] where S: Borrow<PreparedStatement>`；
  - `service::SqBatch` 移除 `as_slices` 与 `as_mut_slices`，统一通过 `request`、`request_mut`、`get`、`get_mut`、`iter`、`iter_mut` 原位跨段访问；
    `PendingMaintenance::entry_mut` 直接返回 `&mut PoolEntry<T, S>`，新增只读 `entry(&self)`，`PendingMaintenance::id` 调整为运行期方法；
  - 最低支持 Rust 工具链版本（`rust-version`）由 `1.100` 升级至 `1.100.1`。

### 新增能力与架构优化

- **单往返流水线事务（`PreparedTransaction`）与连接级显式回滚**：
  - 新增 `PreparedTransaction`（含 `begin_statement`、`commit_statement` 与 `rollback_statement`）及完整对称入口：
    `prepare_transaction[_with_options]`、`close_transaction[_with]`、`execute_transaction[_with]`、
    `query_transaction_one[_with]`、`query_transaction_opt[_with]`、`query_transaction_for_each[_with]`、
    `query_transaction_collect[_with]`、`query_transaction_collect_into[_with]`、
    `pipeline_transaction_collect[_with]` 与 `pipeline_transaction_collect_into[_with]`；
  - 将 `BEGIN`、业务预备语句、`COMMIT` 与末尾单一 `Sync` 合并为单次网络往返发送（复用预备语句内联 96 字节双层预烘焙报文模板并按槽位 O(1) 核验语句归属，响应侧支持单语句及至多 16 条语句整事务单次融合排空，服务端零 SQL 解析）；
    延迟约束等 `COMMIT` 阶段 SQL 错误在同一往返内直接回到空闲态；
    业务语句非致命 SQL 错误在 `OnError::DrainToReady` 下由已预备 `ROLLBACK` 命名语句自动恢复至 `ReuseState::ProtocolIdle`
    （若事务内执行了 `DEALLOCATE ALL` 则平滑回退简单 `ROLLBACK`），
    在 `OnError::RecoverExplicitly` 下停留在单往返 `ReadyForQuery('E')` 由调用方显式处置；
  - 新增 `Connection::rollback[_with]` 与 `Connection::rollback_transaction[_with]`，
    支持在无 `Transaction` 句柄时直接将处于 `InTransaction` 或 `FailedTransaction` 的连接显式回滚恢复至 `ReuseState::ProtocolIdle`；
  - `pipeline_transaction_collect_into[_with]` 与新增的 `Executor::pipeline_collect_into` 原地复用输出切片内的 `OwnedBatch` 缓冲实现稳态零堆分配。
- **结果集、错误模型与类型编解码增强**：
  - 公开具名精确长度迭代器 `RowRawIter<'a>`、`protocol::CopyResponseIter<'a>`、`types::ArrayDimensions<'a>`、`types::NumericDigits<'a>` 与 `types::TsPositions<'a>`
    （全面消除公开接口中的匿名 `impl Iterator` 返回类型并统一实现 `Debug`、`Clone`、`DoubleEndedIterator` 与 `FusedIterator`），
    为 `protocol::CopyResponse` 补齐对称的 `len`、`is_empty` 与 `IntoIterator`；
    `OwnedRows<'a>` 实现 O(1) 双向迭代 `DoubleEndedIterator`（`next_back` / `nth_back` / `rfold`），
    `RowLayout::iter`、`&RowLayout`、`&OwnedBatch<A>` 与 `RowView<'a>` 实现 `IntoIterator`，
    公开 `OwnedBatch::allocator(&self)` 与 `OwnedBatch::with_capacity_in`，并为 `Portal`、`RowStream`、`CopyIn`、`CopyOut` 对称提供 `is_finished()`；
  - `DatabaseError` 采用单次分配引用计数存储，使 `.clone()` 为 O(1) 零堆分配，并实现 `From<DatabaseError> for Error`；
    `ServerInfo` 新增零分配查询入口 `in_hot_standby()` 与 `parameter(name)`；
  - `Parameter::jsonpath` 与 `JsonPath` 采用零拷贝二进制格式（`0x01` 版本字节 + UTF-8 切片）直写发送缓冲，
    `&Json<T>` 与 `&Jsonb<T>` 支持零中间堆分配流式直写发送环（实现 `as_parameter`、`From` 与 `TypedParameter`），
    `EncodedValue` 内置 25 字节栈上小缓冲优化（`NumericView::to_encoded`、`Json<T>::encode(max_bytes)` 与 `Jsonb<T>::encode(max_bytes)` 短值免堆分配），
    补齐一维基础切片参数（`Parameter::from_uuid_slice`、`int2_array`、`float4_array`、`float8_array`、`bool_array`、
    一维切片 `From<&[T]>` 与 `TypedParameter`）及 `types::encode_uuid_array`；
    全文本参数 `Bind` 与无结果集语句（`!has_rows`）`Bind` 自动压缩格式数组头以节省线缆字节；
    `Numeric` 严格校验 `NaN` / `±Infinity` 的零权重与零标度不变量，`postgres-types` 桥接将 `WasNull` 精确映射为 `CodecError::UnexpectedNull`；
    `RowLayout` 内联容量扩至 16 列并附带单缓存行 4 字节列名前导标签加速按名查找；
    `PreparedStatement` 采用紧凑线缆命名（`s<id>`，游标对应 `p<id>`），内联缓存 0 至 2 参 OID、结果列数、首列标量规格及 96 字节双层预烘焙 `Bind + Execute [+ Sync]` 模板
    （第 1 层覆盖 0 至 4 个定长二进制标量整块写出回填，第 2 层复用前缀单遍直写多参数与变长参数，整体不超过 192 字节）；
    新增 `Connection::begin_with_options`、事务生命周期 `*_with` 入口
    （`commit_with`、`commit_and_chain_with`、`rollback_with`、`rollback_and_chain_with`、
    `savepoint_with`、`release_savepoint_with`、`rollback_to_savepoint_with`）、
    `Connection` 与 `Transaction` 全套状态/策略固有方法、
    `Executor` 恢复与连接状态观测方法（`recover_to_ready`、`recover_to_ready_with`、`options`、
    `socket_buffer_snapshot`、`tls_info`、`prepared_statement_count`、`prepared_metadata_bytes`、
    `cancel_handle`、`try_next_notification`）、
    `Listener` 显式选项与状态观测入口（`listen_with`、`unlisten_with`、`unlisten_all_with`、
    `next_notification_with`、`default_query_options`、`reuse_state`、`socket_buffer_snapshot`、
    `tls_info`、`close_local`）、
    `Portal::fetch_collect` 以及纯值配置与限额类型的 `const fn validate()` 前检。
- **预备语句 `COPY`、协作调度、流水线内联在途环、无缓冲 TLS 与认证优化**：
  - 在 `Connection` 与 `Transaction` 上对称新增扩展协议预备语句批量传输入口：`copy_in_prepared[_with]` 与 `copy_out_prepared[_with]`，
    新增零拷贝缓冲循环复用接口 `CopyIn::send_buffer(&mut CopyDataBuffer)` 与 `CopyOut::collect_into(&mut Vec<u8>)`；
    `CopyIn::send`、`CopyIn::send_all`、`CopyIn::send_and_finish` 与 `CopyIn::send_batch` 按 `CopyInLimits.max_packet_bytes` 与连接 `max_request_len` 的较小值（默认 `256 KiB`）分片，
    在 Unix 明文套接字空闲且不超过 8 段时直接通过最多 17 个聚集 `IoSlice` 将帧头、调用方切片与末尾 `CopyDone`/`Sync` 零用户态拷贝合并写出，并融合收尾响应；
  - 协作调度字节额度采用单寄存器计数（按实际线帧字节计费并设 64 字节单帧保底），并在让出被中途取消时保持下一轮单倍额度不翻倍；
  - `pipeline_window` 内嵌 64 槽定长在途追踪数组（`max_inflight <= 64` 时新建连接首次流水线即零堆分配），
    按单次流水线实际提交语句追踪统一列布局快路径，并在异步请求源暂空时先一次性排空已就绪响应帧再让出事件循环整批续投；
  - 明文线性接收缓冲 `RxBuffer` 惰性分配并在首次缓冲跨包帧时采用 8 KiB 自适应初窗，进入 `max_inflight >= 64` 流水线、读满初窗或遇到跨窗大帧时晋升至完整 `receive_capacity`；
    完成式明文与无缓冲 TLS 接收缓冲均按高水位长度一次性初始化并在稳态仅复位逻辑游标（启动握手退出时清零尾余残留字节）；
    无缓冲 TLS 1.3 建连在默认预算下将握手收尾 `ClientFinished` 与首帧加密 `StartupMessage` 合并为单次底层写提交，优雅关闭时将加密 `Terminate` 与 TLS `close_notify` 合并为单次底层写提交，
    在写出握手收尾与首包应用数据前先行校验协商套件、密钥交换组与直连 ALPN，严格按单条外层记录推进多记录粘包与 `KeyUpdate` 顺序，
    发送侧跨多段待发缓冲批量加密为 16 KiB TLS 1.3 应用记录；
    `SCRAM-SHA-256` / `SCRAM-SHA-256-PLUS` 基于 `sha2::block_api::compress256` 预计算 `ipad` / `opad` 压缩中间态与固定尾块（移除 `pbkdf2` 直接依赖）；
    `UnixOptions` 与 `UnixConfig` 在建连前对称支持 `SO_RCVBUF` / `SO_SNDBUF` 缓冲策略并严格校验空路径、内嵌 NUL 与路径上限，
    `TlsConfig` 补齐 `with_options`、`options` 与 `server_name`，`CancelHandle::cancel_tls` 与握手尾包单次合并写出。
- **服务层派发器与双环队列增强及依赖升级**：
  - 新增借用式异步入口 `BatchDispatcher::submit(&self, request)`（返回 `SubmitFuture` 与 `SubmitError`），
    在首轮 `poll` 中单次借用合并入队与惰性 `Waker` 登记，确保所有用户 `Waker::clone` 与析构均在内部可变借用作用域外执行，
    并在 `BatchDispatcher::try_new` 构造期一次性预留各 worker 的定长在途映射表以实现后台 worker 全程零运行期分配；
  - `BatchRing` 内部提交请求环（SQ）、标识环与完成环（CQ）全部由 `BatchRing::try_new` 采用构造期一次性分配的定长切片 `Box<[T]>`；
    新增零分配原地双向收割迭代器 `BatchRing::drain(&mut self) -> CqDrain`，
    为 `BatchRing::drain_completions` 接收自定义分配器 `Vec<CqEntry<Resp, E>, A>`，
    补齐 `QueueLimits::new`、`BatchRingLimits::validate`、`LocalPool::{ready_connections, check_owner, is_closed}`、
    `BatchDispatcher::is_closed`、`BatchRing` 容量与水位查询方法
    （`sq_capacity`、`cq_capacity`、`max_batch_size`、`sq_len`、`sq_is_empty`、`cq_len`、`cq_is_empty`、`sq_available`）
    以及 `BatchRingSubmitter::{sq_capacity, sq_available, push_batch}`；
  - 升级 `postgres-types 0.2.15` 与 `rustls 0.23.48`。

## 0.2.0

### 破坏性变更（相对 0.1.0）

- **连接、事务与共享执行契约**：
  - 核心类型调整为 `Connection<T>`、`ConnectionOptions` 与 `PreparedStatement`（替代 0.1.0 的 `Client`、`ClientOptions` 与 `Statement`）；
  - 新增共享 `Executor` trait（含 `pipeline_collect` 与 `pipeline_window`），
    同时由 `Connection<T>` 与 `Transaction<'_, T>` 实现，支持业务数据访问函数以 `&mut impl Executor` 泛型编写；
  - `Transaction` 提供与 `Connection` 对称的流式读取（`query_stream` / `query_stream_with`）、游标、
    `COPY`（`copy_out` 继承默认 `QueryOptions`）、错误恢复、通知与元数据查询入口（完整清单见[使用指南](docs/guide.md#显式事务与保存点)）；
  - 各配置与请求构造类型（`ConnectionOptions`、`TcpOptions`、`TcpKeepalive`、`UnixConfig`、`TlsOptions`、
    `TransactionOptions`、`QueryOptions`、`PipelineOptions`、`PrepareSpec`）均提供对称的 `with_*` 链式配置方法；
  - `ServerInfo::parameters` 采用单连续 UTF-8 缓冲 `SessionParameters`（附带 `SessionParametersIter`），
    `ServerInfo::server_version()` 与 `ServerInfo::client_encoding()` 以零分配借用方法返回。
- **传输、TLS 与依赖特性**：
  - TLS 配置调整为 `TlsConnectConfig`，仅启用 TLS 1.3（彻底移除 TLS 1.2 与 `TlsResumption`，固定禁用会话恢复与早期数据）；
  - 跨平台 TLS 实现采用 `rustls` 无缓冲状态机，默认 `tls` 特性使用 `aws-lc-rs` 并默认启用纯后量子密钥交换策略 `TlsSecurityPolicy::PostQuantumKem`
    （仅 `MLKEM1024`/`MLKEM768` 密钥交换与 256 位对称 AEAD，证书与私钥同时兼容 `ML-DSA-87`/`65`/`44` 与传统 X.509，
    另提供强制仅 `ML-DSA` 的 `PurePostQuantum` 与 `HybridPostQuantum` 过渡策略）；
    新增 `tls-custom` 特性支持显式注入自定义 `CryptoProvider`，并移除 `futures-rustls`、`x509-parser` 与 `ring`；
  - 传输类型别名扩展为 `TcpTransport`、`TlsTransport`、`UnixTransport`、`TcpReadinessTransport`、`TlsReadinessTransport` 与 `UnixReadinessTransport`；
  - 默认 Cargo 特性更新为 `["tls", "service"]`，移除 `window-cache` 特性；可选日期时间适配特性采用 `jiff` 1.x（替代 `time` 0.3）；
  - 底层线协议公开模块收敛为 `protocol`（内置原生 Wire 3.2 编解码，移除 `postgres-protocol` 外部依赖）。
- **流水线、`COPY`、错误与结果集**：
  - 流水线入口更新为 `pipeline_collect` 与 `pipeline_window`，并通过显式三态 `SyncMode`（`PerStatement` / `Group` / `GroupStream`）声明同步边界
    （替代 0.1.0 的 `BatchBuilder`、`BatchOptions` 与 `ProvisionalWindow*`）；
  - `COPY` 句柄与限额命名为 `CopyIn` / `CopyOut` 与 `CopyInLimits` / `CopyOutLimits`
    （`CopyIn` 提供 `send_all` 自动分片与 `finish_with` 末帧 `CopyDone` 合包提交）；
    `CopyInfo::column_formats` 采用 32 列以内栈上内联容器 `CopyColumnFormats`；
  - `Connection::into_listener` 返回 `Result<Listener<T>, (Self, Error)>`，前置条件不满足时原样归还连接；
  - `Error::Protocol(Box<ProtocolError>)` 装箱外置，移除 `Error::CancelRequest` 与 `Error::CancelRetirement`，
    在 64 位平台上保持 `Error` 与 `Result<(), Error>` 为 24 字节；
  - 结果集接口收敛为 `&Column`、薄指针 `RowLayout`、`RowView` / `RowCursor` 与可复用 `OwnedBatch<A>`，`ResultFormats::format_for` 返回 `Option<Format>`。
- **服务层组件（`service` 特性）**：
  - `LocalPool::try_new(capacity, max_waiters, reuse)` 显式要求指定有界等待队列上限；
  - 提供侵入式 Slab FIFO 批式派发器 `BatchDispatcher` 与同步双环队列 `BatchRing`（替代 0.1.0 的 `LocalDispatcher` 与 `BoundedFifo`）。

### 新增能力与主要改进

- **多传输路径与 Linux `io_uring`**：
  - 跨平台统一暴露 `ReceiveMode` 与 `with_receive_mode`；Linux 完成式 TCP、Unix 域套接字与无缓冲 TLS 均支持显式启用 `ReceiveMode::PreferMultishot`；
  - Unix 平台提供非阻塞乐观就绪式 TCP、Unix 与 TLS 驱动，完成式发送路径在无在途写时优先采用 `MSG_DONTWAIT`（多段自动向量化 `sendmsg`）；
  - 全链路操作严格校验所属 Compio runtime（跨 runtime 返回 `Error::WrongRuntime`）。
- **认证、会话与显式资源限额**：
  - 支持 `SCRAM-SHA-256`、`SCRAM-SHA-256-PLUS`（RFC 5929 通道绑定）、
    `AuthenticationPolicy::scram_sha256_auto`、`OAUTHBEARER`（RFC 7628）与 `AllowAuthenticationOk`；
  - 新增 `ConnectionOptions::session_limits`、`listener_limits`、`NotificationPolicy`、`TcpKeepalive`、`SocketBufferPolicy`、
    `CancelHandle::secret_key_len`、`Connection::trim_buffers` 以及各配置类型的显式 `validate()` 前检。
- **类型编解码与协议原语**：
  - 支持标量、时间、数值、网络、全文检索、数组、范围、多范围、复合类型、目录 `Reg*`、`JsonPath`、`Json<T>` / `Jsonb<T>` 与 `postgres-types` 桥接；
  - 全部公开 `ExactSizeIterator` 统一实现 `FusedIterator` 与 `Clone`；
  - `compio_postgres::protocol` 公开查询、流水线与 `COPY IN/OUT` 使用的 Wire 3.2 报文编解码原语。
- **服务层组件**：
  - `LocalPool` 支持并发预热、隔离维护（`Occupancy::maintenance`）与 `LocalPoolBackend` / `PoolLease` 自定义池替换契约；
  - `BatchDispatcher` 支持 O(1) 入队、出队与中段取消、多连接公平分片及逐项提前交付；
  - `BatchRing` 采用结构数组（SoA）提交环与完成环设计，支持按配置容量预留空间、
    跨环尾零拷贝双段借用单批驱动（`SqBatch` / `drive_once`）与全程零动态分配持续流式驱动（`BatchRingLimits::streaming` / `drive_streaming`）。

## 0.1.0

- 初始版本：基于 Compio 的 PostgreSQL 19 异步连接、线协议 3.2 编解码、预备查询、事务与基础测试矩阵。
  当前版本的详细接口与设计见 [README](README.md) 与[使用指南](docs/guide.md)。
