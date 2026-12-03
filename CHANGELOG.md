# 更新日志

## 0.2.0

### 破坏性变更（相对 0.1.0）

- **连接、事务与共享执行契约**：
  - 核心类型调整为 `Connection<T>`、`ConnectionOptions` 与 `PreparedStatement`（替代 0.1.0 的 `Client`、`ClientOptions` 与 `Statement`）；
  - 新增共享 `Executor` trait（含 `pipeline_collect` 与 `pipeline_window`），同时由 `Connection<T>` 与 `Transaction<'_, T>` 实现，支持业务数据访问函数以 `&mut impl Executor` 泛型编写；
  - `Transaction` 提供与 `Connection` 对称的流式读取（`query_stream` / `query_stream_with`）、游标、`COPY`（`copy_out` 继承默认 `QueryOptions`）、错误恢复、通知与元数据查询入口（完整清单见[使用指南](docs/guide.md#显式事务与保存点)）；
  - 各配置与请求构造类型（`ConnectionOptions`、`TcpOptions`、`TcpKeepalive`、`UnixConfig`、`TlsOptions`、`TransactionOptions`、`QueryOptions`、`PipelineOptions`、`PrepareSpec`）均提供对称的 `with_*` 链式配置方法；
  - `ServerInfo::parameters` 采用单连续 UTF-8 缓冲 `SessionParameters`（附带 `SessionParametersIter`），`ServerInfo::server_version()` 与 `ServerInfo::client_encoding()` 以零分配借用方法返回。
- **传输、TLS 与依赖特性**：
  - TLS 配置调整为 `TlsConnectConfig`，仅启用 TLS 1.3（彻底移除 TLS 1.2 与 `TlsResumption`，固定禁用会话恢复与早期数据）；
  - 跨平台 TLS 实现采用 `rustls` 无缓冲状态机，默认 `tls` 特性使用 `aws-lc-rs` 并默认启用纯后量子密钥交换策略 `TlsSecurityPolicy::PostQuantumKem`（仅 `MLKEM1024`/`MLKEM768` 密钥交换与 256 位对称 AEAD，证书与私钥同时兼容 `ML-DSA-87`/`65`/`44` 与传统 X.509，另提供强制仅 `ML-DSA` 的 `PurePostQuantum` 与 `HybridPostQuantum` 过渡策略）；新增 `tls-custom` 特性支持显式注入自定义 `CryptoProvider`，并移除 `futures-rustls`、`x509-parser` 与 `ring`；
  - 传输类型别名扩展为 `TcpTransport`、`TlsTransport`、`UnixTransport`、`TcpReadinessTransport`、`TlsReadinessTransport` 与 `UnixReadinessTransport`；
  - 默认 Cargo 特性更新为 `["tls", "service"]`，移除 `window-cache` 特性；可选日期时间适配特性采用 `jiff` 1.x（替代 `time` 0.3）；
  - 底层线协议公开模块收敛为 `protocol`（内置原生 Wire 3.2 编解码，移除 `postgres-protocol` 外部依赖）。
- **流水线、`COPY`、错误与结果集**：
  - 流水线入口更新为 `pipeline_collect` 与 `pipeline_window`，并通过显式三态 `SyncMode`（`PerStatement` / `Group` / `GroupStream`）声明同步边界（替代 0.1.0 的 `BatchBuilder`、`BatchOptions` 与 `ProvisionalWindow*`）；
  - `COPY` 句柄与限额命名为 `CopyIn` / `CopyOut` 与 `CopyInLimits` / `CopyOutLimits`（`CopyIn` 提供 `send_all` 自动分片与 `finish_with` 末帧 `CopyDone` 合包提交）；`CopyInfo::column_formats` 采用 32 列以内栈上内联容器 `CopyColumnFormats`；
  - `Connection::into_listener` 返回 `Result<Listener<T>, (Self, Error)>`，前置条件不满足时原样归还连接；
  - `Error::Protocol(Box<ProtocolError>)` 装箱外置，移除 `Error::CancelRequest` 与 `Error::CancelRetirement`，在 64 位平台上保持 `Error` 与 `Result<(), Error>` 为 24 字节；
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
  - 支持 `SCRAM-SHA-256`、`SCRAM-SHA-256-PLUS`（RFC 5929 通道绑定）、`AuthenticationPolicy::scram_sha256_auto`、`OAUTHBEARER`（RFC 7628）与 `AllowAuthenticationOk`；
  - 新增 `ConnectionOptions::session_limits`、`listener_limits`、`NotificationPolicy`、`TcpKeepalive`、`SocketBufferPolicy`、`CancelHandle::secret_key_len`、`Connection::trim_buffers` 以及各配置类型的显式 `validate()` 前检。
- **类型编解码与协议原语**：
  - 支持标量、时间、数值、网络、全文检索、数组、范围、多范围、复合类型、目录 `Reg*`、`JsonPath`、`Json<T>` / `Jsonb<T>` 与 `postgres-types` 桥接；
  - 全部公开 `ExactSizeIterator` 统一实现 `FusedIterator` 与 `Clone`；
  - `compio_postgres::protocol` 公开查询、流水线与 `COPY IN/OUT` 使用的 Wire 3.2 报文编解码原语。
- **服务层组件**：
  - `LocalPool` 支持并发预热、隔离维护（`Occupancy::maintenance`）与 `LocalPoolBackend` / `PoolLease` 自定义池替换契约；
  - `BatchDispatcher` 支持 O(1) 入队、出队与中段取消、多连接公平分片及逐项提前交付；
  - `BatchRing` 采用结构数组（SoA）提交环与完成环设计，支持按配置容量预留空间、跨环尾零拷贝双段借用单批驱动（`SqBatch` / `drive_once`）与全程零动态分配持续流式驱动（`BatchRingLimits::streaming` / `drive_streaming`）。

## 0.1.0

- 初始版本：基于 Compio 的 PostgreSQL 19 异步连接、线协议 3.2 编解码、预备查询、事务与基础测试矩阵。
  当前版本的详细接口与设计见 [README](README.md) 与[使用指南](docs/guide.md)。
