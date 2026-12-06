# 使用指南

本文集中介绍 `compio-postgres` 的连接配置、认证策略、共享执行契约、显式事务、
双环流水线、游标、`COPY`、异步通知及底层协议原语（完整可运行示例见 [examples/basic.rs](../examples/basic.rs)）。

## 传输与建连

所有建连配置均要求显式给出认证策略、套接字策略与资源限额；认证策略与 TLS 协议升级绝不静默降级，
仅在显式配置 `ReceiveMode::PreferMultishot` 时按契约在不支持该能力的平台上回退为单次接收。
三个建连入口均支持按值移交或按引用借用配置模板（`impl Borrow<TcpConfig>` / `impl Borrow<TlsConnectConfig>` / `impl Borrow<UnixConfig>`），便于连接池与重连循环零克隆复用凭证。

| 传输方式 | 连接入口 | 平台支持 | 典型场景 |
| --- | --- | --- | --- |
| 明文完成式 TCP | `Connection::connect_tcp` | 全平台 | 可信内网服务，使用所属 Compio runtime 的完成式 I/O 驱动 |
| 全平台无缓冲 TLS | `Connection::connect_tls` | 全平台（启用 `tls` 或 `tls-custom`） | 跨可用区或公网加密传输，支持 `SSLRequest` 与直连 ALPN |
| Unix 域套接字完成式 | `Connection::connect_unix` | Unix | 同机低延迟数据库访问 |

### 套接字与资源配置

- `TcpOptions` 控制 `TCP_NODELAY`、`SendPolicy`、`TcpKeepalive` 以及建连前设置的 `SO_RCVBUF`/`SO_SNDBUF`；
  Unix 平台对应提供对称的 `UnixOptions`（传入 `UnixConfig::new` 第 5 参数，
  支持 `UnixOptions::low_latency()`、`UnixOptions::high_throughput()`、
  `with_send_policy`、`with_recv_buffer`、`with_send_buffer` 与 `with_receive_mode`）；
  `TcpConfig`、`TlsConnectConfig` 与 `UnixConfig` 亦均提供对称的套接字选项链式方法
  （`with_send_policy`、`with_recv_buffer`、`with_send_buffer`、`with_receive_mode`，
  TCP 与 TLS 配置另含 `with_no_delay` 与 `with_keepalive`）：
  - `TcpOptions::low_latency()` / `UnixOptions::low_latency()`（`SendPolicy::BeforeBufferedRead`）适合单在途点查、慢查询与高 RTT 交互；
  - `TcpOptions::high_throughput()` / `UnixOptions::high_throughput()`（`SendPolicy::CoalesceBuffered`）适合高深度持续流水线
    （运行期可通过 `set_send_policy` 动态切换；发送合并水位与机制见[性能架构与调优指南](performance.md#发送缓冲与流水线在途环)）；
  - 显式设置任一套接字缓冲时，`Connection::socket_buffer_snapshot()` 返回两项内核实际生效值；两项均由系统管理时返回 `None`。
- `ReceiveMode` 与 `with_receive_mode` 跨平台无条件可用（默认 `ReceiveMode::SingleShot`），无需业务代码加 `#[cfg]` 分支：
  - Linux 完成式连接（`connect_tcp`、`connect_unix`、`connect_tls`）设置 `ReceiveMode::PreferMultishot` 后，优先启用 `io_uring` 多发射接收；
  - 非 Linux 平台连接按契约自动回退为单次接收（详情见[多发射接收与回退条件](performance.md#线性紧凑接收与-linux-io_uring-多发射接收)）。
- 长时间空闲或处理完超大响应后，可调用 `Connection::trim_buffers()` 主动收缩连接内部收发缓冲至配置基线，避免大报文峰值容量长期驻留内存。
- 启动参数的长度、NUL、重复键和认证策略中的本地约束在打开套接字前校验。启动包按实际长度一次编码，发送完成或终止后清零。
- `ConnectionOptions::internet_service()` 提供面向互联网短查询服务的推荐起点，
  包含 `WireLimits::standard()`、`StatementLimits::standard()`、`QueryLimits::short_queries()`、
  协作调度与 `OnError::DrainToReady`。
- `ConnectionOptions`、`TcpConfig`、`TlsConnectConfig`、`UnixConfig`、`TcpOptions`、`UnixOptions`、`TcpKeepalive`、
  `TlsConfig`、`TlsOptions`、`TransactionOptions`、`QueryOptions`、`PipelineOptions` 与 `PrepareSpec`
  均提供对称的 `with_*` 链式配置方法，各连接配置与资源限额类型
  （`WireLimits`、`StatementLimits`、`QueryLimits`、`CopyInLimits`、`CopyOutLimits`、
  `PortalFetchLimits`、`SessionLimits`、`ListenerLimits` 等）
  均提供显式 `.validate()` 本地预检。

预备、关闭语句、事务边界命令、默认订阅命令、默认通知等待（`Listener::next_notification`）、
默认显式排空（`recover_to_ready`，与挂起操作保留限额合并取上界）和默认 `COPY`
使用连接的 `query_limits.max_control_messages`；
`prepare_with_options`、`prepare_batch_with`、`close_statement_with`、`close_statements_with`、
`copy_in_with`、`copy_in_prepared_with`、`copy_out_with`、`copy_out_prepared_with`、`begin_with_options`、
`prepare_transaction_with_options`、`close_transaction_with`、事务控制 `*_with`、
`Listener::{listen_with, unlisten_with, unlisten_all_with, next_notification_with}`、`recover_to_ready_with` 以及游标的绑定、拉取、关闭及出错排空
使用单次传入的 `QueryOptions::limits.max_control_messages`。
大量 `NOTICE` 属于预期行为时，可在建连前或单次 `*_with` 中提高这项预算；管理命令超限返回 `Error::Limit`，该连接进入 `DiscardOnly`。

计费规则如下：
- 命令应答、行描述、`NOTICE`、常规连接期间的异步通知及参数更新计入预算
  （专职 `Listener` 订阅命令期间的异步通知改由 `ListenerLimits` 单独限额，不计入 `max_control_messages`）。
- `DataRow`、`CopyData`、`ReadyForQuery` 以及首条非致命 `ErrorResponse` 不计
  （避免满额后丢失数据库错误诊断，重复错误帧与 `CopyIn::abort` 预期的 `CopyFail` 中止确认帧仍受预算约束）。
- 批量预备及批量关闭按成员独立计数；一次 COPY 从方向确认到结束标签累计，跨越多次发送和读取。

### TLS 1.3 后量子策略与自定义加密后端

- 全库统一固定启用 TLS 1.3。启用 `tls` 特性时使用 `aws-lc-rs` 加密后端，提供三档显式安全策略 `TlsSecurityPolicy`：
  1. `TlsSecurityPolicy::PostQuantumKem`：密钥交换仅允许纯格密码 `MLKEM1024` 与 `MLKEM768`（禁绝一切经典与混合椭圆曲线），
     对称加密仅允许 256 位 AEAD 套件（`TLS13_AES_256_GCM_SHA384`、`TLS13_CHACHA20_POLY1305_SHA256`），
     证书链与客户端私钥同时接受 `ML-DSA-87`/`65`/`44` 与传统 X.509 算法。
     调用 `TlsConfig::from_ca_pem`、`from_ca_der`、`from_ca_certificates` 即使用该策略，
     对原版 PostgreSQL 19（配置 `ssl_groups = 'MLKEM1024:MLKEM768'`）开箱即用并支持 `SCRAM-SHA-256-PLUS` 通道绑定。
  2. `TlsSecurityPolicy::PurePostQuantum`：在 `PostQuantumKem` 基础上进一步强制服务端证书链、握手签名验证
     及 `with_client_identity_pem` / `with_client_identity_der` 客户端双向认证私钥仅允许 `ML-DSA-87`/`65`/`44`（拒绝一切传统证书与私钥）。
     注：OpenSSL 3.5.0–3.5.9 的 `SSL_use_cert_and_key` 对动态后量子签名算法存在空指针缺陷，
     原版 PostgreSQL 19 在服务端直接加载 `ML-DSA` 证书会触发 `libssl` 崩溃；
     前置 `rustls` / BoringSSL / Envoy 等 TLS 1.3 终结网关或待上游 OpenSSL 修复后，
     可通过 `from_ca_*_with_provider(TlsSecurityPolicy::PurePostQuantum.crypto_provider(), ...)` 启用全链路纯后量子证书校验。
  3. `TlsSecurityPolicy::HybridPostQuantum`：密钥交换允许 `X25519MLKEM768`、`SECP256R1MLKEM768`、`MLKEM1024`、`MLKEM768`
     （仍禁止回退至纯经典椭圆曲线），供对接尚未启用纯 `MLKEM1024` 的过渡网关时显式选用。
- 如需自定义 FIPS 或第三方加密后端，可关闭默认特性并启用 `tls-custom`，
  PEM、单张 DER 和多张 DER 分别使用 `from_ca_pem_with_provider`、`from_ca_der_with_provider` 和
  `from_ca_certificates_with_provider` 注入 `Arc<CryptoProvider>`。
- `TlsOptions::direct()`（`TlsNegotiation::Direct`）省略 `SSLRequest` 往返，直接发起 TLS 1.3 握手并严格校验 ALPN `"postgresql"`；
  基于 `TlsConfig::from_ca_*`（或 `from_ca_*_with_provider`）构造后，
  可通过 `TlsConfig::with_options` 覆写 `TlsOptions` 并经 `TlsConfig::options()` / `server_name()` 读取；
  连接建立后可通过 `Connection::tls_info` 检查实际协商密码套件、密钥交换组（`NamedGroup`）与通道绑定可用性。

## 认证与启动握手

`AuthenticationPolicy` 支持五种显式策略：

1. `AuthenticationPolicy::scram_sha256`：使用标准 `SCRAM-SHA-256`。
2. `AuthenticationPolicy::scram_sha256_plus`：强制 `SCRAM-SHA-256-PLUS` 并验证 RFC 5929 `tls-server-end-point` 通道绑定，拒绝降级
   （无独立传统哈希摘要的纯后量子 `ML-DSA` 或 `Ed25519` 证书按 RFC 5929 不支持该机制，请使用 `scram_sha256_auto` 或 `scram_sha256`）。
3. `AuthenticationPolicy::scram_sha256_auto`：TLS 通道绑定可用且服务端通告 `-PLUS` 时优先升级，否则使用 `SCRAM-SHA-256`
   （对纯后量子 `ML-DSA` 证书与支持通道绑定的传统证书均可安全自适应）。
4. `AuthenticationPolicy::oauth_bearer` / `oauth_bearer_with_endpoint`：
   通过 TLS 发送 OAuth 2.0 bearer token（RFC 7628），收到错误挑战时回复单字节 `0x01`。
5. `AuthenticationPolicy::AllowAuthenticationOk`：仅允许无挑战的直接通过（如 Unix peer 或 mTLS 证书认证）。

三种 SCRAM 策略均在派生密钥前按 RFC 4013 尝试 SASLprep 规范化。
若 SASLprep 拒绝输入，则按 PostgreSQL 的规则使用密码原有的 UTF-8 字节。

连接使用 UTF8 编解码文本；若会话将 `client_encoding` 改为其他编码，当前操作失败且连接必须丢弃。

握手完成后，可通过 `Connection::server_info()` 读取服务端版本（`server_version()`）、
编码（`client_encoding()`）、热备只读状态（`in_hot_standby()`）与后端 PID，
并经 `ServerInfo::parameter(name)`、`Executor::parameter_status(name)` 或 `server_info().parameters`
（`SessionParameters`，无参数基线可用 `SessionParameters::empty()` 构造）
零往返、零分配查询已缓存的运行时参数（例如 `TimeZone`、`server_encoding`）。

`ConnectionOptions::session_limits` 控制启动握手总帧数、整个会话的参数键数，以及键名与当前值的 UTF-8 总字节数；服务端更新同名参数时，以新值替换旧值并重新计量。
超限会返回 `Error::Limit`，握手失败或现有连接进入 `DiscardOnly`；启动期服务端报告的错误保留其原始诊断。

## 共享 `Executor` 与查询接口

`Connection<T>` 与 `Transaction<'_, T>` 共同实现 `Executor` trait，
业务层应优先围绕 `&mut impl Executor` 编写数据访问函数：

- `prepare` / `prepare_with` / `prepare_with_options` / `prepare_batch` / `prepare_batch_with` /
  `close_statement` / `close_statement_with` / `close_statements` / `close_statements_with`：
  管理命名与未命名预备语句；`close_statements` 与 `close_statements_with`
  同时接受 `&[PreparedStatement]` 与 `&[&PreparedStatement]` 切片（零中间指针容器分配），
  且在常规态与 `FailedTransaction` 下均可正常执行；
  超过默认列宽上限的宽表语句可通过 `prepare_with_options` 或 `prepare_batch_with` 显式传入放宽的 `QueryOptions`。
  命名语句和当前无名语句共享元数据预算（含参数 OID、列布局及逐列格式）；
  无名预备语句在下次无名 Parse、简单查询或显式关闭后失效，命名预备若在登记或清理前取消 Future，连接进入 `DiscardOnly`。
- `query_one` / `query_opt`：单列单行与单列至多一行标量快路径。
- `query_for_each`：零拷贝逐行借用回调，带流式回调展开保护，适合流式聚合与直接序列化输出。
- `query_collect` / `query_collect_into`：
  收集到拥有型 `OwnedBatch<A>`（支持 `OwnedBatch::with_capacity_in` 自定义分配器预留、`for row in &batch`、
  正向与 `DoubleEndedIterator` 逆向迭代、`RowLayout::iter()` / `for col in &layout` 遍历列元数据，
  以及 `OwnedBatch::allocator()` 读取底层分配器）；
  重复传入同一个 `OwnedBatch` 配合 `AllocationPolicy::Fixed` 可在稳态下消除缓冲重分配。
- `pipeline_collect` / `pipeline_collect_into` / `pipeline_window`：
  在单条连接或事务上并发提交多条预备请求（详见[双环流水线执行](#双环流水线执行)）。
- `execute` 执行预备命令，`simple_execute` 可执行单句 DDL 或会话命令。
- `simple_collect` 允许在一次简单查询中发送多条 SQL，成功时行、列布局和完成标签都来自最后一条语句
  （如 `SELECT 1; SELECT 2` 只返回值 `2` 的一行，末句为 `SET` 时返回空结果与 `SET` 标签）。
  任一语句出错时返回错误，前面语句读取的行与字节同样计入整条请求的限额。
- `recover_to_ready` / `recover_to_ready_with`、`reuse_state`、`transaction_status`、`default_query_options`、
  `options`、`server_info`、`parameter_status`、`send_policy` / `set_send_policy`、`try_next_notification`、
  `prepared_statement_count`、`prepared_metadata_bytes`、`cancel_handle`、`socket_buffer_snapshot` 与 `tls_info`：
  在 `Executor` 上统一暴露协议恢复、连接与事务状态、会话参数、带外通知、取消凭证与传输观测入口（`Connection` 与 `Transaction` 亦提供同名固有方法）。

泛型业务函数、连接和事务可通过同一组 `*_with` 方法为单次执行选择 `QueryOptions`；
普通方法继承建连时的限额、调度和出错处置，读取 `default_query_options()` 后可配合 `with_*` 仅覆盖其中一项。

- 简单查询也支持 `simple_collect_into` 和 `simple_collect_into_with`，由调用方决定是否复用结果缓冲。
  所有 `*_collect_into` 与 `Portal::fetch_into` 在成功时返回完整批次，在出错或中途取消丢弃未完成 Future 时自动清空目标缓冲，避免残留部分读取的行。

需要逐行异步挂起处理时，可调用 `Connection::query_stream` / `query_stream_with`
（或 `Transaction::query_stream` / `query_stream_with`）获取零拷贝 `RowStream`
（构造时即同步将请求发布至发送环，可经 `stream.is_finished()` 检查是否已读至流尾；未读完提前丢弃时须经 `recover_to_ready` 排空后方可复用连接），
迭代完毕后调用 `stream.finish().await` 读取 `QueryCompletion`。

## 数据类型与绑定参数

### 参数绑定与 OID 约束

- `Parameter<'a>` 对标量值采用栈上内联编码，
  对 `&str`/`&[u8]`、`JsonText`（显式通过 `as_json_parameter()` 或 `as_jsonb_parameter()` 指定目标 OID）、
  `JsonPath`（`Parameter::jsonpath` / `JsonPath::as_parameter`，零拷贝二进制 `0x01` + UTF-8）
  以及一维基础数组切片（`Parameter::int2_array`、`int4_array`、`int8_array`、`float4_array`、`float8_array`、`bool_array`、
  `text_array`、`uuid_array` / `from_uuid_slice`，以及对应一维切片的 `From<&[T]>` 与 `TypedParameter` 实现）
  直接编码至发送缓冲，省去中间容器；`&Json<T>` 与 `&Jsonb<T>` 可经 `as_parameter()`、`Parameter::from` 或 `Option<&Json<T>>`
  零中间堆分配流式直写进发送环，已验证位串、高精度数值、外部 `uuid::Uuid` 切片与预序列化 JSON 亦可通过
  `BitString::to_encoded`、`NumericView::to_encoded`、`types::encode_uuid_array` 及 `Json<T>::encode(max_bytes)` / `Jsonb<T>::encode(max_bytes)`
  预编码为带 25 字节栈内小缓冲优化的 `EncodedValue`（可经 `try_clone` 可失败复制）。
- `PgDate`、`PgTimestamp`、`PgTimestampTz` 与 `PgInterval` 统一采用含 `NegativeInfinity`、`Finite` 与 `PositiveInfinity` 的显式枚举，
  全部 6 种时间类型（含 `PgTime` 与 `PgTimeTz`）均公开 `const fn validate()` 并经 `TryFrom` 校验有限值域；
  `TsVector` 与 `TsQuery` 的二进制变体分别包装为可复制的 `BinaryTsVector<'a>` 与 `BinaryTsQuery<'a>`
  （`BinaryTsVector` 可通过 `.lexemes()` 或 `IntoIterator` 遍历词位）。
- 参数 OID 须与服务端描述的预备语句参数类型一致。例如，`text` 使用 `Parameter::from(&str)`，
  `varchar` 使用 `Parameter::varchar`，自定义类型按文本输入格式使用 `Parameter::text_raw`。
- PostgreSQL 目录引用使用对应的 `Reg*` Rust 类型（如 `RegClass(oid)`、`RegDatabase(oid)`）。
  动态处理已知二进制格式时，可用 `Parameter::binary` 显式提供 OID 与载荷。
- `Parameter::xml` 以文本格式绑定 Rust 字符串。向二进制数组或复合字段写入 XML 时，
  使用 `Parameter::binary(Oid::XML, bytes)` 并确保字节符合 XML 编码声明（省略声明时使用 UTF-8）。
- 实现 `TypedParameter` 的类型可直接绑定 `Option<T>`。SQL NULL 使用该类型的 `DEFAULT_OID` 与 `DEFAULT_FORMAT`；
  仅有文本输入函数的类型须将默认格式设为 `Format::Text`。

### 结果解码与错误处置

- 启用 `serde_json` 后，`RowView::get` 按列 OID 严格区分解码：
  `Json<T>` 仅接受 `Oid::JSON`，`Jsonb<T>` 仅接受 `Oid::JSONB`（自动剥离二进制版本字节 `0x01`）；
  两者均支持 `T` 从当前行零拷贝借用无需反转义的字符串。动态兼容两种列时可使用 `JsonText<'a>` 或 `serde_json::Value`。
- 结果解码支持 `RowView::get(idx)`、`RowView::get_by_name(name)` 与顺序游标 `RowView::cursor().decode_next()`。
- 读取已收集结果时，列解码失败仅影响本次取值。
  流式回调返回解码错误时，`OnError::DrainToReady` 会排空尚未消费的响应：
  排空成功后，事务外的空闲连接可复用，显式事务仍须依据 `transaction_status()` 决定继续执行或回滚；
  排空失败时，`Error::Cleanup` 保留两项错误，连接须退役。

## 显式事务与保存点

- 通过 `Connection::begin()`、`Connection::begin_with(TransactionOptions)`
  或 `Connection::begin_with_options(TransactionOptions, QueryOptions)` 开启显式事务，
  可独立指定隔离级别、读写模式和 `DEFERRABLE` 或 `NOT DEFERRABLE`。
  省略的属性沿用当前会话默认值。PostgreSQL 在最终属性为 `SERIALIZABLE READ ONLY DEFERRABLE` 时启用可延迟快照。
- `Transaction` 提供与 `Connection` 完全对称的事务控制、流式执行与状态观测入口：
  - **事务控制**：`savepoint[_with]`、`release_savepoint[_with]`、`rollback_to_savepoint[_with]`、
    `commit[_with]`、`rollback[_with]` 与连续事务原语 `commit_and_chain[_with]` / `rollback_and_chain[_with]`。
  - **对称流式、游标与 `COPY`**：`query_stream` / `query_stream_with`、`bind_portal` / `bind_portal_with`、
    `copy_in` / `copy_in_with` / `copy_in_prepared` / `copy_in_prepared_with`、
    `copy_out` / `copy_out_with` / `copy_out_prepared` / `copy_out_prepared_with`。
  - **共享 `Executor`、恢复与运维观测**：`Transaction` 通过 `Executor`（及同名固有方法）与 `Connection` 完整共享
    `pipeline_collect` / `pipeline_collect_into` / `pipeline_window`、`default_query_options`、`reuse_state`、
    `transaction_status`、`send_policy` / `set_send_policy`、`recover_to_ready` / `recover_to_ready_with`、
    `try_next_notification`、`prepared_statement_count`、`prepared_metadata_bytes`、`options`、
    `server_info`、`parameter_status`、`cancel_handle`、`socket_buffer_snapshot` 与 `tls_info`。
- 事务句柄未提交即被丢弃时不会在 `Drop` 中隐式发送网络包，
  而是保持连接处于 `ReuseState::Recoverable` 事务态；
  调用方可直接调用 `Connection::rollback[_with]`（或复用已预备 `PreparedTransaction` 的 `Connection::rollback_transaction[_with]`）
  显式回滚至 `ReuseState::ProtocolIdle`，或关闭丢弃连接。

使用事务句柄时，通过 `commit`、`rollback` 或两种 `*_and_chain` 方法控制事务。
若原始 SQL 自行结束事务，服务端报告空闲后，旧句柄会拒绝后续请求，流水线也会停止提交新成员。

已经发布的流水线成员仍可能执行。一个简单查询可以包含多条语句，仅在末尾报告事务状态；
同一请求自行执行 `COMMIT; BEGIN` 时，客户端无法识别中间的事务更换。

### 单往返流水线事务（`PreparedTransaction`）

当事务内的语句与参数在发起前已确定（无须根据前序语句返回结果在客户端分支决策）时，
可通过 `PreparedTransaction` 将标准三次网络往返的 `BEGIN`、业务预备语句与 `COMMIT` 合并至单次网络往返：

- 调用 `Connection::prepare_transaction()`、`prepare_transaction_with(TransactionOptions)`
  或 `prepare_transaction_with_options(TransactionOptions, QueryOptions)`
  一次性预备 `BEGIN ...`、`COMMIT` 与 `ROLLBACK` 三条命名语句；
  不再使用时调用 `close_transaction(&tx)` 或 `close_transaction_with(&tx, options)` 释放服务端语句槽位。
- 单条预备命令提供与 `Executor` 完全对称的入口（均在末尾仅附带单一 `Sync`，单响应包收尾）：
  - 无结果集命令：`execute_transaction(&tx, &stmt, params)` / `execute_transaction_with(&tx, &stmt, params, options)`；
  - 单列标量返回：`query_transaction_one(&tx, &stmt, params)` / `query_transaction_one_with`
    与 `query_transaction_opt(&tx, &stmt, params)` / `query_transaction_opt_with`；
  - 逐行借用回调：`query_transaction_for_each(&tx, &stmt, params, visitor)` / `query_transaction_for_each_with`
    （须在本方法返回 `Ok` 后再确认已提交）；
  - 拥有型集合收集：`query_transaction_collect`、`query_transaction_collect_into`、
    `query_transaction_collect_with` 与 `query_transaction_collect_into_with`。
- 多条预备语句单往返批执行：`pipeline_transaction_collect`、`pipeline_transaction_collect_with`、
  `pipeline_transaction_collect_into` 与 `pipeline_transaction_collect_into_with`
  （原地复用调用方传入的 `&mut Vec<(OwnedBatch, QueryCompletion)>` 及其内含 `OwnedBatch` 缓冲，稳态零堆分配）。
- 若 `COMMIT` 阶段触发延迟约束等服务端非致命 SQL 错误，PostgreSQL 在同一往返内自动回滚事务并回到 `ReuseState::ProtocolIdle`。
  若业务语句触发非致命 SQL 错误使连接进入 `FailedTransaction`：
  - `OnError::DrainToReady` 自动执行已预备 `ROLLBACK` 命名语句使连接恢复 `ReuseState::ProtocolIdle`；
  - `OnError::RecoverExplicitly` 不发起额外隐式往返，保留连接在 `ReadyForQuery('E')`（`ReuseState::Recoverable`），
    由调用方显式执行 `rollback_transaction[_with]`、`rollback[_with]` 或 `close_local()`；
  - `OnError::Discard` 直接将连接标记为 `DiscardOnly`。
  仅当 `BEGIN`、全部语句与 `COMMIT` 均成功提交时才返回 `Ok`。
- 本地行数、字节数或单成员结果上限在客户端读取响应阶段检查；由于 `COMMIT` 已随同一批次发出，客户端限额错误并不撤回已在服务端成功的提交。

## 双环流水线执行

单条连接可通过 `Executor::pipeline_collect`、`Executor::pipeline_collect_into`
或零拷贝流式窗口 `Executor::pipeline_window` 在同一条连接或事务上并发发送多条预备请求。

收集结果时，`pipeline_collect` 与 `pipeline_collect_into` 的 `max_result_bytes_per_member` 参数显式限制每个成员的拥有型行数据与行索引内存，
固定请求切片按实际可用成员数预留在途槽位；`pipeline_collect_into` 进一步原地复用 `&mut Vec<PipelineItemOutcome>` 及其内含 `OwnedBatch` 缓冲，稳态零堆分配。
流式回调使用调用方给出的窗口深度和单成员协议限额，`pipeline_window` 的请求源回调接收 `&mut PipelineStage<'_>` 直接向连接内部发送缓冲写入绑定参数，消除每条请求的临时参数容器分配：

- `SyncMode::PerStatement`（`PipelineOptions::per_statement`）为每条请求设置独立的 `Sync`。在隐式事务中，下一条请求可继续执行。
  在显式事务中，首个 SQL 错误会使事务进入 `FailedTransaction`；后续普通语句返回 `25P02`，直到调用方回滚事务或回到保存点。
- `SyncMode::Group`（`PipelineOptions::group`）严格限定**单组共享一次组尾 `Sync`**，保证隐式事务语义边界与调用预期完全一致：
  `pipeline_collect` 与 `pipeline_collect_into` 要求 `requests.len() <= max_inflight`（超出时在发包前直接返回 `Error::InvalidInput`）；
  `pipeline_window` 至多拉取并提交一组（达到 `max_inflight` 或请求源返回 `Pending` / `Exhausted` 时立即以一次 `Sync` 收束，
  剩余未拉取请求留给调用方自行决定后续分组）。
- `SyncMode::GroupStream`（`PipelineOptions::group_stream`）显式开启**连续流式多组批执行**：
  每组最多 `max_inflight` 项并共享一次组尾 `Sync`，一组完成后在同一窗口循环中继续拉取并提交下一组（复用列布局缓存，适合高吞吐独立只读批量点查）。
  在显式事务外连续提交跨组写入时，前一组可以先提交，随后后一组失败也无法撤销前一组；
  需要跨组写入一起提交时，应在同一显式事务中执行，并在检查所有成员结果及整次调用结果后决定提交或回滚。
- 在 `SyncMode::Group` 与 `SyncMode::GroupStream` 中，组内某条语句触发常规 SQL 错误（如唯一键冲突 `23505`）时，
  同组后续成员标记为 `Skipped`，组尾 `ReadyForQuery` 报告最新事务状态：
  - 隐式事务在组尾结束后即可发起新请求；显式事务失败后须回滚事务或回到有效保存点，才能继续执行普通语句。
  - 组内 `Completed` 事件仅表示该命令执行完毕，延迟约束检查仍可能在组尾隐式提交时失败并在收到 `ReadyForQuery` 后返回数据库错误。
  - 向上游确认持久写入前，须同时核验组内各成员结果与整组返回值；显式事务还须等到 `COMMIT` 成功。
- 在 `pipeline_window` 的行回调或成员完成回调中返回 `PipelineControl::StopAdmission`，
  会立即丢弃尚未发布的私有暂存区，绝不向服务端发出未接纳的 SQL，同时完整排空并交付所有已在途请求。

## 游标、`COPY`、异步通知与查询取消

### 游标（`Portal`）

通过 `bind_portal`（继承连接默认 `QueryOptions`）或 `bind_portal_with`（显式指定错误策略 `OnError`、完整 `QueryLimits` 与协作调度）创建命名游标，
使用 `fetch_for_each`、`fetch_collect` 或 `fetch_into` 分批拉取超大结果集（`PortalFetchLimits::validate` 校验单批行数不超过 `i32::MAX`）。

从发送绑定请求到提交关闭与同步请求，游标独占连接。中途放弃绑定或拉取，或直接丢弃活跃、已读尽的游标，均需退役连接。
下述 `RecoverExplicitly` 路径已经提交关闭与同步请求并保留本次放宽的排空限额，可继续显式排空。

- 仍有未读行或已读尽结果集时，均可调用 `close().await` 关闭游标并读到 `ReadyForQuery`。
- 发生非致命服务端 SQL 错误（如除零 `22012`）或本地回调报错、超过行数与字节限额时，严格遵循本次 `OnError` 策略：
  - `DrainToReady`：按需发送 `Close` 和 `Sync` 并排空至 `ReadyForQuery`；
  - `Discard`：不发起额外网络往返，直接将连接标为 `DiscardOnly`；
  - `RecoverExplicitly`：按需提交 `Close` 和 `Sync` 而不阻塞等待排空，`is_exhausted()` 保持 `false`（再次拉取返回 `Error::Busy`），
    可调用 `close().await` 完成同步，或丢弃游标后在连接上调用 `recover_to_ready` / `recover_to_ready_with`。

同步成功后，以 `transaction_status()` 判断下一步。服务端报告空闲时，健康连接可回池；
仍在显式事务中时，关闭游标会保留该事务，连接的 `reuse_state()` 为 `Recoverable`。
事务失败时须回滚事务或回到有效保存点，结束事务并确认连接空闲后才能回池。

### `COPY IN` / `COPY OUT`

- **上传（`COPY IN`）**：
  - 提供简单协议入口 `copy_in` / `copy_in_with` 与扩展协议预备语句入口 `copy_in_prepared` / `copy_in_prepared_with`
    （对高频重复批量导入复用已预备无参语句，仅发送 `Bind + Execute + Sync` 以跳过服务端每次重复的 SQL 词法语法解析）。
  - `CopyIn` 支持 `send`、`send_all`（按 `CopyInLimits.max_packet_bytes` 与连接 `max_request_len` 的较小值自动分片）、
    `send_batch`（零中间分配批量编码）、
    `send_buffer(&mut CopyDataBuffer)`（零拷贝移交并在刷出后回收底层缓冲容量实现循环零分配）、`send_owned(CopyDataBuffer)`、`send_stream`、`finish`、
    `send_and_finish`（将末尾 `CopyData` 与 `CopyDone` 及扩展协议 `Sync` 合并为单次连续写出）与 `abort`。
  - `info()` 返回服务端通告的 `CopyInfo`（`column_formats` 为 32 列内联的 `CopyColumnFormats`，
    无列基线可用 `CopyColumnFormats::empty()` 或 `CopyColumnFormats::EMPTY`），`is_finished()` 查询上传是否已完成收尾；
    `CopyInLimits` 在发包前预检批量分片数与单包线协议字节数。
  - 分片校验失败时可修正后重试或显式调用 `abort`；服务端在上传期间报告非致命 SQL 错误时自动补齐同步边界并提前返回；
    丢弃仍在上传的句柄时连接进入 `DiscardOnly`。
- **下载（`COPY OUT`）**：
  - 提供简单协议入口 `copy_out` / `copy_out_with` 与扩展协议预备语句入口 `copy_out_prepared` / `copy_out_prepared_with`
    （跳过服务端每次重复的 SQL 解析与查询规划），支持 `next_chunk`、`for_each_chunk`（带流式回调展开保护）、
    `collect`、复用缓冲的 `collect_into` 与 `is_finished()`。
  - 通过 `CopyOutLimits` 限制单帧线协议字节数和总载荷（发包前预检）。
    提前结束正常下载时调用 `finish().await` 校验剩余分片并读取完成标签或 SQL 错误（完成摘要的字节数仅统计已交付载荷）。
- **下载错误与丢弃语义**：
  - `copy_out` 与 `copy_out_prepared` 继承连接默认 `QueryOptions`（含调度、错误处置与排空预算），
    `copy_out_with` 与 `copy_out_prepared_with` 可为单次下载显式覆盖。
  - 下载因本地错误中止后，`DrainToReady` 自动排空，`RecoverExplicitly` 允许在句柄上调用 `finish`
    （两者均按本次 `QueryOptions::limits` 计费；取消自动排空后在同一句柄上调用 `finish` 继续使用剩余额度）。
  - 丢弃未完结下载句柄时，仅 `OnError::Discard` 标记 `DiscardOnly`；
    `OnError::DrainToReady` 与 `OnError::RecoverExplicitly` 保留 `ReuseState::Recoverable`，
    供调用方经 `recover_to_ready` / `recover_to_ready_with` 显式排空。

### 异步通知与监听器（`Listener`）

- **常规连接通知**：默认 `NotificationPolicy::Ignore` 忽略新通知；
  `KeepLatest(N)` 保留最近 `N` 条；`FailOnOverflow(N)` 在下一条无法入队时返回限额错误并退役连接。
  通过 `Executor::try_next_notification`（或 `Connection` / `Transaction` 同名固有方法）按到达顺序无网络往返取出已保留通知。
  从监听器切回连接时已有积压仍可取出，常规策略在接收下一条新通知时生效。
- **专职监听器**：
  - 空闲连接通过 `into_listener` 切换为监听模式，返回 `Result<Listener<T>, (Connection<T>, Error)>`；
    若因连接状态或既有积压超限被拒，原连接会原样归还，避免被迫丢失连接。
  - 通道名区分大小写，UTF-8 编码 1–63 字节且不含 NUL。
    `Listener` 提供 `listen` / `listen_with`、`unlisten` / `unlisten_with`、
    `unlisten_all` / `unlisten_all_with`（发出原始 `UNLISTEN *`）、
    `try_next_notification`、`next_notification` / `next_notification_with`
    （`next_notification_with` 用于指定等待通知期间穿插 `NOTICE` 与参数更新控制帧的预算及协作调度时间片）与 `into_connection`。
  - 状态与关闭入口与 `Connection` 对称，包含 `reuse_state`、`transaction_status`、`options`、`default_query_options`、`server_info`、
    `parameter_status`、`prepared_statement_count`、`prepared_metadata_bytes`、`send_policy` / `set_send_policy`、
    `trim_buffers`、`cancel_handle`、`socket_buffer_snapshot`、`tls_info`、`close` 与 `close_local`。
  - `ConnectionOptions::listener_limits` 限制等待命令确认时积压的通知条数与字节数
    （允许入队时 `max_notification_bytes` 不可为 `0`，切换前已有积压同样受限）；
    命令期间超限返回 `Error::Limit` 并退役连接，已入队通知仍可取出，直接等待读取的通知按单帧限额处理。

### 独立查询取消（`CancelHandle`）

`Executor::cancel_handle()`（含 `Connection`、`Transaction`）与 `Listener::cancel_handle()` 按引用借用取消凭证；
跨任务取消正在执行的查询时调用 `cancel_handle().cloned()` 获取拥有型句柄，支持 `cancel_tcp`、`cancel_tls` 与 `cancel_unix`。

- 取消通道发送 Wire 3.2 变长 `CancelRequest` 并等待服务端关闭独立连接；
  TLS 取消通道接受 `close_notify` 或完整记录边界上的裸 EOF，密文记录中途截断时返回 `UnexpectedEof`。
- 复用原连接前须同时等待取消调用结束并读取原查询结果（SQLSTATE `57014` 表示已取消）；取消密钥在最后一份句柄释放时自动清零。

服务端错误（`ErrorResponse`）与诊断提示（`NoticeResponse`）的单帧载荷受 `WireLimits::max_diagnostic_bytes` 限制，
超限时返回 `Error::DiagnosticLimit` 并退役连接。整个操作的截止时间由应用通过 Compio 定时器显式控制。

## 连接状态与底层 `protocol` 模块

- 任何错误发生后，连接是否可继续复用始终以 `Executor::reuse_state()` 为准：
  `ProtocolIdle` 可立即复用；`Recoverable` 时用 `recover_to_ready()` / `recover_to_ready_with()` 排空残留响应；
  带有未结束事务的连接须先结束事务才能回池；`DiscardOnly` 的连接须关闭并新建。
- 连接健康、没有待发送数据、待收响应、活动 `COPY` 或未同步命名游标（`Portal`）时，`Connection::close` 发送 `Terminate`，
  TLS 连接将加密 `Terminate` 与 `close_notify` 合并写出（显式事务仍打开时也可按此流程断开，服务端会回滚未提交事务）。
  - 若服务端已处理终止请求并先断开，最后写出 TLS 控制字节时的 `BrokenPipe`、`ConnectionReset` 或 `NotConnected` 视为正常收尾；
    其他 TLS 编码、预算、写入和套接字关闭错误返回给调用方，两步均失败时由 `Error::Cleanup` 保留。
  - 不满足上述条件、发送 `Terminate` 失败或调用方显式选择 `close_local` 时，客户端直接撤销在途 I/O 并关闭本地套接字。
- 若需要自行编解码 PostgreSQL 3.2 帧，可直接引入 `compio_postgres::protocol`：
  - 零拷贝解析：`parse_frame`、`parse_backend`、`parse_command_tag`。
  - 对称前端编码：`encode_startup`、`encode_simple_query`、`encode_parse`、`encode_describe_statement`、
    `encode_describe_portal`、`encode_bind`、`encode_execute`、`encode_close_statement`、`encode_close_portal`、
    `encode_flush`、`encode_sync`、`encode_copy_*`、`encode_terminate` 等。
- 启用可选 `diagnostics` 特性后，可通过 `compio_postgres::diagnostics::{Counters, snapshot}`
  （配合基线常量 `Counters::ZERO` 或 `const fn Counters::zero()`）读取当前线程内部计数快照。
