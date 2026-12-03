# 使用指南

本文集中介绍 `compio-postgres` 的连接配置、认证策略、共享执行契约、显式事务、
双环流水线、游标、`COPY`、异步通知及底层协议原语（完整可运行示例见 [examples/basic.rs](../examples/basic.rs)）。

## 传输与建连

所有建连配置均要求显式给出认证策略、套接字策略与资源限额；认证策略与 TLS 协议升级绝不静默降级，
仅在显式配置 `ReceiveMode::PreferMultishot` 时按契约在不支持该能力的平台上回退为单次接收。

| 传输方式 | 连接入口 | 平台支持 | 典型场景 |
| --- | --- | --- | --- |
| 明文完成式 TCP | `Connection::connect_tcp` | 全平台 | 可信内网服务，使用所属 Compio runtime 的 I/O 驱动 |
| 全平台无缓冲 TLS | `Connection::connect_tls` | 全平台（启用 `tls` 或 `tls-custom`） | 跨可用区或公网加密传输，支持 `SSLRequest` 与直连 ALPN |
| Unix 域套接字完成式 | `Connection::connect_unix` | Unix | 同机低延迟数据库访问 |
| 乐观就绪式 TCP / Unix | `Connection::connect_tcp_readiness`、`Connection::connect_unix_readiness` | Unix | 非阻塞快路径直写直读，遇到 `WouldBlock` 才登记就绪等待 |
| 乐观就绪式 TLS | `Connection::connect_tls_readiness` | Unix（启用 `tls` 或 `tls-custom`） | 同一 `rustls` 状态机，套接字遇到 `WouldBlock` 时登记就绪等待 |

### 套接字与资源配置

- `TcpOptions` 控制 `TCP_NODELAY`、`SendPolicy`、`TcpKeepalive` 以及建连前设置的 `SO_RCVBUF`/`SO_SNDBUF`（Unix 域套接字亦通过 `UnixConfig::with_send_policy` 配置发送策略）：
  - `TcpOptions::low_latency()`（`SendPolicy::BeforeBufferedRead`）适合单在途点查、慢查询与高 RTT 交互；
  - `TcpOptions::high_throughput()`（`SendPolicy::CoalesceBuffered`）适合高深度持续流水线（运行期可通过 `set_send_policy` 动态切换；发送合并水位与机制见[性能架构与调优指南](performance.md#发送缓冲与流水线在途环)）；
  - 显式设置任一 TCP 缓冲时，`Connection::socket_buffer_snapshot()` 返回两项内核实际生效值；两项均由系统管理时返回 `None`。
- `ReceiveMode` 与 `with_receive_mode` 跨平台无条件可用（默认 `ReceiveMode::SingleShot`），无需业务代码加 `#[cfg]` 分支：
  - Linux 完成式连接（`connect_tcp`、`connect_unix`、`connect_tls`）设置 `ReceiveMode::PreferMultishot` 后，优先启用 `io_uring` 多发射接收；
  - 非 Linux 完成式连接按契约回退为单次接收，而就绪式入口（`connect_*_readiness`）会在打开套接字前直接拒绝 `PreferMultishot`（详情见[多发射接收与回退条件](performance.md#线性紧凑接收与-linux-io_uring-多发射接收)）。
- 长时间空闲或处理完超大响应后，可调用 `Connection::trim_buffers()` 主动收缩连接内部收发缓冲至配置基线，避免大报文峰值容量长期驻留内存。
- 启动参数的长度、NUL、重复键和认证策略中的本地约束在打开套接字前校验。启动包按实际长度一次编码，发送完成或终止后清零。
- `ConnectionOptions::internet_service()` 提供面向互联网短查询服务的推荐起点，
  包含 `WireLimits::standard()`、`StatementLimits::standard()`、`QueryLimits::short_queries()`、协作调度与 `OnError::DrainToReady`。
- `ConnectionOptions`、`TcpOptions`、`TcpKeepalive`、`UnixConfig`、`TlsOptions`、`TransactionOptions`、`QueryOptions`、`PipelineOptions` 与 `PrepareSpec`
  均提供对称的 `with_*` 链式配置方法，可在推荐基线上按项覆写。

预备、关闭语句、订阅命令和 COPY 使用连接的 `query_limits.max_control_messages`；
游标的绑定、拉取、关闭及出错排空使用单次传入的 `QueryOptions::limits.max_control_messages`。
大量 `NOTICE` 属于预期行为时，可在建连前提高这项预算；管理命令超限返回 `Error::Limit`，该连接进入 `DiscardOnly`。

计费规则如下：
- 命令应答、行描述、`NOTICE`、常规连接期间的异步通知及参数更新计入预算（专职 `Listener` 订阅命令期间的异步通知改由 `ListenerLimits` 单独限额，不计入 `max_control_messages`）。
- `DataRow`、`CopyData`、`ReadyForQuery` 以及首条非致命 `ErrorResponse` 不计（避免满额后丢失数据库错误诊断，重复错误帧与 `CopyIn::abort` 预期的 `CopyFail` 中止确认帧仍受预算约束）。
- 批量预备及批量关闭按成员独立计数；一次 COPY 从方向确认到结束标签累计，跨越多次发送和读取。

### TLS 1.3 后量子策略与自定义加密后端

- 全库统一固定启用 TLS 1.3。默认 `tls` 特性使用 `aws-lc-rs` 加密后端，提供三档显式安全策略 `TlsSecurityPolicy`：
  1. `TlsSecurityPolicy::PostQuantumKem`（默认）：密钥交换仅允许纯格密码 `MLKEM1024` 与 `MLKEM768`（禁绝一切经典与混合椭圆曲线），对称加密仅允许 256 位 AEAD 套件（`TLS13_AES_256_GCM_SHA384`、`TLS13_CHACHA20_POLY1305_SHA256`），证书链与客户端私钥同时接受 `ML-DSA-87`/`65`/`44` 与传统 X.509 算法。可直接调用 `TlsConfig::from_ca_pem`、`from_ca_der`、`from_ca_certificates` 构造默认配置，对原版 PostgreSQL 19（配置 `ssl_groups = 'MLKEM1024:MLKEM768'`）开箱即用并支持 `SCRAM-SHA-256-PLUS` 通道绑定。
  2. `TlsSecurityPolicy::PurePostQuantum`：在 `PostQuantumKem` 基础上进一步强制服务端证书链、握手签名验证及 `with_client_identity_pem` / `with_client_identity_der` 客户端双向认证私钥仅允许 `ML-DSA-87`/`65`/`44`（拒绝一切传统证书与私钥）。注：OpenSSL 3.5.0–3.5.9 的 `SSL_use_cert_and_key` 对动态后量子签名算法存在空指针缺陷，原版 PostgreSQL 19 在服务端直接加载 `ML-DSA` 证书会触发 `libssl` 崩溃；前置 `rustls` / BoringSSL / Envoy 等 TLS 1.3 终结网关或待上游 OpenSSL 修复后，可通过 `from_ca_*_with_provider(TlsSecurityPolicy::PurePostQuantum.crypto_provider(), ...)` 启用全链路纯后量子证书校验。
  3. `TlsSecurityPolicy::HybridPostQuantum`：密钥交换允许 `X25519MLKEM768`、`SECP256R1MLKEM768`、`MLKEM1024`、`MLKEM768`（仍禁止回退至纯经典椭圆曲线），供对接尚未启用纯 `MLKEM1024` 的过渡网关时显式选用。
- 如需自定义 FIPS 或第三方加密后端，可关闭默认特性并启用 `tls-custom`，
  PEM、单张 DER 和多张 DER 分别使用 `from_ca_pem_with_provider`、`from_ca_der_with_provider` 和
  `from_ca_certificates_with_provider` 注入 `Arc<CryptoProvider>`。
- `TlsOptions::direct()`（`TlsNegotiation::Direct`）省略 `SSLRequest` 往返，直接发起 TLS 1.3 握手并严格校验 ALPN `"postgresql"`；
  连接建立后可通过 `Connection::tls_info` 检查实际协商密码套件、密钥交换组（`NamedGroup`）与通道绑定可用性。
- 在 Unix 平台上，还可调用 `Connection::connect_tls_readiness` 以非阻塞乐观就绪 I/O 驱动同一套无缓冲 TLS 1.3 状态机，
  享有与 `connect_tcp_readiness` 相同的快路径直写直读优势与完整的后量子握手及通道绑定语义。

## 认证与启动握手

`AuthenticationPolicy` 支持五种显式策略：

1. `AuthenticationPolicy::scram_sha256`：使用标准 `SCRAM-SHA-256`。
2. `AuthenticationPolicy::scram_sha256_plus`：强制 `SCRAM-SHA-256-PLUS` 并验证 RFC 5929 `tls-server-end-point` 通道绑定，拒绝降级（无独立传统哈希摘要的纯后量子 `ML-DSA` 或 `Ed25519` 证书按 RFC 5929 不支持该机制，请使用 `scram_sha256_auto` 或 `scram_sha256`）。
3. `AuthenticationPolicy::scram_sha256_auto`：TLS 通道绑定可用且服务端通告 `-PLUS` 时优先升级，否则使用 `SCRAM-SHA-256`（对纯后量子 `ML-DSA` 证书与支持通道绑定的传统证书均可安全自适应）。
4. `AuthenticationPolicy::oauth_bearer` / `oauth_bearer_with_endpoint`：
   通过 TLS 发送 OAuth 2.0 bearer token（RFC 7628），收到错误挑战时回复单字节 `0x01`。
5. `AuthenticationPolicy::AllowAuthenticationOk`：仅允许无挑战的直接通过（如 Unix peer 或 mTLS 证书认证）。

三种 SCRAM 策略均在派生密钥前按 RFC 4013 尝试 SASLprep 规范化。
若 SASLprep 拒绝输入，则按 PostgreSQL 的规则使用密码原有的 UTF-8 字节。

连接使用 UTF8 编解码文本；若会话将 `client_encoding` 改为其他编码，当前操作失败且连接必须丢弃。

握手完成后，可通过 `Connection::server_info()` 读取服务端版本（`server_version()`）、编码（`client_encoding()`）与后端 PID，
并经 `Connection::parameter_status(name)` 或 `server_info().parameters`（`SessionParameters`）零往返、零分配查询已缓存的运行时参数（例如 `in_hot_standby`、`TimeZone`、`server_encoding`）。

`ConnectionOptions::session_limits` 控制启动握手总帧数、整个会话的参数键数，以及键名与当前值的 UTF-8 总字节数；服务端更新同名参数时，以新值替换旧值并重新计量。
超限会返回 `Error::Limit`，握手失败或现有连接进入 `DiscardOnly`；启动期服务端报告的错误保留其原始诊断。

## 共享 `Executor` 与查询接口

`Connection<T>` 与 `Transaction<'_, T>` 共同实现 `Executor` trait，
业务层应优先围绕 `&mut impl Executor` 编写数据访问函数：

- `prepare` / `prepare_with` / `prepare_batch` / `close_statement` / `close_statements`：
  管理命名与未命名预备语句；`close_statement` 在常规态与 `FailedTransaction` 下均可正常执行。
  命名语句和当前无名语句共享元数据预算（含参数 OID、列布局及逐列格式）；无名预备语句在下次无名 Parse、简单查询或显式关闭后失效，命名预备若在登记或清理前取消 Future，连接进入 `DiscardOnly`。
- `query_one` / `query_opt`：单列单行与单列至多一行标量快路径。
- `query_for_each`：零拷贝逐行借用回调，带流式回调展开保护，适合流式聚合与直接序列化输出。
- `query_collect` / `query_collect_into`：
  收集到拥有型 `OwnedBatch<A>`；重复传入同一个 `OwnedBatch` 配合 `AllocationPolicy::Fixed` 可在稳态下消除缓冲重分配。
- `pipeline_collect` / `pipeline_window`：在单条连接或事务上并发提交多条预备请求（详见[双环流水线执行](#双环流水线执行)）。
- `execute` 执行预备命令，`simple_execute` 可执行单句 DDL 或会话命令。
- `simple_collect` 允许在一次简单查询中发送多条 SQL，成功时行、列布局和完成标签都来自最后一条语句（如 `SELECT 1; SELECT 2` 只返回值 `2` 的一行，末句为 `SET` 时返回空结果与 `SET` 标签）。
  任一语句出错时返回错误，前面语句读取的行与字节同样计入整条请求的限额。

泛型业务函数、连接和事务可通过同一组 `*_with` 方法为单次执行选择 `QueryOptions`；普通方法继承建连时的限额、调度和出错处置，读取 `default_query_options()` 后可配合 `with_*` 仅覆盖其中一项。

简单查询也支持 `simple_collect_into` 和 `simple_collect_into_with`，由调用方决定是否复用结果缓冲。
收集方法成功时才得到完整结果；出错或取消时缓冲中可能留有本次已读取的行。

需要逐行异步挂起处理时，可调用 `Connection::query_stream` / `query_stream_with`（或 `Transaction::query_stream` / `query_stream_with`）获取零拷贝 `RowStream`，
迭代完毕后调用 `stream.finish().await` 读取 `QueryCompletion`。

## 数据类型与绑定参数

### 参数绑定与 OID 约束

- `Parameter<'a>` 对标量值采用栈上内联编码，
  对 `&str`/`&[u8]`、`JsonText`、`JsonPath`（`Parameter::jsonpath` / `JsonPath::as_parameter`）
  以及 1D 基础数组切片（`Parameter::int4_array`、`Parameter::int8_array`、`Parameter::text_array`、`Parameter::uuid_array` 等）
  直接编码至发送缓冲，省去中间容器；已验证位串可通过 `BitString::to_encoded` 编码为 `EncodedValue`。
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

- 通过 `Connection::begin()` 或 `Connection::begin_with(TransactionOptions)` 开启显式事务，
  可独立指定隔离级别、读写模式和 `DEFERRABLE` 或 `NOT DEFERRABLE`。
  省略的属性沿用当前会话默认值。PostgreSQL 在最终属性为 `SERIALIZABLE READ ONLY DEFERRABLE` 时启用可延迟快照。
- `Transaction` 提供与 `Connection` 完全对称的事务控制、流式执行与状态观测入口：
  - **事务控制**：`savepoint`、`release_savepoint`、`rollback_to_savepoint`、`commit`、`rollback` 与连续事务原语 `commit_and_chain` / `rollback_and_chain`。
  - **对称流式、游标与 `COPY`**：`query_stream` / `query_stream_with`、`bind_portal` / `bind_portal_with`、`copy_in` / `copy_in_with`、`copy_out` / `copy_out_with`。
  - **共享 `Executor` 与恢复入口**：`pipeline_collect` / `pipeline_window`、`default_query_options`、`reuse_state`、`transaction_status`、`send_policy` / `set_send_policy` 与 `recover_to_ready` / `recover_to_ready_with`。
  - **连接元数据与运维观测**：`try_next_notification`、`prepared_statement_count`、`prepared_metadata_bytes`、`options`、`server_info`、`parameter_status`、`cancel_handle`、`socket_buffer_snapshot` 与 `tls_info`。
- 事务句柄未提交即被丢弃时不会在 `Drop` 中隐式发送网络包，
  而是保持连接处于 `ReuseState::Recoverable` 事务态，由调用方显式决定回滚或丢弃连接。

使用事务句柄时，通过 `commit`、`rollback` 或两种 `*_and_chain` 方法控制事务。
若原始 SQL 自行结束事务，服务端报告空闲后，旧句柄会拒绝后续请求，流水线也会停止提交新成员。

已经发布的流水线成员仍可能执行。一个简单查询可以包含多条语句，仅在末尾报告事务状态；
同一请求自行执行 `COMMIT; BEGIN` 时，客户端无法识别中间的事务更换。

## 双环流水线执行

单条连接可通过 `Executor::pipeline_collect` 或零拷贝流式窗口 `Executor::pipeline_window` 在同一条连接或事务上并发发送多条预备请求。

收集结果时，`pipeline_collect` 的最后一个参数显式限制每个成员的拥有型行数据与行索引内存，固定请求切片按实际可用成员数预留在途槽位。
流式回调使用调用方给出的窗口深度和单成员协议限额，`pipeline_window` 的请求源回调接收 `&mut PipelineStage<'_>` 直接向连接内部发送缓冲写入绑定参数，消除每条请求的临时参数容器分配：

- `SyncMode::PerStatement`（`PipelineOptions::per_statement`）为每条请求设置独立的 `Sync`。在隐式事务中，下一条请求可继续执行。
  在显式事务中，首个 SQL 错误会使事务进入 `FailedTransaction`；后续普通语句返回 `25P02`，直到调用方回滚事务或回到保存点。
- `SyncMode::Group`（`PipelineOptions::group`）严格限定**单组共享一次组尾 `Sync`**，保证隐式事务语义边界与调用预期完全一致：
  `pipeline_collect` 要求 `requests.len() <= max_inflight`（超出时在发包前直接返回 `Error::InvalidInput`）；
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
使用 `fetch_for_each` 或 `fetch_into` 分批拉取超大结果集（`PortalFetchLimits::validate` 校验单批行数不超过 `i32::MAX`）。

从发送绑定请求到提交关闭与同步请求，游标独占连接。中途放弃绑定或拉取，或直接丢弃活跃、已读尽的游标，均需退役连接。
下述 `RecoverExplicitly` 本地错误路径已经提交关闭与同步请求，可继续显式排空。

- 仍有未读行或已读尽结果集时，均可调用 `close().await` 关闭游标并读到 `ReadyForQuery`。
- 发生非致命服务端 SQL 错误（如除零 `22012`）时，各种 `OnError` 策略都会发送 `Close` 和 `Sync`，并排空至 `ReadyForQuery`。
- 本地回调报错或超过行数、字节限额时，`DrainToReady` 自动关闭并同步，`Discard` 将连接标为 `DiscardOnly`。
  使用 `RecoverExplicitly` 时，`is_exhausted()` 保持 `false`，再次拉取返回 `Error::Busy`。
  可调用 `close().await` 完成同步，或丢弃游标后在连接上调用 `recover_to_ready` / `recover_to_ready_with`。

同步成功后，以 `transaction_status()` 判断下一步。服务端报告空闲时，健康连接可回池；
仍在显式事务中时，关闭游标会保留该事务，连接的 `reuse_state()` 为 `Recoverable`。
事务失败时须回滚事务或回到有效保存点，结束事务并确认连接空闲后才能回池。

### `COPY IN` / `COPY OUT`

- **上传（`COPY IN`）**：
  - `copy_in` / `copy_in_with` 支持 `send`、`send_all`（按限额与流式步长自动分片）、`send_batch`（零中间分配批量编码）、
    `send_owned(CopyDataBuffer)`（实现 `std::io::Write` 且预留 5 字节协议头）、`send_stream`、`finish`、`finish_with`（末帧 `CopyData` 与 `CopyDone` 合并提交）与 `abort`。
  - `info()` 返回服务端通告的 `CopyInfo`（`column_formats` 为 32 列内联的 `CopyColumnFormats`）；
    `CopyInLimits` 在发包前预检批量分片数与单包线协议字节数。
  - 分片校验失败时可修正后重试或显式调用 `abort`；服务端在上传期间报告 SQL 错误时发送操作可提前返回；
    丢弃仍在上传的句柄时连接进入 `DiscardOnly`。
- **下载（`COPY OUT`）**：`copy_out` / `copy_out_with` 支持 `next_chunk`、`for_each_chunk`（带流式回调展开保护）与 `collect`。
  通过 `CopyOutLimits` 限制单帧线协议字节数和总载荷（发包前预检）。
  提前结束正常下载时调用 `finish().await` 校验剩余分片并读取完成标签或 SQL 错误（完成摘要的字节数仅统计已交付载荷）。
- **下载错误与丢弃语义**：
  - `copy_out(sql, limits)` 继承连接默认 `QueryOptions`（含调度、错误处置与排空预算），`copy_out_with(sql, limits, options)` 可为单次下载显式覆盖。
  - 下载因本地错误中止后，`DrainToReady` 自动排空，`RecoverExplicitly` 允许在句柄上调用 `finish`
    （两者均按本次 `QueryOptions::limits` 计费；取消自动排空后在同一句柄上调用 `finish` 继续使用剩余额度）。
  - 丢弃未完结下载句柄时，仅 `OnError::Discard` 标记 `DiscardOnly`；
    `OnError::DrainToReady` 与 `OnError::RecoverExplicitly` 保留 `ReuseState::Recoverable`，供调用方经 `recover_to_ready` / `recover_to_ready_with` 显式排空。

### 异步通知与监听器（`Listener`）

- **常规连接通知**：默认 `NotificationPolicy::Ignore` 忽略新通知；
  `KeepLatest(N)` 保留最近 `N` 条；`FailOnOverflow(N)` 在下一条无法入队时返回限额错误并退役连接。
  通过 `Connection::try_next_notification`（或 `Transaction::try_next_notification`）按到达顺序无网络往返取出已保留通知。
  从监听器切回连接时已有积压仍可取出，常规策略在接收下一条新通知时生效。
- **专职监听器**：
  - 空闲连接通过 `into_listener` 切换为监听模式，返回 `Result<Listener<T>, (Connection<T>, Error)>`；
    若因连接状态或既有积压超限被拒，原连接会原样归还，避免被迫丢失连接。
  - 通道名区分大小写，UTF-8 编码 1–63 字节且不含 NUL。
    `Listener` 提供 `listen`、`unlisten`、`unlisten_all`（发出原始 `UNLISTEN *`）、
    `try_next_notification`、`next_notification` 与 `into_connection`。
  - 状态与关闭入口与 `Connection` 对称，包含 `reuse_state`、`transaction_status`、`options`、`server_info`、
    `parameter_status`、`prepared_statement_count`、`prepared_metadata_bytes`、`send_policy` / `set_send_policy`、
    `trim_buffers`、`cancel_handle`、`socket_buffer_snapshot`、`tls_info`、`close` 与 `close_local`。
  - `ConnectionOptions::listener_limits` 限制等待命令确认时积压的通知条数与字节数
    （允许入队时 `max_notification_bytes` 不可为 `0`，切换前已有积压同样受限）；
    命令期间超限返回 `Error::Limit` 并退役连接，已入队通知仍可取出，直接等待读取的通知按单帧限额处理。

### 独立查询取消（`CancelHandle`）

`Connection::cancel_handle()` 与 `Transaction::cancel_handle()` 按引用借用取消凭证；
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
- 连接健康、没有待发送数据、待收响应、活动 `COPY` 或未同步命名游标（`Portal`）时，`Connection::close` 先发送 `Terminate`，TLS 连接随后发送 `close_notify`（显式事务仍打开时也可按此流程断开，服务端会回滚未提交事务）。
  - 若服务端已处理终止请求并先断开，最后写出 TLS 控制字节时的 `BrokenPipe`、`ConnectionReset` 或 `NotConnected` 视为正常收尾；
    其他 TLS 编码、预算、写入和套接字关闭错误返回给调用方，两步均失败时由 `Error::Cleanup` 保留。
  - 不满足上述条件、发送 `Terminate` 失败或调用方显式选择 `close_local` 时，客户端直接撤销在途 I/O 并关闭本地套接字。
- 若需要自行编解码 PostgreSQL 3.2 帧，可直接引入 `compio_postgres::protocol`：
  - 零拷贝解析：`parse_frame`、`parse_backend`、`parse_command_tag`。
  - 对称前端编码：`encode_startup`、`encode_simple_query`、`encode_parse`、`encode_describe_statement`、
    `encode_describe_portal`、`encode_bind`、`encode_execute`、`encode_close_statement`、`encode_close_portal`、
    `encode_flush`、`encode_sync`、`encode_copy_*`、`encode_terminate` 等。
