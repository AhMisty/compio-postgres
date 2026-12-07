# PostgreSQL 客户端对照基准

在两台独立的 Linux 主机（私网 TCP / TLS）或严格物理核隔离的同机 Unix 域套接字上，测量单个物理核能驱动的 PostgreSQL 吞吐与延迟。
每份报告对应一次运行，复核所需的输入包括二进制摘要、硬件与数据库快照、逐轮计数和两端时序。
压测结果按独立批次目录归档（目录契约、`v0.3.1` 双机私网与同机 UDS 全量实测汇总表、316 张图表及全链路微架构与物理瓶颈归因见[结果归档与实测汇总](results/README.md)；
本地直跑或分批生成的其他 `results/<run-id>/` 子目录默认由 Git 忽略，仅在正式战役复核封存后显式发布）；
复测使用新建的计划、构建指纹及独立的结果目录。

## 工作负载与样本单位

| 阶段 | 一条观测的含义 | 范围 |
| --- | --- | --- |
| `read` | 提交至取得一行、一列 `int4` 主键点查结果 | 热键、独占连接、池和服务（`D=1`）；支持流水线的客户端另测 `D=64`（可按 `READ_CONFIGS` 扩展 `D=8/256`） |
| `group_batch` | 组内每个成员从提交至结果交付 | 单次同步的批处理，`D=64、256` |
| `write` | 开始事务至更新并提交成功（标准 3 往返） | 持久表、独立写键域、相同逻辑更新与返回列 |
| `tx_pipeline` | 单往返流水线事务提交至取得更新结果与提交确认 | 与 `write` 相同的持久表、键域与 `UPDATE ... RETURNING`，将 `[BEGIN, UPDATE, COMMIT, Sync]` 合并为单次网络往返（独立阶段，不与 3 往返 `write` 混表） |
| `tls` | 已建立 TLS 连接上的一次点查 | TLS 1.3、CA 和主机名校验，含完成式与 Linux `io_uring` 多发射，`D=1、64` |
| `tls_connect` | 新建 TCP 连接至通过 TLS 与 SCRAM 认证的驱动就绪，或 ORM 完成其初始化 | 每条连接只建一次。驱动与 ORM 分表比较，关闭在单样本延迟窗口之外 |
| `copy_in` | 单样本单位为已提交导入行（`committed_row`，与 `copy_out` 对齐）；分位延迟按整批真实提交耗时观测统计 | 默认每批 1,000 行，每行含 64 字节文本段 |
| `copy_out` | 单样本单位为已交付导出行（`delivered_row`）；分位延迟按发起至首行或相邻两行的交付间隔观测统计 | 读取同一持久夹具的 id、tag、payload 三列；默认 200,000 行，校验行数与载荷字节 |
| `concurrency` | 提交租借或派发请求至取得结果，包含排队 | 默认 16 连接，`K=64、256`（可按 `CONC_CONFIGS` 扩展 `K=16/1024`）；独占（`D=1`）与多路复用（`D=64`）分别汇总 |

点查表有 20 万条记录，查询固定热主键。写入使用 `BEGIN`、按主键更新并返回两列、`COMMIT`。
各组使用[同一条 UPDATE](go-pgx-client/write.sql)，依次绑定余额增量（`int8`）、版本增量（`int4`）和主键（`int4`），返回更新后的余额和版本。

测试核对 Diesel 原生更新表达式生成的 SQL 与绑定顺序。
Diesel 2.4 的 `UpdateStatement` 禁用预备语句缓存，`diesel-async` 0.10 每次更新都会执行一次 `Parse`，该往返计入事务时延。

ORM 点查采用原生查询与绑定。稳态 TLS 点查的握手和认证发生在预热前，各驱动使用其支持的 SCRAM 机制。
汇总表的 `wire_request` 与 `tls_auth_policy` 列明示各适配器的请求版本与认证策略，服务端版本另行记录：

- 本库、`zero-postgres`、`pgx` 与使用 `libpq 19` 的同步 Diesel COPY 请求 Wire 3.2；
- 当前锁定的 `tokio-postgres`（含跨运行时桥接 `compio-bridge`）、同步 `postgres` 与 `diesel-async`
  经 `postgres-protocol` 请求 3.0，`SQLx` 与 `SeaORM` 经 `SQLx` 请求 3.0。
- 若驱动未暴露协商结果，报告注明请求版本与观测限制；PG 19 服务端本身不足以判定每条连接实际使用 3.2。

矩阵覆盖 Compio 生态内全部代表性接入路径（本库的完成式、Linux `io_uring` 多发射、`LocalPool`、`BatchDispatcher`、`BatchRing` 与 `PreparedTransaction`，
同生态原生异步驱动 `zero-postgres`，外部通用连接池 `compio-pool + compio-postgres`，`compio + tokio-postgres` 有界通道桥接，
`compio + 同步 postgres` 阻塞适配），以及跨生态基准（`tokio-postgres` 的线程本地与多线程运行时、
`deadpool`、`SQLx`、`diesel-async`、`SeaORM` 与 Go `pgx`）。
各阶段的客户端、深度、并发、预热和轮次以 [run-all.sh](run-all.sh) 为准。
无逐次完成延迟的 CLI 汇总值无法参与尾延迟比较。

`compio-multishot` 表示请求多发射接收。缓冲池不可用、资源忙或接收结束时，驱动可退回普通接收。
常规吞吐、系统调用与分配计数描述该配置的整体表现。

| 适配器 | D>1 点查 | 写事务、TLS 点查 | COPY | 排队延迟 |
| --- | --- | --- | --- | --- |
| 本库 | 连接流水线、批环及派发器；`compio-group`（`SyncMode::GroupStream`）单列 | 完成式与多发射；3 往返 `Transaction` 与独立 1 往返 `PreparedTransaction`（`compio-tx-pipeline`） | 直连 TCP/UDS，预备语句扩展协议流式收发 | 本地 worker 分片池（`LocalPool`）与批派发器（`BatchDispatcher`） |
| compio-pool + 本库 | 不支持连接内多路复用（独占租借 D=1） | 经 `compio_pool::Pool` 租借本库连接执行 3 往返写事务与 TLS 点查 | — | 外部通用 `compio-pool`（每 worker 预热固定连接并关闭借出探活与周期轮换） |
| zero-postgres (compio) | `Pipeline` 逐语句 `Sync`（`zero-compio:64`）与单 `Sync` 组批（`zero-compio-group`） | 原生 `compio` 流上的 3 往返事务、独立 1 往返 `tx_pipeline`（`zero-compio-tx-pipeline`）、TLS 点查与建连 | — | `zero_postgres::compio::Pool`（`zero-compio-pool`） |
| compio + tokio-postgres 桥接 | `compio` worker 任务经有界通道向后台 `tokio-postgres` 连接协程提交，协程内 `FuturesUnordered` 保持 `D` 在途 | 桥接 3 往返写事务、稳态 TLS（D=1/64）与 TLS 建连 | — | 有界通道独占排队（D=1）与多路复用排队（D=64） |
| compio + 同步 postgres | 独占阻塞连接，每连接 D=1（预创建任务，1:1 场景直持连接句柄） | 阻塞连接的持久事务与 TLS 点查 | 同步 postgres 的 COPY 读写接口 | 阻塞连接池、租借与任务切换 |
| tokio-postgres | 多线程与线程本地运行时；每连接常驻 `D` 任务共享 `Client`（复用起始时钟单次判定截止，共享批量原子配额） | 两种运行时及 `deadpool` | 直连，两种运行时 | `deadpool`、两种多路复用模式 |
| SQLx | 当前单连接借用模型为 D=1 | 直连和 `PgPool`（`pool.acquire()` 借还） | 直连流接口 | `PgPool` |
| Diesel | 直连 `AsyncPgConnection`，每连接 D 个常驻任务并发轮询点查 | 点查及稳态 TLS 支持 D>1，写事务独占连接 | `diesel-sync-copy` 使用同步 Diesel 和 libpq 原生 COPY | `diesel-async` + `deadpool` 连接池 |
| SeaORM | 独占连接 D=1（基于内置 SQLx `PgPool`） | ORM 查询、TLS 与显式 `begin/commit` 事务 | `seaorm-sqlx-copy` 从公开池接口长持一条 SQLx 连接流式读写 | SeaORM 连接池（SQLx `PgPool`） |
| pgx | `pgconn` 常驻流水线（`SendQueryStatement`，D=1 与 D>1 均跳过 `[]any` 装箱）与单 Sync 组批（`pgx-group` / `pgx-batch`） | 直连、`pgxpool` 与独立 1 往返 `tx_pipeline`（`pgx-tx-pipeline`） | 直连 `CopyFrom` / `CopyTo` | `pgxpool`、按连接分片通道的多路复用（`pgx-mux` / `pgx-mux-drain`） |

### 适配器对齐口径与架构边界

- **排队与组批边界**：
  - 池的排队观察止于调用者收到结果，批处理分别记录每个成员的完成时刻。
  - 多路复用赛道（`tokio-mux`、`tokio-tpc-mux`、`compio-bridge`、`pgx-mux` 与 `pgx-mux-drain`）均按任务编号静态分片到各条连接（`task_id % conns`），
    与 `compio-service` 按连接分配 `BatchDispatcher` 的路由模型同构且逐语句发送 `Sync`：`pgx-mux` 每收到一个完成即可补入请求，
    `pgx-mux-drain` 等待当前批次全部完成再接纳下一批。
  - `zero-postgres` 的 `Conn::pipeline` 由 `ExtendedQueryHandler` 按显式 `p.sync().await` 划分扩展协议同步点：
    `zero-compio:64` 在连续滑动窗口内为每条 `p.exec(...)` 紧跟一次 `p.sync().await`（与 `compio`、`tokio`、`pgx`
    逐语句 `Sync` 同口径），而单 `Sync` 组批赛道由 `compio-group`（`SyncMode::GroupStream`）对等对比
    `zero-compio-group`（每组 `D` 条 `p.exec(...)` 共享组尾单次 `p.sync().await`；因上游 `zero-postgres 0.12.0` 的
    `compio::stream::Stream::fill_buf` 直接将非空 `Vec<u8>` 传入 `TcpStream::read` 而不切分未初始化尾部，单批响应超过 `8 KiB`
    并跨 TCP 分段拆分 5 字节消息头时会从偏移 `0` 覆写残留头字节，默认矩阵仅纳入 `D=64`）、
    `pgx-group`（常驻 `pgconn` 流水线每组一次 `Sync`）与 `pgx-batch`（`pgx.Batch` 预分配复用）。
  - 单往返流水线写事务赛道（`tx_pipeline`）对等对比本库 `PreparedTransaction`（`compio-tx-pipeline`）、
    `zero-postgres` `conn.pipeline`（`zero-compio-tx-pipeline`）与 Go `pgconn.Pipeline`（`pgx-tx-pipeline`），
    与标准 3 往返 `write` 阶段完全隔离。
  - 上游 `zero-postgres` 在编译期启用 `compio-tls` 后会对所有 TCP 连接无条件发送 `SSLRequest`；`build.sh` 将其分别编译为纯明文 `compare-zero-compio`
    （不带 `compio-tls`，TCP 明文零 `SSLRequest`）与加密专用 `compare-zero-compio-tls`，消除隐式握手往返偏差。
- **连接池、共享配额与事务策略**：
  - 稳态池复用已预热的连接，在配置允许的池实现中关闭按连接年龄主动轮换与后台/借出探活往返
    （例如 `compio-pool-crate` 显式配置 `test_on_check_out(false)`、`idle_timeout(None)`、`max_lifetime(None)` 并预热满池，
    `sqlx-pool` 与 `seaorm` 在计时前并发借满全池连接并预热语句缓存，`pgxpool` 将周期探活设为 24 小时并禁用空闲与年龄回收及借出探活；
    `zero_postgres::compio::Pool` 未提供关闭借出 `ping` 与归还后台 `DISCARD ALL` 的配置开关，按其公开实现原样运行）；
    查询错误照常上报，新建与认证成本由 `tls_connect` 单独测量。
  - `compio-pool`、`compio-pool-crate`、`zero-compio-pool`、`compio-bridge` 与 `compio-sync`（`concurrency`）
    均按单线程 worker-per-core 分片（每 worker 持有 `C / W` 条连接与 `K / W` 个任务），
    而 `deadpool`、`sqlx-pool`、`diesel`、`seaorm`、`pgxpool` 为跨线程共享全局池（`C` 连接共享给 `K` 任务）；
    两类架构均按各自正常用法调优并在报告中明确区分。
  - 全部 9 套客户端统一使用跨连接/跨协程共享的批量原子样本配额（非分段模式批量同步、确保总完成数 `>= MIN_SAMPLES` 且毫秒内全车道收敛，
    消除快连接早退造成慢连接单车拖尾；分段 `COPY IN` 使用精确原子扣减、确保总完成数严格等于段配额）。
  - `seaorm` 写事务采用公开 `begin().await` / `commit().await` 接口；
    `seaorm-sqlx-copy` 预热前每 lane 持有一条持久 `PoolConnection` 复用，避免 `sqlx 0.9.1`
    `PoolConnection::drop` 后台 `ping` 污染 `COPY` 窗口。
- **TLS 建连与认证差异**：
  - 数据库部署脚本签发 `prime256v1`（`SHA-256`）CA 与服务端证书（避开原版 OpenSSL 3.5 `SSL_use_cert_and_key` 对 `ML-DSA` 证书的空指针缺陷，
    同时使服务端与各语言客户端均工作在标准硬件加速验签路径上），配置 `ssl_min_protocol_version = 'TLSv1.3'`、
    `ssl_groups = 'MLKEM1024:MLKEM768:X25519MLKEM768'`（彻底禁绝纯经典椭圆曲线密钥交换）以及 PostgreSQL 19 的
    `ssl_tls13_ciphers = 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256'`（统一限定全部客户端协商相同的 256 位 AEAD 对称加密套件）。
  - 本库（默认 `PostQuantumKem`）、`zero-postgres`、`tokio-postgres`（含 `compio-bridge`）、同步 `postgres`、`diesel-async` 与 Go `pgx`
    均显式限定纯后量子 `MLKEM1024` 密钥交换并在稳态 `tls` 与新建 `tls_connect` 握手后逐连接核验；`SQLx 0.9.1` 及其驱动的 `SeaORM`
    未公开自定义 `rustls::ClientConfig` 入口，内部使用 `aws-lc-rs` 默认混合后量子组 `X25519MLKEM768` 并由服务端强制协商 `TLS_AES_256_GCM_SHA384`。
  - 独立的 `tls_connect` 每个样本重新完成 TCP、TLS 1.3 证书及主机名校验和 SCRAM 认证，
    驱动侧在支持配置的适配器中显式关闭跨连接会话恢复（`SQLx 0.9.1` 及其驱动的 `SeaORM` 未暴露 rustls `Resumption` 开关，
    对这些路径仅确认新建连接、协议版本及认证完成；会话恢复情况需以 TLS 握手记录核实）。
  - 所有驱动均将单次迭代的选项/句柄准备与建连过程统一计入样本窗口，正常关闭在单样本延迟窗口之外并计入整轮耗时；
    驱动组计至认证完成，Diesel 计至初始化 SQL 返回，SeaORM 计至新建的单连接池可用，同步 `postgres` 创建内部 runtime 的成本随建连一并计入。
  - `SQLx 0.9.1` 内部经 `PgConnectOptions` 复用已解析的 TLS 配置；`SQLx` 及经 `SQLx` 的 `SeaORM` 路径使用 `SCRAM-SHA-256`，
    其余各选型要求通道绑定 `SCRAM-SHA-256-PLUS`。
  - 运行器在每个登录批次前后采集客户端网络命名空间 TCP 计数（`TIME_WAIT`、主动建连、失败、重传、临时端口范围），
    保存为 `tcp-before-round-*.txt` 与 `tcp-after-round-*.txt`。
- **运行时与调度设置**：
  - 本库在 Linux 上按单线程 worker 模型配置 Compio `ProactorBuilder`（启用 `single_issuer`、`coop_taskrun`、
    `taskrun_flag`、`defer_taskrun` 与 `thread_pool_limit = 4`；`compio-multishot` 将每 worker 受管缓冲池固定为 `4 MiB`——
    `copy_out` 设为 `128 × 32 KiB`、其余负载设为 `512 × 8 KiB`，兼顾零 `ENOBUFS` 重武装与物理核 L2/L3 缓存局部性），
    同时对 `COPY` 配置 `256 KiB` 请求帧上限，并将接收缓冲容量在 `copy_in` 设为 `128 KiB`、
    在 `copy_out` 设为 `256 KiB`。
  - 当单条连接独占 worker（`max_conns_per_worker <= 1`）或处于非流式导出的 `D = 1` 单在途路径
    （`workload != copy_out`，每次往返自然挂起让出事件循环，涵盖 `compio:1`、`compio-multishot:1`、
    `compio-pool:1`、`compio-pool-crate:1`、`compio-service:1`、`compio-tx-pipeline:1`、
    `write:1`、`tls:1` 与 `copy_in:1`）时统一使用 `ExecutionScheduling::Uninterrupted`；
    当同一 worker 并发承载多条连接（`max_conns_per_worker > 1`）执行高深度流水线或连续流式 `copy_out` 时，
    统一使用 `ConnectionOptions::internet_service()` 默认的 `ExecutionScheduling::Cooperative { max_work_per_turn: 64 }`
    （`64 KiB` 时间片）协作让出，确保单批已就绪帧完整排空并借网络挂起补满额度，防止单条高吞吐连接饥饿同核伙伴连接。
    TCP/TLS 在 `inflight > 1 && max_conns_per_worker > 1` 时采用 `TcpOptions::high_throughput()`
    （`SendPolicy::CoalesceBuffered`），其余场景采用 `TcpOptions::low_latency()`
    （`SendPolicy::BeforeBufferedRead`）消除单连接部分批气泡；
    `AF_UNIX` 在 `inflight > 1` 时采用 `UnixOptions::high_throughput()`（`SendPolicy::CoalesceBuffered`）。
    `tokio-tpc` 与 `tokio-tpc-mux` 使用每 worker 独立单线程 runtime；各 worker 在指定 SMT 兄弟核集合内运行，监视器核对每个线程的亲和范围。

### 样本门槛与分位统计

每次测量独立记录业务完成数（`completed`）和直方图观测数（`latency_samples`）。
正式单元至少采集 `MIN_SAMPLES = 10,000` 个业务样本，并满足各阶段最短业务时长。
正式测量轮执行零业务错误准入：任一连接或任务在预热或测量窗口内出现建连失败、协议或 SQL 错误、
返回值或行数校验不符、超时或提前退出时，客户端立即停止新请求接纳并以非零状态码退出，
运行器与汇总器拒绝接纳任何含业务错误的轮次（异常与恢复语义由独立功能测试套件覆盖，不混入稳态延迟分布）。

`COPY IN` 与 `COPY OUT` 的样本单位统一对齐为实际导入与导出的行（`completed` 记录已完成行数，
`sample_unit` 分别为 `committed_row` 与 `delivered_row`）：`COPY IN` 每完成一整批
（默认 `COPY_IN_ROWS = 1,000` 行）累加对应已提交行数并记录 1 条真实批完成延迟
（`latency_samples = completed / COPY_IN_ROWS`），`requests_s` 与 `inclusive_batches_s` 另行报告每秒完成批数。

样本配额支持以下两种运行规程，统一按各轮最少实际延迟观测数 `N_lat`（`latency_samples`）执行
`N_lat × (1 − p) ≥ 1` 可分辨性门控，仅展示满足观测数量的尾分位：

- **10 小时墙钟预算模式**（`campaign.py init --budget-minutes ... --quota-policy tiered`，单计划上限 `MAX_BUDGET_MINUTES = 600`）：
  根据各构建自身的短测速率分配配额，最慢负载的硬性下限为 `10,000` 个业务样本；
  对高吞吐路径（`D >= 64`、多路复用、`tx_pipeline`、`copy_in`、`copy_out`）中可在单步时间帽内跑满亿级业务样本的适配器优先锁定
  `FULL_TAIL_SAMPLES = 10^8` 个业务样本，串行或受限可比组共享同组可达到的等时长样本配额（无人工低上限）。
  单请求对应一条延迟观测的负载在 `N ≥ 10^8` 时 `N_lat ≥ 10^8`，完整分辨至 `p99.999999`；
  `COPY IN` 按批统计提交延迟，在 `10^8` 已提交行、默认每批 `1,000` 行时 `N_lat = 10^5` 批，按门控诚实展示至 `p99.999`。
  `allocations` 诊断赛道职责为采集稳态 `allocs/op`、`alloc_bytes/op` 与 200 ms 堆时序，按紧凑最短有效窗口冻结样本。
- **单阶段不限时深度验证**：不启用墙钟预算而显式传入 `MIN_SAMPLES=100000000`（或 `<PHASE>_MIN_SAMPLES`）时，
  运行器对每轮强制要求业务完成数达到该门槛（单轮上限 `MAX_SECONDS` 默认为七天），未达标轮次直接拒绝；
  若需将 `COPY IN` 的批延迟观测数 `N_lat` 也推至更高分位，可在不限时专项验证中相应提高 `COPY_IN_MIN_SAMPLES` 或调小 `COPY_IN_ROWS`。

极端分位上方有效观测数有限，解读时须结合各轮原始值与最大值。

默认执行成对正反两轮，固定随机种子生成首轮顺序，下一轮完整反序。
需要增加配对偶数轮次时，可在直跑或初始化计划时指定：

```sh
ROUNDS=4 OUT_DIR="$RUN_DIR" bash bench-compare/run-all.sh
```

```sh
python3 -B bench-compare/campaign.py init "$CAMPAIGN" --mode native --rounds 4 --cpus "$CLIENT_CPUS"
```

`COPY IN` 每批记录一次真实提交延迟，并按实际提交行数累加 `completed`：
`tokio-postgres` 与同步 `postgres` 在收到 `CommandComplete` 时报告行数（由后台驱动消费 `ReadyForQuery`），
本库、`pgx`、`SQLx` 及 `seaorm-sqlx-copy` 在收到 `ReadyForQuery` 后返回，
同步 Diesel 从 `libpq` 读取影响行数并排空剩余结果后返回。各组在计时外另行核对整段对其他会话可见的行数。

`COPY OUT` 计交付行间隔（首行含启动耗时），载荷字节另计；多配置阶段仅接受偶数轮次并由报告复核实测顺序。

正式测量前给每个实现相同预算扫描连接数、深度与线程数，锁定参数、重建输出目录后完整测量。
闭环结果仅描述客户端实际生成的请求，停顿期间无模拟到达流量。

Rust 与 Go 使用相同的 10,240 个纳秒分桶，每份保留最高的 16,384 条原始观测；
最近秩为 `ceil(N × p)`，精确尾部以外给出桶上界，内存随并行统计实例数增长且与 N 无关。

采集 p50、p90、p99、p99.9、p99.99、p99.999、p99.9999、p99.99999、p99.999999 和最大值；
相邻 `COPY OUT` 行可能在同一时钟刻度内到达，保留量化为零的观测。
N 刚达到门槛时，最极端分位上方仅约一个观测，需结合各轮原始值与最大值判断。

## 部署与隔离

[双机配置记录](environments/ecs-x86_64.md)给出了已核验节点的 CPU 拓扑、内存、存储及数据库设置。

在数据库机核实独立核心、内网接口、存储和内存，在客户端机核实 SMT 兄弟关系，为每端采样器留出独立 CPU。
客户端核验两线程同属一物理核、所有线程的亲和范围、内网源目的地址及实际路由接口；虚拟机无法暴露可信拓扑时需使用可验证的实例。

数据负载会重建所需的点查、事务或持久 `COPY` 表；独立登录阶段不建立业务表，`COPY OUT` 统一从预装的持久表 `cpg_bench_copy_out` 读取相同行内容。

重建、`VACUUM FREEZE ANALYZE`、`CHECKPOINT` 在延迟窗口外执行；每批结束或收到可捕获中断信号时删除专用夹具并触发检查点，成功后才写入汇总输入。
强制退出后的新批重新建立夹具并使用新的结果目录，操作系统缓存保持热态。

`COPY IN` 每个测量段都向持久表提交，默认每段 10,000 批、每批 1,000 行，预热采用一个独立的等额段（客户端窗口 `WARMUP = 0`）。
每个预热段与测量段结束后，运行器通过独立会话核对可见行数并写入 `visible-rows.csv`，核验通过后清表并执行检查点，后续各段独立建连。

每段保留最多一千万行，实际段数由整轮配额及最短业务时长决定，磁盘规划另计 WAL、文件系统和检查点滞留空间。
`COPY_IN_SEGMENT_BATCHES` 和 `COPY_IN_ROWS` 在所有对照组采用同一取值，段配额须能均分给连接。

纯导入吞吐使用各段有效窗口的单调时长之和；含维护吞吐从首个正式段进程启动前计至末段检查点结束，含进程启停、采集、行数核验及清表开销。
段内保留每批延迟，整轮将各段原始桶计数相加、合并最大 16,384 个观测再求分位。

设置数据库机的 `DB_PRIVATE_ADDR`、`DB_CPUS` 和 `CLIENT_CIDR`（仅客户端内网 /32）。
部署脚本安装软件、修改系统参数与服务配置，并启动 PostgreSQL；按硬件规模复核内存设置。

部署为发压角色授予专用夹具及检查点权限，并提供 `cpg_bench_admin.tls_minimum()` 供该角色读取 PostgreSQL 受限的 TLS 最低版本设置。

```sh
lscpu --extended=CPU,CORE,SOCKET,NODE
DB_CPUS="$DB_CPUS" CLIENT_CIDR="$CLIENT_CIDR" bash bench-compare/provision-db.sh "$DB_PRIVATE_ADDR"
```

已有专机如已创建发压角色，由数据库管理员在基准库更新权限：

```sh
runuser -u postgres -- psql -Xw -h /var/run/postgresql -p "$CPG_PORT" -d "$CPG_DATABASE" \
    -v ON_ERROR_STOP=1 < bench-compare/provision-role.sql
```

在同一端点重复部署会沿用已有凭据。脚本在安装软件前核对内网地址、端口、基准角色的专用 HBA 条目和已有 TLS 证书。
更换节点时应先停止相关批次，备份两端权限为 `600` 的连接配置以及数据库机的证书和私钥，并在旧数据库 `pg_hba.conf` 中撤销退役客户端规则并重载。

原机迁移时，须同步使数据库机 `/root/cpg-bench/db.env`、`conf.d/99-cpg-bench.conf` 与客户端 `/root/cpg-bench/client.env`
指向同一目标并核对 `pg_hba.conf` 来源白名单。
证书轮换时将匹配的证书与密钥放入 `/etc/postgresql/19/main/tls/`（SAN 须含新 DNS 名称和内网 IP），同步更新两端 `/root/cpg-bench/tls/ca.pem` 后再执行部署命令。

在客户端机设置 `DB_PRIVATE_ADDR`，同步数据库角色凭证、CA（以及运行 `live_mtls` 所需的 `client.crt` / `client.key`）
至 `/root/cpg-bench/tls/` 受保护位置（`client.key` 权限设为 `600`）。
使用 SSH ControlMaster 复用运维会话，只通过内网传输测量流量。
客户端错误日志、私钥、凭证和带地址的运维记录仅保留在测试环境。

```sh
bash bench-compare/provision-client.sh "$DB_PRIVATE_ADDR"
bash bench-compare/build.sh
DRY_RUN=1 bash bench-compare/run-all.sh
```

八个 Rust 对照程序共用本目录的 Cargo 工作区、锁文件和 release 配置，`build.sh` 按各自特性逐一构建；
`CARGO_TARGET_DIR`（默认 `target/bench-compare`）下按源码指纹分子目录存放编译产物，保证相同输入复用缓存、不同修订互不串味。

Rust 工具链取自仓库根目录 `rust-toolchain.toml`，Go 编译器取自 `go-pgx-client/go.mod`，构建与编排需 Python 3.11+。
普通版与分配诊断版分别归档源码、锁文件、编译选项指纹、编译器、libpq 版本与程序摘要，正式运行前与阶段结束时自动核对。

各对照程序可以用本机 Docker 的临时 PostgreSQL 19 验证建连、认证和 COPY。功能检查使用短样本，不输出性能成绩。

```sh
bash scripts/test-postgres.sh --bench-clients bench-compare/bin/native
bash scripts/test-postgres.sh --bench-clients bench-compare/bin/allocations
```

### 客户端发压环境

在专用 Bash 会话中，只用 `CPG_HOST`、`CPG_PORT`、`CPG_DATABASE`、`CPG_USER` 和 `CPG_PASSWORD` 声明数据库连接，
并按场景设置 `CPG_TLS_SERVER_NAME`、`CPG_TLS_CA_PEM`。

发压前清除会话继承的 PostgreSQL 客户端 `PG*` 环境变量（例如 `PGOPTIONS`、`PGSERVICE` 与 `PGSERVICEFILE` 可能改变 pgx 或 libpq 的会话参数）。
在同一会话中执行选参、确认和独立探针轮，保持连接配置一致。

```bash
for pg_setting in "${!PG@}"; do unset "$pg_setting"; done
set -a
. /root/cpg-bench/client.env
set +a
```

## 用同一预算选择连接数与 worker 数

长周期矩阵使用 native 构建在独立目录中逐阶段选参，客户端沿用正式配置清单、SQL、适配器及指定的一对 SMT 兄弟核。
每阶段所有客户端共享三种连接数与两种 worker 数（预登记时可显式指定网格）；
常规候选默认预热 1 秒、计时 1 秒（可通过 `--warmup` 与 `--seconds` 显式覆盖），相邻两轮按种子正序与逆序执行。

`COPY IN` 采用等额持久批（默认预热与测量各 10,000 批，与正式分段相同），预登记时可用 `COPY_IN_ROWS`、
`COPY_OUT_ROWS`、`WRITE_ROWS` 覆盖默认行数（1,000 / 200,000 / 200,000）。
在独立连接上核对两次提交后的可见行数、清表并执行 `CHECKPOINT`；选型吞吐使用含启动、核验及清理的墙钟时长，同时保留业务窗口行吞吐。

数据库端应按正式测量章节提前启动资源采样，让完整阶段落入同一份采样区间；客户端应使用已加载私网连接参数的环境。

`WORK` 与正式运行器共用，保证同一时间只允许一种负载操作专用数据库；独立启动的原生脚本也需与短测错开。
下面的命令以当前阶段的默认网格预览、冻结、执行并导出选择：

```sh
python3 -B bench-compare/pilot.py init "$PILOT" --phase "$PHASE" --cpus "$CLIENT_CPUS" --seed 17 --dry-run
```

```sh
python3 -B bench-compare/pilot.py init "$PILOT" --phase "$PHASE" --cpus "$CLIENT_CPUS" --seed 17
```

```sh
python3 -B bench-compare/pilot.py run "$PILOT" --phase "$PHASE" --work-root "$WORK"
```

```sh
python3 -B bench-compare/pilot.py select "$PILOT" --phase "$PHASE" --db-csv "$DB_TIMESERIES"
```

运行器把监控和控制进程固定在发压核以外（通过 `topology.py --monitor` 排除发压核、数据库核及各自超线程兄弟核）；
共享不变夹具的只读阶段（`read`、`group_batch`、`tls`、`copy_out`、`concurrency`）在待运行短测开始前统一预建一次
`cpg_bench_read` 或 `cpg_bench_copy_out`（执行 `VACUUM (FREEZE, ANALYZE)` 与 `CHECKPOINT`），测量单次建表与检查点耗时
`stage_reset_seconds` 计入导出 `choices.json` 的 `setup_seconds`、并在阶段收尾时统一清表；
变更表状态的阶段（`write`、`tx_pipeline`、`copy_in`）在单元窗口外重建对应夹具并清理；
每个完成的候选写入带校验摘要的原子回执并同步到磁盘。
同机 Unix 域套接字下 `pilot.py` 在 `init` 阶段即拦截 TLS 阶段并校验 `CPG_DB_CPUS`，
在 `run` 时将 `transport`、`unix_path` 与 `db_cpus` 冻结入 `environment.json`，并在 `select` 时强制复核数据库实测亲和集、
将 `transport` 与 `db_cpus` 同步写入 `choices.json` 供 `--follow-native` 与 `campaign.py` 在 `init` 阶段绑定赛道。

中断后重复同一运行命令时，程序核对计划、构建、数据库实例和客户端环境，只重跑缺少完整回执的候选。
每个阶段均可先完成并独立冻结；双机私网完整矩阵共 144 个配置，按默认两轮网格计有 1,728 个短测单元
（同机 Unix 域套接字共 106 个配置、1,272 个短测单元）。

选型将每个配置的吞吐按同轮网格中位数归一化并以最弱一轮为准：
与最佳值相差 5% 以内时，按所有候选均可解析的 `p99`（样本不足时退回 `p50`）比较最慢一轮；延迟相差 10% 以内时优先选更少的连接和 worker。

分位尾部至少有十条理论观测时才输出（最高 `p99.9`）；同步 libpq COPY 对应的两种 worker 数属于等价重复，同轮取中位数。
`pilot-evidence.json` 保留全部候选、可用分位、数据库 CPU 覆盖及设备/I/O 压力信号，判定根因需结合数据库资源、等待事件和存储指标。

计划测量客户端上限时，先逐阶段核对短测区间，再冻结正式参数。

| 阶段 | 数据库与链路余量的复核 |
| --- | --- |
| 点查、批处理、并发复用及稳态 TLS | 对照不同连接数下的客户端与数据库 CPU、每核运行队列和吞吐。数据库 CPU 或单核持续满载而客户端仍有余量时，须增加数据库侧容量并重做该阶段选参。 |
| 持久写与 COPY IN | 同时核查 WAL 等待、设备写带宽、队列、fsync 延迟及提交耗时。增加可用磁盘带宽或分离 WAL 后，保持持久性设置一致，再比较吞吐变化。 |
| TLS 建连 | 结合两端 CPU、TCP 重传、TIME_WAIT、临时端口范围和数据库认证负载，识别握手、认证或端口限制。 |
| COPY OUT | 用每秒载荷和网卡收发字节、重传、两端 softirq 及数据库 CPU 核数核对网络和服务端余量。 |

诊断构建使用已选的 native 形态，每个配置额外做两次反序短测并开启堆时序。
预热、夹具、亲和性、数据库设置和正式分段大小与 native 选型一致，每个阶段使用独立的结果目录：

```sh
python3 -B bench-compare/pilot.py init "$ALLOC_PILOT" --phase "$PHASE" --cpus "$CLIENT_CPUS" \
    --seed 17 --follow-native "$PILOT/$PHASE/choices.json"
python3 -B bench-compare/pilot.py run "$ALLOC_PILOT" --phase "$PHASE" --work-root "$WORK"
python3 -B bench-compare/pilot.py select "$ALLOC_PILOT" --phase "$PHASE" --db-csv "$ALLOC_DB_TIMESERIES"
```

每种构建的选择文件（`choices.json`）冻结源码、正式方法与短测方法指纹（`source_sha256`、`method_sha256`、
`pilot_method_sha256`）及赛道参数（`transport`、`db_cpus`），并保存较慢轮的有效速率、含维护的速率和最大的准备开销。
正式计划按各自观测外推，先扣除预留时间，再满足每个配置的最短窗口。

剩余预算用于提高同组样本门槛，上限取可分辨最深分位所需的观测数（`COPY IN` 按完整段向上取整）。
预算不足以完成最短窗口时，预检列出所需时间；短测与构建的时间另计。

独立校准与确认研究使用 `tuning.py`（同样支持 `--unix-path` 与 `--db-cpus` 或对应环境变量并复核数据库 CPU 亲和掩码），
选型依据写入 `selection_tails`（其中每个分位都须由预登记样本下限保证）。

确认报告的 `comparable_tails` 列出同一模式、深度和目标并发下所有候选在两遍实际都可分辨的分位；候选某一轮样本不足时，整组对应的比较列留空。

## 正式测量与生成报告

### 同机 Unix 域套接字对照压测（物理核严格隔离）

为测量无网络栈与 NIC 往返开销时的客户端纯协议与运行时上限，全部 9 个对照客户端与编排脚本原生支持同机 Unix 域套接字
（通过 `CPG_UNIX_PATH` 显式启用，覆盖明文 7 阶段：`read`、`group_batch`、`write`、`tx_pipeline`、`copy_in`、`copy_out`、`concurrency`）。

同机运行必须先在数据库节点完成三方物理核隔离，避免数据库先于客户端饱和造成误判：

1. **三方物理核划分**（以 [双机配置记录](environments/ecs-x86_64.md) 中 16 核 32 线程相邻兄弟核拓扑的数据库机为例，
   8 核 16 线程节点可相应划为 `0,1`、`2-13` 与 `14,15`，实际运行以 `thread_siblings_list` 为准）：
   - **客户端发压核心（`CLIENT_CPUS`）**：独占 1 颗物理核（2 逻辑线程，例如 `0,1`）。
   - **PostgreSQL 19 数据库核心（`CPG_DB_CPUS`）**：独占 **14 颗物理核（28 逻辑线程）**，例如 `2-29`，与客户端保持 14:1 物理核配比。
   - **监控与编排核心**：独占剩余 1 颗物理核（2 逻辑线程，例如 `30,31`），运行 `client_monitor.py`、`db_monitor.py` 与 `clock_probe.py`。
2. **启用本地 `SCRAM-SHA-256` 认证并固定数据库核心**：

   ```sh
   ENABLE_UNIX_LOCAL=1 DB_CPUS="2-29" CLIENT_CIDR="$CLIENT_CIDR" \
       bash bench-compare/provision-db.sh "$DB_PRIVATE_ADDR" 55432
   ```

3. **同步或构建对照二进制并在数据库节点加载干净连接环境**（从同架构客户端机同步已通过校验的
   `bench-compare/bin/{native,allocations}` 或通过 [build.sh](build.sh) 本地构建；
   清理会话继承的残留 `PG*` 变量后加载 `/root/cpg-bench/db.env`，并补齐 `CPG_HOST=127.0.0.1` 等本机默认值）：

   ```bash
   if [ ! -d bench-compare/bin/native ] || [ ! -d bench-compare/bin/allocations ]; then
       bash bench-compare/build.sh
   fi
   for pg_setting in "${!PG@}"; do unset "$pg_setting"; done
   set -a
   . /root/cpg-bench/db.env
   CPG_HOST=127.0.0.1
   CPG_TLS_CA_PEM="${CPG_TLS_CA_PEM:-/root/cpg-bench/tls/ca.pem}"
   CPG_TLS_SERVER_NAME="${CPG_TLS_SERVER_NAME:-postgres.local}"
   set +a
   ```

4. **启动数据库监控**（无网卡模式使用 `CPG_INTERFACE=unix`，并绑定至独立监控核，避开客户端与数据库物理核）：

   ```sh
   taskset -c 30,31 env CPG_INTERFACE=unix CLIENT_CPUS="0,1" \
       python3 -B bench-compare/db_monitor.py "$DB_UNIX_TS" 200
   ```

5. **执行同机 Unix 域套接字矩阵**（启动前由 `topology.py` 强制校验 `CLIENT_CPUS`、监控核与 `CPG_DB_CPUS`
   三方零物理核重叠，且数据库核数至少为客户端的 2 倍）：

   ```sh
   CPG_UNIX_PATH=/var/run/postgresql/.s.PGSQL.55432 \
   CPG_DB_CPUS="2-29" \
   CLIENT_CPUS="0,1" \
   OUT_DIR="$UNIX_RUN_DIR" \
       bash bench-compare/run-all.sh
   ```

> 同机 Unix 域套接字不经过网卡，客户端与数据库侧的 `rx_bytes`、`tx_bytes` 及对应的每操作字节、速率列按契约记为 `0`；
> 有效协议载荷吞吐仍通过 `payload_bytes` 精确记录，
> 数据库饱和度仍通过 `db_monitor.py` 的 `cpu_usec`、`cpu_budget_cores` 与 `--bottlenecks` 完整核验。

### 双赛道工时预算分配

在 [双机配置记录](environments/ecs-x86_64.md) 节点上，结合 `pilot.py` 只读表阶段级预建（默认 `1s` 预热 + `1s` 测量窗口）、
`ALLOC_TIMESERIES=1` 诊断轨道默认紧凑窗口（`WARMUP=1`、`SECONDS=2`；`copy_in` 为独立预热段 + `SECONDS=2`）
与 `campaign.py` 默认 `tiered` 配额策略（单计划上限 `MAX_BUDGET_MINUTES = 600`），
双赛道（`ecs-vpc` 双机私网 + `ecs-uds` 同机 Unix 域套接字）端到端参考工时分配如下：

| 执行环节 | 覆盖范围与配置说明 | 参考工时 |
| --- | --- | ---: |
| 构建、环境校准与全客户端冒烟 | 双构建模式编译、拓扑/路由/数据库基线预检与全客户端功能冒烟（含 UDS `copy_out`） | `15 分钟` |
| 双赛道连接数与 worker 短测自动选型（`pilot.py`，含 `native` 3,000 单元与 `allocations` `--follow-native` 500 单元） | `ecs-vpc` + `ecs-uds` 双赛道，只读表（含 `copy_out`）阶段级预建 + 默认 `1s` 预热 / `1s` 采样窗口 + `copy_in` `10,000` 批段 | `190 分钟` |
| 双机私网赛道（`ecs-vpc`：`native` 185 分钟 + `allocations` 30 分钟） | 9 阶段成对两轮（每模式 288 单元；首单元保留完整 `ping` 快照，后续单元跳过重复 `ping` 睡眠） | `215 分钟` |
| 同机 Unix 域套接字赛道（`ecs-uds`：`native` 120 分钟 + `allocations` 20 分钟） | 7 阶段成对两轮（每模式 212 单元，三方物理核隔离） | `140 分钟` |
| 双轨归并、核验与全套图表生成 | 双端采样归属、全阶段 `campaign.py assemble` 归并复核与 `make_charts.py` 全套出图 | `15 分钟` |
| **合计** | **双赛道端到端全流程（另留 `25 分钟` 全局机动余量）** | **`575 分钟`** |

### 长周期矩阵分批执行

`campaign.py` 通过同一份 `run-all.sh` 的 dry-run 读取参测配置，并核对成对偶数轮次（默认 2 轮，可通过 `--rounds` 调整）的平衡顺序。
每次预约在新目录执行其中一个配置的一轮，沿用原客户端、实际数据库重置、预热和样本门槛；单元之间额外执行构建检查、机器快照及边界探测并单独计时。

普通版与分配诊断版使用独立计划；先按上一节完成独立等预算短测，定下各模式的连接数与 worker 数。

加载客户端环境后，分别为每个构建收集各阶段的选择文件。
下例按上表工时分配，为双机私网（默认 144 个配置、每模式 288 个正式单元，`185` / `30` 分钟）与同机 UDS
（默认 106 个配置、每模式 212 个正式单元，`120` / `20` 分钟）的 `native` 主赛道及 `allocations` 诊断赛道冻结墙钟预算
（默认 `--quota-policy tiered` 对高吞吐路径——`D >= 64`、多路复用、`tx_pipeline`、`copy_in`、`copy_out`——中可在单步时间帽内
跑满亿级业务样本的适配器优先锁定 `N >= 10^8` 极深分位，串行 `D = 1` 或受限可比组共享同组可达到的等时长样本配额）：

```bash
for mode in native allocations; do
    if [[ $mode == native ]]; then
        pilot_root=$PILOT
        budget_args=(--budget-minutes 185 --quota-policy tiered)
    else
        pilot_root=$ALLOC_PILOT
        budget_args=(--budget-minutes 30 --quota-policy tiered)
    fi
    choices=()
    for phase in read group_batch write tx_pipeline tls tls_connect copy_in copy_out concurrency; do
        choices+=(--choices "$pilot_root/$phase/choices.json")
    done
    args=(--mode "$mode" --cpus "$CLIENT_CPUS" --rounds 2 --seed 17
          "${budget_args[@]}" --reserve-percent 15 "${choices[@]}")
    python3 -B bench-compare/campaign.py init "$PLAN_ROOT/$mode" "${args[@]}" --dry-run
    python3 -B bench-compare/campaign.py init "$PLAN_ROOT/$mode" "${args[@]}"
done
```

同机 Unix 域套接字赛道初始化 7 个明文阶段并按 `120` / `20` 分钟分配预算：

```bash
for mode in native allocations; do
    if [[ $mode == native ]]; then
        pilot_root=$UNIX_PILOT
        budget_args=(--budget-minutes 120 --quota-policy tiered)
    else
        pilot_root=$UNIX_ALLOC_PILOT
        budget_args=(--budget-minutes 20 --quota-policy tiered)
    fi
    choices=()
    for phase in read group_batch write tx_pipeline copy_in copy_out concurrency; do
        choices+=(--choices "$pilot_root/$phase/choices.json")
    done
    args=(--mode "$mode" --cpus "$CLIENT_CPUS" --rounds 2 --seed 17
          "${budget_args[@]}" --reserve-percent 15 "${choices[@]}")
    CPG_UNIX_PATH=/var/run/postgresql/.s.PGSQL.55432 CPG_DB_CPUS="2-29" \
        python3 -B bench-compare/campaign.py init "$UNIX_PLAN_ROOT/$mode" "${args[@]}" --dry-run
    CPG_UNIX_PATH=/var/run/postgresql/.s.PGSQL.55432 CPG_DB_CPUS="2-29" \
        python3 -B bench-compare/campaign.py init "$UNIX_PLAN_ROOT/$mode" "${args[@]}"
done
```

初始化时冻结参数、源码、方法、参与的二进制和选型证据；可指定 `--expected-source` 与 `--expected-method` 核对候选构建，需要每个单元归档两端独立探针时传入 `--require-paired`。

运行时跟踪实耗、剩余预算、每端资源覆盖及归档时间，预算从该模式的首张预约起算（包含间歇与重试）。
按目标时间运行会完整保留成对轮次，超出目标时状态显示 `budget_over_target`；若存储、网络或数据库负载发生变化，应在单元边界复核剩余工期。

需要在固定时刻释放机器时，预登记可另加 `--hard-deadline`：到期即停止发压并回收该单元子进程，未完成的轮次不进入汇总，已完成结果仍可封存与恢复。

在同一对机器上的所有 campaign 共用一个工作根目录；直接运行原编排入口时也须与这些单元错开。
预约输出包含 `id`、`index` 和 `path`，以该 ID 标识两端采集目录；在发压前启动数据库及所需探针，并在业务窗口和末尾时钟锚点结束后收尾采集。

用 `run` 启动该预约，一次只运行一个单元（标准输出为 JSON，进度输出到标准错误）：

```sh
python3 -B bench-compare/campaign.py prepare "$CAMPAIGN" --work-root "$WORK"
python3 -B bench-compare/campaign.py run "$CAMPAIGN" --work-root "$WORK"
python3 -B bench-compare/campaign.py seal "$CAMPAIGN" --ticket "$TICKET" --store "$STORE" \
    --db-csv "$DB_TIMESERIES" --db-machine "$DB_MACHINE_INFO"
```

配对诊断的封存命令追加 `--client-probes` 与 `--db-probes` 两个以本次预约命名的目录：

```sh
python3 -B bench-compare/campaign.py seal "$ALLOC_CAMPAIGN" --ticket "$TICKET" --store "$STORE" \
    --db-csv "$DB_TIMESERIES" --db-machine "$DB_MACHINE_INFO" \
    --client-probes "$CLIENT_DIAG_DIR" --db-probes "$DB_DIAG_DIR"
```

数据库 CSV 可用 gzip；有配套诊断时同目录保留同名主干的 `.bottlenecks.jsonl.gz`。
封存按时钟锚点截取数据库窗口并保留两端各一个邻点，重新核对原始样本和资源覆盖。

带数据库诊断的窗口会核验 PostgreSQL 目标；普通 CSV 没有数据库实例标识，采集控制器须按预约关联其来源。
两端探针的原始档案随单元保存，按单元轮换数据库与探针采集可避免反复扫描长文件前缀和重复归档。

每次封存返回压缩包 SHA-256 与签收摘要 `receipt_sha256`（应将最新签收摘要保存于独立存储）。
包以计划 ID、单元序号和随机预约号定位，包含原始运行、资源输入和派生时序。

工作盘须容纳当前单元、裁出的数据库窗口和生成报告，归档卷另须容纳正在生成的压缩包。
`COPY IN` 每段有结果、CPU、直方图三份原件（分配轮另有堆时序），磁盘预算须按预计段数、实际压缩字节、空闲块与 inode 核算，WAL 与业务载荷的累计流量另计。

```sh
python3 -B bench-compare/campaign.py verify "$CAMPAIGN" --store "$COLD_STORE" --index "$INDEX"
python3 -B bench-compare/campaign.py prepare "$CAMPAIGN" --work-root "$WORK" --retry
```

转存时保持包在归档卷上的相对位置并备份计划目录的小型账本；先在目的卷通过 `verify`，再按保留策略回收已签收单元的工作目录与临时副本。

若进程中断，先查看 `status` 并确认旧进程已退出。未封存的成功测量可直接重试 `seal`；
业务测量失败或未签收原始文件遗失时，`--retry` 会保留前次现场并创建新预约。

```sh
python3 -B bench-compare/campaign.py status "$CAMPAIGN" --store "$STORE"
```

目录误选、网络或存储故障修复后可重试同一次 `seal`；若所需资源原件确已丢失，在带票号的封存检查失败后可显式退役该票再重试（退役原因随下一次签收归档，已签收序号只接受原包复核）：

```sh
python3 -B bench-compare/campaign.py retire "$CAMPAIGN" --ticket "$TICKET" --reason resource_missing
```

`assemble` 可指定 `--phase` 归并单个阶段，也可省略 `--phase` 一次性将计划内所有已完整签收的阶段归并至汇总目录
（同时写出 `build-info.json`、含 `phases` 列表的 `campaign.json`、`execution-order-<phase>.csv` 与 `prior-attempts-<phase>.csv`）：

```sh
python3 -B bench-compare/campaign.py rebuild "$NEW_CAMPAIGN" --store "$COLD_STORE" \
    --campaign-id "$CAMPAIGN_ID" --plan-sha256 "$PLAN_SHA256" --last-receipt-sha256 "$LAST_RECEIPT_SHA256"
python3 -B bench-compare/campaign.py restore "$CAMPAIGN" --store "$COLD_STORE" --index "$INDEX" --output "$NEW_UNIT"
python3 -B bench-compare/campaign.py assemble "$CAMPAIGN" --store "$COLD_STORE" --output "$SUMMARY_DIR"
python3 -B bench-compare/campaign.py assemble "$CAMPAIGN" --store "$COLD_STORE" --phase read --output "$NEW_REPORT"
```

跨归档卷恢复或接纳发布后尚未记账的尾部完整封包时，可显式追加跨卷与尾部恢复参数：

```sh
python3 -B bench-compare/campaign.py rebuild "$NEW_CAMPAIGN" --store "$COLD_STORE" --also-store "$EXTRA_STORE" \
    --campaign-id "$CAMPAIGN_ID" --plan-sha256 "$PLAN_SHA256" --last-receipt-sha256 "$LAST_RECEIPT_SHA256" \
    --recover-tail
python3 -B bench-compare/campaign.py assemble "$CAMPAIGN" --store "$COLD_STORE" --also-store "$EXTRA_STORE" \
    --phase read --output "$NEW_REPORT"
```

`rebuild` 要求连续签收链到达外部保存的最后摘要；仅在核实尾部多出的完整包确为本次尚未记账的单元后，才使用尾部恢复参数接纳。

完整阶段的汇总包含实际执行顺序、每轮采样行、跨轮中位数和各配置吞吐代表轮的时序，并按各自窗口拼接诊断报告。
资源按单元处理，无须在内存中加载数月的数据库 CSV；计划只签收其建立后由预约执行的测量，不会将并列的历史结果写入执行顺序。

### 单机直跑、汇总与图表生成

在数据库机设置 `CPG_INTERFACE`、监控核心、两个新输出文件的路径。
采样器前台运行，全部批次结束后按 Ctrl+C 停止。

```sh
export CPG_INTERFACE
bash bench-compare/capture-info.sh > "$DB_MACHINE_INFO"
taskset -c "$DB_MONITOR_CPU" python3 -B bench-compare/db_monitor.py "$DB_TIMESERIES" 200
```

在已准备好的[客户端发压环境](#客户端发压环境)内运行（`RUN_DIR`、`ALLOC_DIR` 均须为尚未创建的目录）；自动选择一对 SMT 兄弟核，也可显式指定 `CLIENT_CPUS`。

每轮达到最短运行时间且观测数达标后结束，单轮上限 `MAX_SECONDS` 默认为七天；程序核对实际完成数、直方图计数、各分位、窗口与运行参数，拒绝不足额的轮次：

```sh
OUT_DIR="$RUN_DIR" bash bench-compare/run-all.sh
ALLOC_TIMESERIES=1 OUT_DIR="$ALLOC_DIR" bash bench-compare/run-all.sh
```

第一套二进制使用原生分配器，第二套打开 Rust 的分配计数器（`ALLOC_TIMESERIES=1` 未显式指定 `<PHASE>_WARMUP` / `<PHASE>_SECONDS` 时，
各阶段默认采用 `WARMUP=1`、`SECONDS=2` 紧凑窗口，`copy_in` 为独立预热段 + `SECONDS=2`），Go 的分配指标取自运行时，两套结果分开归档。

分配轮的每个客户端每 200 ms 写一条累计堆分配次数与字节样本（复用固定行缓冲）：
Rust 读分片原子计数并排除专用采样线程自身的分配，Go 读运行时的堆对象、tiny 对象和字节计数。

原始文件与每轮进程时序同目录，`heap-timeseries-<phase>.csv` 额外给出同一业务窗口内相邻样本按单调时长换算的分配速率；
`run-matrix.sh` 在每阶段启动前由 `preflight()` 校验 `/proc`、CPU/SMT 亲和隔离、路由网卡或 Unix 套接字、二进制存在性及数据库基线参数，
而各客户端模式的功能正确性与本机 `io_uring` 多发射适配能力在正式压测前按[部署与隔离](#部署与隔离)中的冒烟步骤（`smoke_clients.py`）独立验证。

经内网把数据库时序放入客户端结果目录。采样器依据 PostgreSQL 实际进程亲和集、有效 cpuset 与祖先 cgroup CPU 配额记录预算，采样线程固定在独立核心上；
汇总同时保存实际 CPU 掩码，调优两遍须使用同一数据库 CPU 集合。

在客户端用 Python 标准库逐轮核对原始输出、工作量、业务载荷与计时后生成汇总与代表轮时序。
`COPY IN` 从各段原始直方图重新合并整轮分位，并可随 `summary/` 一并交付 `round.json`、`merged.csv`、`histogram.json.gz` 与 `visible-rows.csv` 供复核。
在报告机（Python 3.11+）安装绘图依赖后执行（可选传入 `--db-cpu-budget` 核对数据库预算，
以及 `--alloc-dir` 将独立分配轨道的 `allocs/op` 与 `alloc_bytes/op` 叠加到全部现存阶段的资源分解图与分配明细图）：

```sh
python3 -m pip install -r bench-compare/requirements-charts.txt
```

```sh
for phase in read group_batch write tx_pipeline tls tls_connect copy_in copy_out concurrency; do
    python3 -B bench-compare/summarize.py \
        --input "$RUN_DIR/all-$phase.csv" --db-csv "$RUN_DIR/db.csv" \
        --raw-dir "$RUN_DIR/raw-$phase" --phase "$phase" \
        --db-cpu-budget "$DB_CPU_BUDGET" \
        --out-dir "$RUN_DIR/summary"
done
python3 -B bench-compare/make_charts.py \
    --results-dir "$RUN_DIR/summary" --alloc-dir "$ALLOC_DIR/summary" --out-dir "$RUN_DIR/charts"
```

双轨绘图验证两套汇总的源码 SHA-256、构建模式、阶段、连接数、worker、深度和实际并发。
独立分发汇总时请随附原始 `build-info.json`，或保留阶段归档输出的 `campaign.json`；
直跑生成的 `summary/` 也可以从其运行目录读取构建清单。

### 汇总字段与时钟校准

- **业务计时与吞吐口径**：逐轮 CSV 保留操作数、直方图样本数、载荷字节、吞吐、分位、进程 CPU、RSS、上下文切换、读写调用、单调时钟经过的纳秒数和 Unix 起止时间。
  速率与 CPU 核数以单调时长为分母，Unix 时间用于跨机对齐。点查吞吐为 QPS，写入吞吐为事务/s，`COPY IN` 与 `COPY OUT` 主吞吐均按行/s 统计，载荷 Bytes/s 由有效载荷字节除以窗口时长。
  汇总列出样本单位、业务请求/s 与业务 SQL 语句/s（建连场景以连接/s 计且 SQL 速率留空，写事务计三条 SQL，
  一次 `COPY IN` 批次与一次 `COPY OUT` 命令在 `requests_s` 中分别对应单次 `COPY` 请求）。
- **跨机时钟校准**：每阶段开始与每轮结束各采一个时钟锚点，长轮次在监控核上每 60 秒异步补测，COPY IN 跨段时在段间补测。
  每组执行五次独立数据库取时并至少保留三次有效往返；探测产生的内网与数据库资源计入同期系统计数。
  报告在实测锚点之间分段线性插值并给出锚点不确定度，拒绝缺少两端校准的窗口。
- **系统调用、切换与分配口径**：`read_write_calls_per_op` 使用进程 `syscr` + `syscw` 增量除以样本数；全系统调用计数由配对诊断的 `raw_syscalls:sys_enter` 提供。
  客户端采样按 PID 与进程创建时间核对身份，舍弃进程退出瞬间的残缺快照并在一个间隔后复核；连续缺字段或权限错误会中止本段。
  普通轮上下文切换来自两时刻仍存活的线程（线程提前退出时会少计，完整事件见 `switches.csv`）；分配诊断报告次数与字节，原生 Rust 轮相应两列留空。

数据库 CPU 按每个业务窗口内部的实测间隔计算，并用窗口平均核数估算两端不足一个采样间隔的部分；COPY IN 逐段计算，段间清表另计。
汇总的 `client_sample_coverage` 为各轮最低的首末观测跨度与有效时长之比，`client_max_sample_gap_ms` 与
`client_max_edge_gap_ms` 分别记录最大相邻采样间隔与首尾空档。

200 ms 代表轮时序（`timeseries-<phase>.csv`）与汇总 CSV 同时记录：

- 客户端与数据库进程 CPU 总核数及 `user`/`sys` 拆分（`client_user_cores`、`client_sys_cores`、`db_user_cores`、`db_sys_cores`）；
- 客户端与数据库整机 `iowait`/`softirq` 核数
  （`client_host_iowait_cores`、`client_host_softirq_cores`、`db_host_iowait_cores`、`db_host_softirq_cores`）；
- 客户端 RSS、客户端与数据库双侧网卡 RX/TX 速率（`client_rx_mib_s`、`client_tx_mib_s`、`db_rx_mib_s`、`db_tx_mib_s`）
  与每操作收发字节（`rx_bytes_per_query`、`tx_bytes_per_query`、`db_rx_bytes_per_query`、`db_tx_bytes_per_query`），
  以及数据库服务 cgroup `memory.current`（含页缓存）与 RSS/PSS 求和。

`make_charts.py` 除生成各负载吞吐图、全负载全深度分位延迟曲线
（含 `read`、`group_batch`、`write`、`tx_pipeline`、`tls`、`tls_connect`、`copy_in`、`copy_out`
与 `concurrency` 全部 9 个阶段及双赛道）与成本/网络/内存三联图外，
还输出全阶段 CPU 分项与调用/分配明细图（`resource-breakdown-*.png`、`allocations-*.png`）
以及代表轮 `timeseries-{,cpu-split-,kernel-,net-}<phase>.png` 四套时序图
（其中 `timeseries-net-<phase>.png` 对称呈现客户端 RX/TX 与数据库 RX/TX 四面板）。

固定主键点查（含稳态 TLS、单 Sync 组批和排队复用）的每个非并行查询由一条连接上的后端执行。
当连接数 C 低于数据库 CPU 预算且服务进程组在至少半个观测窗口使用不少于 `0.92 × C` 核时，选参记录和正式报告标出连接数可能限制数据库并行度。

每轮至少需三个相邻采样间隔、覆盖 80% 业务时长且任一间隔不超过总观测跨度的一半，否则对应列留空；正式 CSV 的 `db_point_near_connections_fraction_max` 取各有效轮的最大达阈时间占比。

进程组计数包含维护进程，应比较增加 C 后的吞吐及两端 CPU 再判断客户端上限；握手、持久事务、COPY 和并行查询另行诊断。

数据库 CPU 在某个完整业务窗口平均达到预算的 92% 时标记该轮（`COPY IN` 按段判定，图表用星号标注），并给出峰值核数、达阈时间占比与采样覆盖率；
若吞吐随数据库资源显著波动，须扩容数据库核数/存储或统一降连接复测。

随报告分发各轮计数、失败和缺测项、拓扑、数据库配置、二进制摘要、时钟校准、
汇总表、图表和原始时序。汇总表按轮取中位数并列出吞吐范围，时序图选取代表轮。

## 双端配对诊断

在普通轮之后，以相同二进制、工作负载、连接数、并发、亲和设置和重置策略分别重跑有探针与无探针的轮次。
记录两者的吞吐、CPU 与尾延迟变化；每端都将采样器绑定到单独的监控核并使用新的输出目录，`DIAG_SECONDS` 应覆盖预热、全部实际计时和收尾并按校准时钟对齐。

### 数据库侧的瓶颈观测

数据库机使用仓库中的 `bench-compare` 目录、Python 3.11+ 以及可执行的 `psql`，在服务 cgroup 之外、独立监控核上经本地 Unix 套接字或回环连接业务数据库采样。

采集器核对诊断后端属于指定服务（容器部署需可见一致的 PID 视图与目标 cgroup；与数据库共用网络命名空间时基础 CSV 的网卡计数也取自该命名空间）。

采样会话须能读取统计视图，跨会话观察等待需 `pg_read_all_stats` 权限；可使用已有本地监控身份并确保其可写输出目录，无需给发压角色增加权限。

`--bottlenecks` 显式开启内核计数与一条持久只读统计会话（采样进程固定在监控核，执行统计查询的后端仍计入集群级累计值，配对轮保持其余条件一致）。
给大量进程读取 `smaps_rollup` 由独立的 `--pss` 选项控制；下面示例采用 1 秒间隔：

```sh
export CPG_DB_CGROUP="$(systemctl show postgresql@19-main.service -p ControlGroup --value)"
taskset -c "$DB_MONITOR_CPU" runuser -u postgres -- env \
    CPG_DB_CGROUP="$CPG_DB_CGROUP" CPG_INTERFACE="$CPG_INTERFACE" \
    PGHOST=/var/run/postgresql PGPORT="$CPG_PORT" PGDATABASE="$CPG_DATABASE" PGUSER=postgres \
    python3 -B bench-compare/db_monitor.py "$DB_DIAG_TS" 1000 --bottlenecks --pss
```

如需限定采样次数并在达到次数后自动退出，可追加采样上限参数（也可直接按 Ctrl+C 正常结束）：

```sh
taskset -c "$DB_MONITOR_CPU" runuser -u postgres -- env \
    CPG_DB_CGROUP="$CPG_DB_CGROUP" CPG_INTERFACE="$CPG_INTERFACE" \
    PGHOST=/var/run/postgresql PGPORT="$CPG_PORT" PGDATABASE="$CPG_DATABASE" PGUSER=postgres \
    python3 -B bench-compare/db_monitor.py "$DB_DIAG_TS" 1000 --bottlenecks --pss --samples "$DIAG_SAMPLES"
```

除了基础 CSV，采样器还在同目录生成同名主干的 `.bottlenecks.jsonl.gz` 压缩时序，两份文件一并交给汇总命令。

客户端预检与观察会话使用实例启动时间和数据库 OID 的同一 SHA-256 标识，无需归档库名；
汇总核对数据库标识、采集配置以及时钟锚点，对诊断运行额外输出 `bottlenecks-<phase>.csv`
（调优两遍须使用相同的采集配置和数据库参数）。

| 瓶颈 | 范围与读数 |
| --- | --- |
| 单核争用 | `cpu/N` 报告数据库可用逻辑 CPU 的忙碌、user/sys/iowait/softirq/steal 比例及平均运行队列等待任务数（整核计数含同核其他任务）。 |
| CPU 节流 | `service` 与 `ancestor/N` 列出可见配额、节流占比与节流时长，另列服务本地受限时间及 CPU/I/O PSI（各级节流时长不可直接相加）。 |
| 块设备 | `cgroup-io/M:m` 统计服务记账的读写字节与次数；`device/M:m` 统计整设备读写吞吐、排队与加权平均完成耗时（含同盘其他使用者）。 |
| PostgreSQL I/O 与 WAL | `cluster` 报告实例 WAL 字节、记录、满缓冲次数，以及普通关系与 WAL 的读写/fsync 次数、字节与记账耗时（需与业务后端使用一致的计时配置；物理盘耗时另见设备统计）。 |
| 锁 | `database` 报告所连库的瞬时锁等待者、去重阻塞后端、预备事务阻塞及 I/O/WAL 等待者（排除采集会话；集群累计只含超过 `deadlock_timeout` 并最终取得的重量锁）。 |
| TCP 重传 | `netns` 报告数据库网络命名空间的收发段数与每秒重传段数（含同命名空间其他连接；混用或无权读取时留空）。 |

默认从服务的 `io.stat` 发现已记账设备。有独立数据盘或 WAL 盘时，可在采样命令末尾重复指定设备角色：

```sh
python3 -B bench-compare/db_monitor.py "$DB_DIAG_TS" 1000 --bottlenecks --pss \
    --data-device "$DATA_MAJ_MIN" --wal-device "$WAL_MAJ_MIN"
```

核实文件系统与块设备的映射时可用：

```sh
findmnt -n -o SOURCE,MAJ:MIN -T "$PGDATA"
findmnt -n -o SOURCE,MAJ:MIN -T "$(readlink -f "$PGDATA/pg_wal")"
lsblk -o NAME,TYPE,MAJ:MIN
```

在 overlay 或分层存储上应核实实际映射；同盘可带 data 和 wal 两个角色，报告按同一设备计一次。

不能区分盘上两种流量时，仍可读取 PostgreSQL 分开记账的 relation/WAL 指标；需要 I/O 耗时时，应在专用实例的所有业务和后台进程使用一致设置（采样器不会修改业务后端配置）：

```conf
track_io_timing = on
track_wal_io_timing = on
```

瓶颈报告在分段线性时钟模型下，按相邻锚点的实测误差与毫秒量化余量向内收缩两端：只有两次采集都完整落在同一收缩窗口内才求差（`eligible_wall_seconds` 为可归属墙钟时长），COPY IN 逐段计算且排除清表及跨段间隔。

计数回退、统计重置、采样超时、跳过周期或权限缺失均会反映在有效覆盖率中，诊断连接断开后继续保留内核观测。
`weighted_mean` 使用累加分子分母，`interval_peak` 为可用区间最大值，瞬时等待数另列 `point_peak`（无完成 I/O 时平均延迟留空）。

报告通过 `status`、覆盖秒数、`skipped_ticks` 与各域状态区分缺测和实测零值，并记录 `max_acquisition_ms`；序列化与数据库端额外成本由配对轮另行评估。
统计更新时间受 PostgreSQL 刷新周期影响，原始字段定义见
[PostgreSQL 19 监控统计](https://www.postgresql.org/docs/19/monitoring-stats.html)、
[Linux 块设备统计](https://docs.kernel.org/admin-guide/iostats.html)与
[cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)。

### 系统调用与分配探针

在另一终端启动独立的 perf 或 libc 计数器。数据库端在探针启动与收尾时分别连接本机业务数据库，
核对观察后端及其 postmaster 同属目标叶子 cgroup，并与发压端的数据库身份摘要比对。
下例由具备探针权限的用户运行，使用 `runuser` 以本机数据库身份执行两次 `psql`。

```sh
taskset -c "$DB_MONITOR_CPU" env \
    PGHOST=/var/run/postgresql PGPORT="$CPG_PORT" PGDATABASE="$CPG_DATABASE" PGUSER=postgres \
    python3 -B bench-compare/paired_diagnostics.py collect \
    database "$CPG_DB_CGROUP" "$DB_DIAG_DIR" --seconds "$DIAG_SECONDS" --db-os-user postgres --libc "$DB_LIBC"
```

在客户端机为本轮创建独占的 cgroup v2 叶子组，并把相对路径导出给运行器（调用方需获准在选定委派目录创建叶子组并移动进程，监控器、运行器与表重置工具保留在组外）。

客户端每次启动适配器前核验实际进程归属；导出报告时，采样器的主机启动周期与 cgroup 身份摘要须与业务记录一致。
新组创建失败时应另选名称；分别用独立终端启动计数器并执行诊断矩阵：

```sh
export CPG_DIAG_CLIENT_CGROUP="${DELEGATED_CGROUP}/cpg-bench-${RUN_ID}"
mkdir -- "/sys/fs/cgroup/$CPG_DIAG_CLIENT_CGROUP"
taskset -c "$CLIENT_MONITOR_CPU" python3 -B bench-compare/paired_diagnostics.py collect \
    client "$CPG_DIAG_CLIENT_CGROUP" "$CLIENT_DIAG_DIR" --seconds "$DIAG_SECONDS" \
    --libc "$CLIENT_LIBC"
```

```sh
export CPG_DIAG_CLIENT_CGROUP="${DELEGATED_CGROUP}/cpg-bench-${RUN_ID}"
OUT_DIR="$DIAG_RUN_DIR" bash bench-compare/run-all.sh
```

采样窗口应落在两台机器有效的计数区间之内；对各配置筛选完全位于该轮内的区间，记录缺测、区间覆盖率及 perf 的实际运行比例。
结束后停止仍在前台运行的数据库常规采样器（计数器到指定时限自行退出），确认本轮创建的客户端组空闲后移除空组：

```sh
rmdir -- "/sys/fs/cgroup/$CPG_DIAG_CLIENT_CGROUP"
unset CPG_DIAG_CLIENT_CGROUP
```

| 数据 | 计量定义 |
| --- | --- |
| `syscalls.csv` | Linux perf 工具在对应 cgroup 所有 CPU 上计数 `raw_syscalls:sys_enter` 事件（一个 `io_uring_enter` 可提交多个 SQE）。 |
| `switches.csv`、`migrations.csv` | 同一范围内的上下文切换与 CPU 迁移增量，另存相对时间、收到报告的 Unix/单调时间与计数器运行比例。 |
| 数据库 `memory_kib` | 独立服务 cgroup 的 `memory.current`，包括文件页缓存及部分内核内存。 |
| 数据库 `rss_sum_kib`、`pss_sum_kib` | 普通轮汇总 `VmRSS`，诊断轮以 `--pss` 从 `smaps_rollup` 同时汇总 RSS/PSS（RSS 重复计共享页，PSS 分摊，HugeTLB 单独记账）；单 tick 缺测留空，整轮仅在有效 tick 占比 `>= 80%` 时取中位数，绝不用 cgroup 内存填补。 |
| 可选 `libc.csv` | `--libc` 指向节点目标进程实际加载的动态 libc；累计该叶子 cgroup 内 `malloc`/`calloc`/`realloc` 的入口次数（`entry_count_total`）与请求字节（`requested_bytes_total`，含失败调用），按采样周期异步读取 per-CPU 累计表并标记接收时刻，独立于 PostgreSQL 内存上下文与 Go GC 堆。 |

各项诊断独立记录在 `status.json`：采集需要支持 JSON 输出与 cgroup 的 Linux `perf`、系统调用 tracepoint 与相应权限；
libc 探针另需支持 uprobes 的 `bpftrace` 与内核（可按需省略）。无权限、事件不可用、无匹配调用或采集中断时如实报告缺测及原因。

最后一个业务窗口与末尾时钟锚点完成后可向采集器发送 `SIGTERM`：
采集器停止探针进程组、读完管道并记录退出码、有效/拒收行数、首末接收时间及停止原因。
主动停止的探针标为 `interrupted`（采集命令返回非零，已保存窗口可照常归入报告）。

采集器记录 `started_*`、`stop_requested_*`、`finished_*` 及各子进程的 `launch_*`、`exit_observed_*` 边界；
Rust/Go 运行时堆次数与字节取自分配诊断构建。Linux 字段定义见
[perf stat 手册](https://man7.org/linux/man-pages/man1/perf-stat.1.html)与
[procfs 文档](https://docs.kernel.org/filesystems/proc.html)。

### 将两端配对诊断归入各轮

在报告机使用同一阶段的 `all-<阶段>.csv`、相邻的运行参数与时钟锚点文件以及两端探针目录（每端的 `status.json` 应来自采集器正常收尾或受控中断）。

`COPY IN` 还需要原始目录中各轮的 `round.json` 和计时段 CSV；输出目录须存在，输出文件使用新名称：

```sh
python3 -B bench-compare/paired_report.py \
    --input "$DIAG_RUN_DIR/all-copy_out.csv" \
    --client-probes "$CLIENT_DIAG_DIR" \
    --db-probes "$DB_DIAG_DIR" \
    --output "$REPORT_DIR/paired-copy_out.csv"
```

每轮报告两端的系统调用、上下文切换与 CPU 迁移，并另列数据库与客户端（指定 `CLIENT_LIBC` 时包含 `role=client, probe=libc` 行）的 libc 入口调用和请求字节。
`libc` 入口统计覆盖该叶子 cgroup 内所有经所选 libc 的调用（含 libpq 等原生依赖及委托给 libc 的分配），与 Rust/Go 运行时堆计数分别独立报告、不可直接相加。

运行者须核实两份探针档案来自本轮专用 cgroup（工具校验端角色并保留 inode 与采集状态）。
每个计时段独立归属并排除预热与段间维护，数据库窗口沿用跨机时钟锚点的插值与误差收缩：

- **perf 区间**：使用相对结束时刻与探针启动前的单调时刻约束未知起点，按最紧起点上界与观测时钟偏移范围映射区间并留出毫秒余量；
  仅当整个可能区间完全落入有效窗口内才计入 `perf_reported_events`
  （同时记录 `perf_origin_width_ms`、`observed_clock_offset_span_ms` 及计数器运行比例）。
- **libc 差分**：使用同一业务窗口内相邻累计快照之差（`time_basis=receipt_time`）；累计计数倒退时跳过该差分，整份归档无匹配调用时留空。
- **覆盖范围与缺口**：`business_seconds` 为客户端业务时长，`probe_window_seconds` 为映射到该端的完整窗口时长，
  `coverage` 为可归属实测时长与后者之比；跨越窗口边缘、超过名义周期 1.5 倍的区间或积压输出均计入缺口，绝不向未覆盖时间外推。
- **拒收与中断档案**：跨边缘区间按首次遇到它的窗口计一次；`collector_invalid_samples` 记录采集器拒收行数。
  存在拒收行时以 `coverage_lower`/`coverage_upper` 给出边界并留空唯一覆盖时长，中断档案仍保留已完整写出的连续区间。
