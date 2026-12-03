# 性能架构与调优指南

本文说明 `compio-postgres` 面向单线程 Compio worker 的数据通路架构、缓冲与内存复用机制、
调优方法以及内置微基准入口（完整 API 语义见[使用指南](guide.md)与[服务层组件指南](service.md)）。

## Worker-Per-Core 运行模型

- 推荐每个物理核心启动一个独立的 Compio runtime 线程，
  将网络服务监听、业务逻辑与 `compio-postgres` 连接和连接池放在同一线程内执行。
- 数据库连接绑定所属 runtime。连接操作在该 worker 线程执行；需要固定到物理核心时，由应用配置线程亲和性。
- 业务任务可通过 `ExecutionScheduling::Cooperative { max_work_per_turn }`
  控制连续处理响应帧的工作量。流水线请求源的同步编码、用户回调和组失败后逐项报告 `Skipped` 的耗时由调用者和批次深度决定。

### 选择连接数与在途深度

在负载稳定、连接独占的点查中，从实际提交开始计时，直到调用方取得结果。
若有 `C` 条连接，每条允许最多 `D` 项在途，平均延迟为 `L` 秒，则吞吐至多为 `C × D / L` 次每秒。

将池的排队时间计入延迟时，也须将排队请求计入并发数。
把深度翻倍后，若吞吐持平且尾延迟上升，应对照实际在途请求数、客户端排队时间和数据库等待事件，再判断耗时增加的位置。

对持久化批量写入，可在相同窗口计算每批有效载荷、网卡字节数、WAL 字节数和客户端 CPU 时间，并用各自的可用带宽或 CPU 预算除以每批消耗，分开估计网络、WAL 与客户端的批吞吐上限。

小事务还需检查每次同步提交的等待时间。数据和 WAL 共用设备时，两者竞争同一份写带宽。

## 传输与缓冲数据通路

### 发送缓冲与流水线在途环

- 前端协议先编码到尾缓冲的未提交区。整条请求成功编码后才移动可发送边界；已封存的缓冲按顺序进入四槽队列。
- 在 Unix 平台上，完成式驱动（含明文 TCP、Unix 域套接字与完成式 TLS）在无在途异步发送时优先经 `MSG_DONTWAIT` 原地乐观非阻塞写出，
  仅在遇 `WouldBlock` 或部分写出时切入异步完成式 `Send`，消除稳态 `Send` SQE 堆分配与中途唤醒。
- **流水线发送合并与协作续投**：
  - 连续提交共用同一尾缓冲并仅移动提交边界；`pipeline_window` 在 `max_inflight >= 8` 时按四分之一窗口（限幅 `2..=32` 条请求）
    自动合并待发送请求，在请求源暂停、耗尽或达到发送缓冲上限时立即刷出。
  - `SendPolicy::BeforeBufferedRead`（`TcpOptions::low_latency()`）在交付已缓冲响应与进入阻塞等待前优先推进待发送数据，
    适合单在途、慢查询、高 RTT 与全双工低尾延迟场景。
  - `SendPolicy::CoalesceBuffered`（`TcpOptions::high_throughput()`）优先交付已缓冲的完整响应帧，
    并在请求源未暂停且在途非空时保留暂存至合并水位再立即非阻塞推发（即使接收缓冲仍有待排空帧亦即时写出合并批），显著降低 `sendto` 系统调用与 TCP 小包开销并维持全双工高在途深度；请求源暂停返回 `Pending` 或在途归零时仍立即刷出。
  - 协作模式下若刚交付过响应、请求源暂空且暂存尚未达到合并阈值，在连接将要排空、累计交付已达合并阈值或接收缓冲无完整帧时
    先让出一轮事件循环接纳新续投，配合 `SendPolicy::BeforeBufferedRead` 兼顾高吞吐与低尾延迟。
- **紧凑在途环与布局缓存**：
  - PostgreSQL 按提交顺序返回流水线结果。`pipeline_window` 为每个在途成员仅保存 2 字节列布局索引（深度 256 的环主体索引仅占 512 字节），收到响应后回调并释放槽位。
  - `pipeline_collect` 按深度与请求数中的较小值分配在途槽位（至少 2 槽且向上取整至二次幂），同一连接复用此前已分配的较大环，缩短请求切片不会释放容量。
  - 频繁交替执行多条命名语句时，可用 `StatementLimits::max_layout_hint_slots` 为列布局查找设置额外的索引预算；默认使用八槽快速缓存与线性查找。
- 外层事件循环可以分别向 [`BatchRing`](service.md#同步双环队列batchring) 提交请求和收割结果。
  提交时会同时预留完成队列的容量；消费者来不及收割时，生产者立即收到背压，无需为排队的请求分别创建 `Future` 或注册 `Waker`。

### 线性紧凑接收与 Linux `io_uring` 多发射接收

- 解析器按连续字节切片借用帧和列值。TCP 分段、TLS 记录和 PostgreSQL 帧的边界各自独立。
  接收缓冲保留未完成的帧，尾部空间不足时紧凑搬移，使跨多次读取的帧仍可连续访问。
- **Linux `io_uring` 多发射接收（`ReceiveMode::PreferMultishot`）**：
  - Linux 完成式 TCP、Unix 与无缓冲 TLS 连接均可显式选择 `ReceiveMode::PreferMultishot`，
    优先使用 Provided Buffer Ring（明文路径就地零拷贝解析完整帧，TLS 路径在握手完成后启用多发射接收密文）。
  - `compio::driver::ProactorBuilder` 默认仅预分配 8 个 8 KiB 内核缓冲槽位；在单 worker 维护多条并发连接或开启高深度流水线时，
    应显式调大 `ProactorBuilder::buffer_pool_size`（建议不少于活跃连接数的 2 倍并向上取整至 2 的幂，
    并结合响应帧宽度调整 `buffer_pool_buffer_len`），避免因 `ENOBUFS` 频繁退回单次接收。
  - 缓冲池短暂耗尽（`ENOBUFS`）时本次读取使用单次接收，下一次仍尝试挂载多发射；
    若运行时未使用 `io_uring`、无法取得缓冲池、内核拒绝操作或接收流连续三次提前结束，则本连接余下读取固定使用单次接收；
    断连等流错误照常返回调用方。
- 在严格单线程 worker-per-core 的 Linux 6.1+ 环境中，建议在构造 Compio runtime 时组合启用
  `ProactorBuilder::single_issuer(true)`、`coop_taskrun(true)`、`taskrun_flag(true)` 与 `defer_taskrun(true)`
  （Linux 5.19/6.0 仅可启用 `coop_taskrun(true)` + `taskrun_flag(true)`，以上标志均勿与 `SQPOLL` 同开），
  减少内核态 `io_uring` 锁竞争与中途信号中断开销。
- `TcpOptions::with_recv_buffer` 在建连前设置 `SO_RCVBUF`，本端接收缓冲大小影响 TCP 通告的接收窗口及握手时的窗口缩放协商。
  `with_send_buffer` 设置 `SO_SNDBUF`，限制本端为待发数据保留的发送缓冲。两项实际生效值可在建连后通过 `Connection::socket_buffer_snapshot` 读取。

### 全平台无缓冲 TLS

显式设置 `TlsOptions::send_buffer_limit` 时，握手、应用数据和控制记录共享待发送密文字节上限，设置过小会返回限额错误。
默认配置对应用数据使用 64 KiB 合并目标，握手和控制记录按协议需要推进。

- TLS 传输直接运行在 `rustls::client::UnbufferedClientConnection` 之上，在所属 runtime 上推进 TLS 记录加解密；
  密文使用独立缓冲，解密明文通过内联快路径直接写入预留帧缓冲（`RxBuffer`），单遍连续解密缓冲内积压的完整 TLS 记录并由帧排空循环集中消费。
- Unix 上的 `Connection::connect_tls_readiness` 使用同一套 TLS 状态机；套接字读写遇到 `WouldBlock` 才等待就绪通知。
- 密文收发缓冲以紧凑初窗启动（接收 4 KiB 单次容纳 `MLKEM1024` `ServerHello` 与常规证书链，遇到 `ML-DSA-87` 大证书链时在握手期阶梯提升至 18 KiB，进入业务流读满窗口后再平滑提升至完整配置窗口；发送 2 KiB 单次容纳 `MLKEM1024` `ClientHello`），配合惰性帧缓冲与惰性尾缓冲消除短连接冗余清零与 `Terminate` 阶段的额外分配；
  稳态下保留已初始化容量并在 `Poll::Pending` 恢复路径上零重分配，RFC 5929 通道绑定摘要仅在实际协商 `SCRAM-SHA-256-PLUS` 时才计算叶证书哈希。

## 编解码与内存复用策略

- **零中间分配参数与内联轻量元数据**：
  - 标量参数内联保存，单参数及多参数热路径直接按定长栈缓冲编码至发送尾缓冲；字符串、字节串、JSON 文本与 1D 基础切片数组直接编码，省去中间容器。
  - 0 参与 1 参预备语句的 OID 元数据、8 列以内的 `RowLayout` 列规格与 32 列以内的 `CopyColumnFormats` 均内联存储；
    会话参数缓存 `SessionParameters` 将启动期全部键值紧凑存入单一连续 UTF-8 缓冲，免除逐项 `String` 与平衡树节点堆分配。
- **连续批帧排空与复用拥有型批次**：
  查询执行、标量读取、流式回调、`query_collect_into` 与双环流水线均在单次借用中连续排空接收缓冲内全部就绪帧；
  反复执行的集合查询应复用同一个 `OwnedBatch<A>`，配合预留容量与 `AllocationPolicy::Fixed` 可在稳态下消除缓冲重分配（容量不足时返回错误，默认与自定义分配器均适用）。
- **零 DOM JSON**：
  启用 `serde_json` 特性时，优先使用 `Json<T>` 与 `Jsonb<T>` 直接从协议帧字节反序列化到业务结构体，跳过 `serde_json::Value` 树构造。
- **`COPY IN` 载荷复用与缓冲收缩**：
  - 连续切片可用 `CopyIn::send_all`（64 KiB 步长流式分片）或 `CopyIn::finish_with`（末帧 `CopyData` 与 `CopyDone` 同缓冲合并提交）；需要预先流式拼装时可通过 `CopyDataBuffer`（实现 `std::io::Write`）直接写入载荷并调用 `CopyIn::send_owned`，多段离散借用切片可使用 `send_batch` 集中复制到发送缓冲。
  - 套接字可写时直接发送，写入受阻或流式输入暂停时同步接收服务端通知与错误避免死锁；大批量查询或 `COPY` 后若连接长空闲，可调用 `Connection::trim_buffers()` 将内部收发缓冲收缩至配置基线。

## 基准运行方式

内置基准入口位于 `benches/workload.rs`，
在计时前自动执行预热轮次，采用固定步长前检采样避免未采样请求调用 `Instant::now()`，
且发布配置启用了 `opt-level = 3`、`lto = "fat"` 与 `codegen-units = 1`。
作为依赖使用时，由应用所在工作区的根清单决定 release 配置。

离线校验 CSV 表头与采样器契约，成功时在标准错误输出自检状态。实测 CSV 由连接数据库的模式输出。

```sh
cargo bench --locked --bench workload -- --self-check
```

连接真实 PostgreSQL 19 测量各核心工作负载（需先按[外部 PostgreSQL 环境变量表](testing.md#方式三对接外部已运行的-postgresql-19)设置 `CPG_*` 环境变量）：

```sh
# 单连接标量往返延迟
cargo bench --locked --bench workload -- tcp scalar

# 单连接双环流水线吞吐（每批 32 条）
cargo bench --locked --bench workload -- tcp pipeline

# COPY OUT 零拷贝流式消费
cargo bench --locked --bench workload -- tcp copy_out

# 服务层组件（连接池、批式派发器与批环）
cargo bench --locked --bench workload -- tcp pool
cargo bench --locked --bench workload -- tcp dispatcher
cargo bench --locked --bench workload -- tcp batch_ring
```

参数与输出口径说明：

- **传输模式**（第一位置参数）：全平台支持 `tcp`、`tls`；Unix 额外支持 `unix`、`tcp_readiness`、`tls_readiness`、`unix_readiness`。
- **操作计数（`operations`）**：普通模式统计完成的查询数，`copy_out` 统计完成的 COPY 命令数。
- **延迟单位（`latency_unit`）**：`copy_out` 测量一条 COPY 命令，其余模式均测量单个请求；未满足 `N × (1 - p) >= 1` 的高分位输出 `-`。
- **分位样本（`latency_samples`）**：记录实际计入分位数的样本数；步长采样的最大值仅涵盖被采样的请求。

跨客户端测试的部署、负载与统计口径见仓库的[对照基准指南](https://github.com/AhMisty/compio-postgres/tree/main/bench-compare)。
