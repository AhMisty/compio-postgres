# v0.2.0 对照压测实测归档

本目录归档 `compio-postgres 0.2.0`（修订 `ee22bf8`，`source_sha256 = b4fc0cef0424249f3093f9f404ac4af6b1db6f2ebf4e995e765f0299179f1ba8`）在专用 Linux 节点上的双赛道全量公平对照结果：

- **双机私网赛道（[`ecs-vpc/`](ecs-vpc/)）**：客户端（`ecs.c9i.2xlarge`，压测固定单物理核 `CPU 0,1`）经 20 Gbit/s 私网连接独立 PostgreSQL 19.0 节点（`ecs.c9i.8xlarge`，数据库固定 `CPU 0–29` 共 15 颗物理核，监控器固定 `CPU 30`），覆盖明文与后量子 TLS 1.3 全部 8 个阶段，含原生（`native`）与堆分配计数（`allocations`）各成对正反两轮（共 484 个正式测量单元）。
- **同机 Unix 域套接字赛道（[`ecs-uds/`](ecs-uds/)）**：在同一 `ecs.c9i.8xlarge` 节点实行三方物理核严格隔离——PostgreSQL 19.0 固定 `CPU 0–25`（13 颗物理核），客户端固定单物理核 `CPU 26,27`，双监控器固定 `CPU 28` 与 `CPU 30`，覆盖明文全部 6 个阶段，含 `native` 与 `allocations` 各成对正反两轮（共 352 个正式测量单元）。

硬件拓扑、内核参数与数据库基线见[双机测试环境](../environments/ecs-x86_64.md)；工作负载、适配器对齐边界与分位统计口径见[对照基准说明](../README.md)。全部 14 份阶段汇总中数据库均未触及 92% CPU 饱和阈值（`db_saturated = 0`），所有高吞吐阶段（`read D=64`、`group_batch`、`tls D=64`、`copy_out`）单配置样本数均达到 `N ≥ 10^8`，完整分辨 `p99.999999` 尾延迟。

## 目录结构与原始汇总索引

每个赛道目录下包含：

- `summary/`：`native` 构建的 [`build-info.json`](ecs-vpc/summary/build-info.json)、逐阶段跨轮中位数 `summary-<phase>.csv` 与完整分位/资源分解表 `tables-<phase>.md`。
- `alloc-summary/`：`allocations` 构建的 [`build-info.json`](ecs-vpc/alloc-summary/build-info.json)、带精确每操作堆分配计数（`alloc/op`、`alloc B/op`）的 `summary-<phase>.csv` 与 `tables-<phase>.md`。
- `charts/`：由 `make_charts.py` 叠加 `native` 吞吐/延迟与 `allocations` 堆分配指标生成的总览图、分位延迟曲线与资源分解图。

| 阶段 | 双机私网（`ecs-vpc`）原生表 | 双机私网分配表 | 同机 UDS（`ecs-uds`）原生表 | 同机 UDS 分配表 |
| --- | --- | --- | --- | --- |
| `read` | [tables-read.md](ecs-vpc/summary/tables-read.md) | [alloc tables-read.md](ecs-vpc/alloc-summary/tables-read.md) | [tables-read.md](ecs-uds/summary/tables-read.md) | [alloc tables-read.md](ecs-uds/alloc-summary/tables-read.md) |
| `group_batch` | [tables-group_batch.md](ecs-vpc/summary/tables-group_batch.md) | [alloc tables-group_batch.md](ecs-vpc/alloc-summary/tables-group_batch.md) | [tables-group_batch.md](ecs-uds/summary/tables-group_batch.md) | [alloc tables-group_batch.md](ecs-uds/alloc-summary/tables-group_batch.md) |
| `write` | [tables-write.md](ecs-vpc/summary/tables-write.md) | [alloc tables-write.md](ecs-vpc/alloc-summary/tables-write.md) | [tables-write.md](ecs-uds/summary/tables-write.md) | [alloc tables-write.md](ecs-uds/alloc-summary/tables-write.md) |
| `tls` | [tables-tls.md](ecs-vpc/summary/tables-tls.md) | [alloc tables-tls.md](ecs-vpc/alloc-summary/tables-tls.md) | — | — |
| `tls_connect` | [tables-tls_connect.md](ecs-vpc/summary/tables-tls_connect.md) | [alloc tables-tls_connect.md](ecs-vpc/alloc-summary/tables-tls_connect.md) | — | — |
| `copy_in` | [tables-copy_in.md](ecs-vpc/summary/tables-copy_in.md) | [alloc tables-copy_in.md](ecs-vpc/alloc-summary/tables-copy_in.md) | [tables-copy_in.md](ecs-uds/summary/tables-copy_in.md) | [alloc tables-copy_in.md](ecs-uds/alloc-summary/tables-copy_in.md) |
| `copy_out` | [tables-copy_out.md](ecs-vpc/summary/tables-copy_out.md) | [alloc tables-copy_out.md](ecs-vpc/alloc-summary/tables-copy_out.md) | [tables-copy_out.md](ecs-uds/summary/tables-copy_out.md) | [alloc tables-copy_out.md](ecs-uds/alloc-summary/tables-copy_out.md) |
| `concurrency` | [tables-concurrency.md](ecs-vpc/summary/tables-concurrency.md) | [alloc tables-concurrency.md](ecs-vpc/alloc-summary/tables-concurrency.md) | [tables-concurrency.md](ecs-uds/summary/tables-concurrency.md) | [alloc tables-concurrency.md](ecs-uds/alloc-summary/tables-concurrency.md) |

## 核心指标对照摘要

以下吞吐、延迟、CPU 核数与 `read/write` 系统调用取自 `native` 轨道中位数，每操作堆分配次数与字节取自同参数 `allocations` 轨道中位数（客户端预算均为 1 颗物理核 = 2 逻辑线程）。

### 1. 双机私网（TCP + 后量子 TLS 1.3）代表性结果

| 阶段与配置 | 代表选型 | 吞吐 | p50 (µs) | p99 (µs) | p99.999999 (µs) | 客户端核 | rw 调用/op | alloc/op (B/op) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `read` (`C=16, D=1`) | `compio` / `compio-multishot` | 213.9k / 212.4k QPS | 74.2 / 74.8 | 89.6 / 91.6 | — (`p99.99999` 872 / 1,244) | 1.01 / 0.94 | 0.000 | 1.000 (128 B) / **0.000 (0 B)** |
| `read` (`C=16, D=1`) | `sqlx` / `tokio` / `pgx` | 207.9k / 206.8k / 197.7k QPS | 76.5 / 76.8 / 78.6 | 93.4 / 94.2 / 115.2 | — | 1.25 / 1.20 / 1.40 | 0.004 / 0.004 / 3.129 | 6.011 / 10.023 / 12.000 |
| `read` (`C=16, D=64`) | `compio-service` / `compio-multishot` | **2,005.8k** / **1,981.3k QPS** | 494.1 / 488.2 | 807.9 / 920.6 | **3,882 / 3,951** | 1.99 / 1.88 | 0.000 | 0.149 (19 B) / **0.000 (0 B)** |
| `read` (`C=16, D=64`) | `pgx` / `tokio-tpc` / `tokio` | 1,508.2k / 1,156.3k / 895.4k QPS | 569.1 / 828.4 / 824.3 | 2,317 / 1,287 / 5,350 | — | 1.95 / 2.00 / 1.99 | 0.121 / 0.000 / 0.000 | 12.094 / 14.388 / 13.370 |
| `group_batch` (`C=16, D=256`) | `compio-group` vs `pgx-group` / `pgx-batch` | **2,159.1k** vs 1,791.6k / 1,181.3k QPS | 1,711 vs 1,734 / 2,891 | 2,655 vs 5,055 / 7,120 | **4,525** vs 31,063 / 39,990 | **0.39** vs 1.48 / 1.98 | 0.000 vs 0.018 / 0.016 | **0.008 (1 B)** vs 8.051 / 16.055 |
| `write` (`C=64, D=1`) | `compio-multishot` / `compio` | **112.1k** / 109.4k tx/s | 531.2 / 540.2 | 1,824 / 2,242 | — | 1.42 / 1.48 | 0.000 | **0.000 (0 B)** / 3.000 (384 B) |
| `write` (`C=64, D=1`) | `tokio` / `sqlx` / `pgx` / `diesel` | 104.8k / 101.3k / 83.3k / 66.4k tx/s | 566.3 / 577.0 / 664.6 / 930.8 | 2,250 / 2,967 / 4,080 / 2,261 | — | 1.62 / 1.65 / 1.47 / 1.86 | 0.016 / 0.015 / 9.038 / 0.011 | 26.036 / 18.034 / 10.999 / 78.095 |
| `tls` (`C=16, D=64`, `MLKEM1024`) | `compio-tls-readiness` / `compio-multishot` | **1,899.5k** / **1,879.2k QPS** | 523.5 / 517.6 | 871.4 / 1,123 | 4,161 / **3,063** | 2.00 / 2.00 | 0.000 | 1.134 (93 B) / **1.062 (87 B)** |
| `tls` (`C=16, D=64`) | `pgx` / `tokio-tpc` / `tokio` / `diesel` | 1,268.4k / 978.6k / 715.6k / 442.2k QPS | 695.3 / 980.0 / 1,002 / 1,519 | 2,620 / 1,535 / 6,972 / 11,855 | — | 1.98 / 2.00 / 1.99 / 1.98 | 0.106 / 0.035 / 0.245 / 0.226 | 12.094 / 15.431 / 14.697 / 32.105 |
| `tls_connect` (`C=4, D=1`) | `compio` vs `sqlx` / `tokio-tpc` / `pgx` | **1,002.9** vs 896.1 / 868.7 / 825.1 conn/s | **3,989** vs 4,458 / 4,561 / 4,780 | 4,799 vs 4,759 / 5,857 / 6,206 | — | 0.94 vs 1.10 / 1.12 / 1.25 | 0.004 vs 17.49 / 7.01 / 20.33 | **140.4 (41 KiB)** vs 181.7 / 203.3 / 707.5 |
| `copy_out` (`C=4, D=1`) | `compio-multishot` / `compio` / `diesel-sync-copy` | **22.74M** / **22.71M** / 22.65M rows/s | 0.045 / 0.045 / 0.057 | 3.26 / 3.21 / 0.11 | 206,751 / 205,777 / 105,640 | 1.73 / 1.88 / 1.91 | 0.000 | **0.000 (0 B)** / 0.003 / 0.000 |
| `copy_out` (`C=4, D=1`) | `pgx` / `sqlx` / `tokio-tpc` / `tokio` | 14.95M / 14.38M / 13.95M / 13.42M rows/s | 0.095 / 0.119 / 0.107 / 0.111 | 1.28 / 1.28 / 0.20 / 0.22 | 49,235 / 52,246 / 1,137 / 3,648 | 1.98 / 2.00 / 2.00 / 2.00 | 0.010 / 0.000 / 0.000 / 0.000 | 0.000 / 0.000 / 0.036 / 0.036 |
| `concurrency` (`C=16, D=64, K=256`) | `compio-service` vs `tokio-tpc-mux` / `pgx-mux` | **1,538.1k** vs 947.6k / 666.3k QPS | **164.6** vs 275.5 / 350.0 | **239.4** vs 396.5 / 1,144 | — | 2.00 vs 2.00 / 1.87 | 0.000 vs 0.000 / 0.537 | **0.192 (25 B)** vs 13.816 / 12.000 |

### 2. 同机 Unix 域套接字（消除网卡与私网 RTT 后）代表性结果

| 阶段与配置 | 代表选型 | 吞吐 | p50 (µs) | p99 (µs) | p99.999999 (µs) | 客户端核 | rw 调用/op | alloc/op (B/op) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `read` (`C=16, D=1`) | `compio-multishot` / `compio` / `compio-pool` | **587.9k** / **560.1k** / **553.0k QPS** | 26.9 / 26.4 / 26.8 | **33.3** / 39.7 / 40.2 | — | 2.00 | 0.000 | **0.000 (0 B)** / 1.000 / 1.000 |
| `read` (`C=16, D=1`) | `tokio-tpc` / `tokio` / `sqlx` / `pgx` / `diesel` | 448.4k / 410.8k / 395.2k / 341.9k / 330.4k QPS | 36.1 / 37.8 / 39.1 / 43.3 / 46.9 | 43.5 / 65.2 / 68.0 / 114.2 / 80.1 | — | 2.00 / 1.94 / 1.94 / 1.71 / 1.94 | 0.000–3.000 | 10.023 / 10.023 / 6.011 / 12.000 / 28.020 |
| `read` (`C=16, D=64`) | `compio` / `compio-readiness` / `compio-multishot` | **2,035.8k** / **2,020.2k** / **2,011.3k QPS** | 472.8 / 482.3 / 474.4 | 707.6 / 752.6 / 707.6 | **1,039** / 2,823 / **1,063** | 2.00 | 0.000 | 0.103 / 0.051 / **0.000 (0 B)** |
| `read` (`C=16, D=64`) | `pgx` / `tokio-tpc` / `tokio` / `diesel` | 1,240.4k / 963.1k / 838.4k / 495.2k QPS | 687.1 / 1,064 / 756.7 / 1,205 | 2,909 / 1,134 / 7,218 / 12,592 | — | 1.96–2.00 | 0.116 / 0.000 / 0.000 / 0.000 | 12.094 / 14.413 / 13.655 / 30.950 |
| `group_batch` (`C=16, D=64`) | `compio-group` vs `pgx-group` / `pgx-batch` | **2,213.9k** vs 1,880.8k / 1,359.1k QPS | **413.2** vs 443.6 / 574.2 | **640.0** vs 1,730 / 2,381 | **1,166** vs 5,991 / 6,363 | **0.50** vs 1.46 / 1.96 | 0.000 vs 0.051 / 0.047 | **0.016 (2 B)** vs 8.125 / 16.141 |
| `write` (`C=64, D=1`) | `compio-multishot` / `compio` vs `tokio-tpc` / `sqlx` / `pgx` | **148.1k** / **144.3k** vs 127.0k / 112.2k / 96.8k tx/s | **384.5** / 391.4 vs 446.5 / 496.9 / 544.8 | **1,721** / 2,156 vs 3,079 / 5,088 / 4,150 | — | 1.63–1.71 | 0.000 vs 0.000 / 0.001 / 9.005 | **0.000 (0 B)** / 3.000 vs 26.036 / 18.034 / 10.999 |
| `copy_out` (`C=4, D=1`) | `compio` / `compio-multishot` vs `pgx` / `tokio-tpc` / `sqlx` | **24.93M** / **24.58M** vs 17.21M / 14.74M / 13.76M rows/s | **0.045** vs 0.094 / 0.107 / 0.119 | 4.09 / 3.72 vs 1.66 / 0.19 / 1.68 | 266.4 / **122.5** vs 5,973 / 909.0 / 10,016 | 2.00 | 0.000 | 0.009 / **0.000 (0 B)** vs 0.000 / 0.036 / 0.000 |
| `concurrency` (`C=16, D=1, K=64`) | `compio-pool` vs `deadpool` / `pgxpool` / `sqlx-pool` | **533.3k** vs 357.7k / 270.6k / 179.5k QPS | **120.6** vs 177.9 / 216.3 / 356.6 | **141.3** vs 211.5 / 771.1 / 395.8 | — | 2.00 / 1.93 / 1.69 / 1.95 | 0.000 vs 0.002 / 3.000 / 0.009 | **1.000 (128 B)** vs 10.023 / 9.008 / 8.019 |
| `concurrency` (`C=16, D=64, K=256`) | `compio-service` vs `tokio-tpc-mux` / `tokio-mux` / `pgx-mux` | **1,654.8k** vs 911.4k / 741.1k / 681.3k QPS | **135.2** vs 279.8 / 347.9 / 359.9 | **230.1** vs 366.3 / 631.8 / 1,220 | — | 2.00 vs 2.00 / 2.00 / 1.95 | 0.000 vs 0.000 / 0.000 / 0.490 | **0.094 (12 B)** vs 14.209 / 12.484 / 12.000 |

## 瓶颈归因与边界说明

1. **`COPY IN` 受限于数据库持久化磁盘 WAL `fsync` 带宽**：双机私网与同机 UDS 下全部 10 个配置的 `copy_in` 批吞吐均收敛在 `2,069–2,278 batches/s`（有效载荷 `147.7–162.7 MiB/s`），客户端仅消耗 `0.04–0.10` 核，表明瓶颈完全位于单块云盘的持久化 `WALWrite` + `fsync`；在该非 CPU 受限负载上，`compio-multishot` 仍保持 `0.001 allocs/batch (27.9 B)` 的最低分配开销。
2. **高深度点查（`C=16, D=64/256`）触及 16 条 PostgreSQL 后端单核吞吐上限**：在双机私网与同机 UDS 的 `read D=64`、`tls D=64` 与 `group_batch` 中，`compio*` 将 16 个 PostgreSQL 后端进程推至 `15.3–16.0` 核（平均每条连接占满 1 个逻辑核、约 `2.0M–2.22M QPS`），触发 `summarize.py` 的连接并行度提示。尤其在 `compio-group`（单 `Sync` 组批）中，客户端仅用 **`0.39–0.50` 核**即跑满 16 条后端连接（折合单客户端逻辑核超 `4.4M QPS`、单物理核超 `5.5M QPS/core`）。
3. **完成式单次接收 vs `PreferMultishot` 的内存与分配权衡**：`compio-postgres` 自身协议与双环流水线在稳态下为严格零堆分配；普通完成式接收每次异步挂载 `Recv` 需向 `compio-driver` 提交 1 次 `128 B` Op 槽位（`D=1` 为 `1.000 alloc/op`，`D=64` 批量合并后摊薄至 `0.09–0.19 alloc/op`），而 `compio-multishot` 复用内核 Provided Buffer Ring，在明文 `read`、`write` 与 `copy_out` 稳态下实现严格 **`0.000 alloc/op (0.0 B/op)`**，代价是每个 worker 预留 `buffer_pool_size = 512` 的内核缓冲环使常驻 RSS 增加约 `3–7 MiB`。
4. **无缓冲后量子 TLS 1.3 的剩余分配来源**：`tls D=64` 下 `compio-multishot` 为 `1.062 alloc/op (87.4 B/op)`，该分配来自上游 `rustls`（`aws-lc-rs` 后端）`UnbufferedClientConnection` 解密每条 TLS 1.3 应用记录时的 AEAD 上下文开销，`compio-postgres` 自身解密直写 `RxBuffer` 通路无额外中间缓冲。

## 关键对照图表预览

### 双机私网（`ecs-vpc`）

![双机私网点查吞吐对照](ecs-vpc/charts/throughput-read.png)

![双机私网高深度流水线分位延迟](ecs-vpc/charts/latency-read-d64.png)

![双机私网写事务与后量子 TLS 吞吐](ecs-vpc/charts/workloads-write-tls.png)

![双机私网点查 CPU 与分配拆解](ecs-vpc/charts/resource-breakdown-read.png)

### 同机 Unix 域套接字（`ecs-uds`）

![同机 UDS 点查吞吐对照](ecs-uds/charts/throughput-read.png)

![同机 UDS 单在途分位延迟](ecs-uds/charts/latency-d1.png)

![同机 UDS 并发多路复用吞吐与尾延迟](ecs-uds/charts/concurrency-multiplexed.png)

![同机 UDS 点查 CPU 与分配拆解](ecs-uds/charts/resource-breakdown-read.png)

## 从归档汇总重新生成总览图表

安装绘图依赖后，可直接基于本目录归档的 `summary/` 与 `alloc-summary/` 重新渲染全部总览与分位延迟图：

```sh
python3 -m pip install -r bench-compare/requirements-charts.txt
python3 -B bench-compare/make_charts.py \
    --results-dir bench-compare/results/ecs-vpc/summary \
    --alloc-dir bench-compare/results/ecs-vpc/alloc-summary \
    --out-dir bench-compare/results/ecs-vpc/charts
python3 -B bench-compare/make_charts.py \
    --results-dir bench-compare/results/ecs-uds/summary \
    --alloc-dir bench-compare/results/ecs-uds/alloc-summary \
    --out-dir bench-compare/results/ecs-uds/charts
```
