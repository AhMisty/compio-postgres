# 对照基准结果归档目录契约与 v0.3.1 实测汇总

本目录定义跨客户端对照基准的结果归档目录结构与图表渲染契约，并随仓归档 `compio-postgres 0.3.1`
（`source_sha256 = a13a404e9db7f55dc47be3dc35c8c97eaca735a7b0986c2ed1f3c06011e21eaa`，
`method_sha256 = 0c39c13d5a74aa7cc5042f21f84b461601a2625a4ce830c606364013ebef24b1`）
在专用 Linux 节点上的双赛道全量公平对照结果。
本地运行 `run-all.sh`、`campaign.py`、`summarize.py` 或 `make_charts.py` 在其他 `results/<run-id>/` 子目录生成的临时记录默认由 `bench-compare/.gitignore` 忽略。

硬件拓扑、内核参数与数据库基线定义见[双机内网测试环境](../environments/ecs-x86_64.md)；
工作负载、适配器对齐边界、样本门槛与分位统计口径见[对照基准说明](../README.md)。

## 推荐赛道与目录组织

正式全量压测按以下两个独立传输赛道归档至子目录（全部对照程序均经短测 `pilot.py` 在相同 `(C, W)` 网格上各自选出最优参数，再执行正反双轮成对正式封存）：

- **`ecs-vpc/`（双机私网赛道，576 个正式单元）**：客户端节点（`ecs.c9i.2xlarge`，压测进程固定单物理核 `CPU 0,1`）经内网连接独立 PostgreSQL 19.0 节点（`ecs.c9i.8xlarge`，数据库固定 `CPU 0–29` 共 15 颗物理核，监控器固定 `CPU 30,31`），覆盖明文与纯后量子密钥交换 TLS 1.3（`MLKEM1024` + 256 位 AEAD）全部 9 个阶段（`native` 288 单元 + `allocations` 288 单元）。
- **`ecs-uds/`（同机 Unix 域套接字赛道，424 个正式单元）**：在同一 `ecs.c9i.8xlarge` 节点实行三方物理核严格隔离——客户端固定单物理核 `CPU 0,1`，PostgreSQL 19.0 固定 `CPU 2–29`（14 颗物理核），监控器固定 `CPU 30,31`，覆盖明文全部 7 个阶段（`native` 212 单元 + `allocations` 212 单元）。

每个赛道子目录统一包含三组产物：

- `summary/`：`native` 主赛道由 `campaign.py assemble` 生成的 [`build-info.json`](ecs-vpc/summary/build-info.json)、[`campaign.json`](ecs-vpc/summary/campaign.json)、逐阶段跨轮中位数 `summary-<phase>.csv`、`tables-<phase>.md` 及 200 ms 资源时序 `timeseries-<phase>.csv`。
- `alloc-summary/`：同参数 `allocations` 诊断赛道的 [`build-info.json`](ecs-vpc/alloc-summary/build-info.json)、[`campaign.json`](ecs-vpc/alloc-summary/campaign.json)、`summary-<phase>.csv`、`tables-<phase>.md` 与 `heap-timeseries-<phase>.csv`（提供精确 `allocs_per_op` 与 `alloc_bytes_per_op`）。
- `charts/`：由 `make_charts.py` 叠加 `native` 吞吐/分位延迟/CPU 与各阶段 `allocations` 每操作堆分配计数及字节渲染的全部 PNG 图表（`ecs-vpc` 共 185 张、`ecs-uds` 共 131 张）。

| 阶段 | 双机私网（`ecs-vpc`）原生表 | 双机私网分配表 | 同机 UDS（`ecs-uds`）原生表 | 同机 UDS 分配表 |
| --- | --- | --- | --- | --- |
| `read` | [tables-read.md](ecs-vpc/summary/tables-read.md) | [alloc tables-read.md](ecs-vpc/alloc-summary/tables-read.md) | [tables-read.md](ecs-uds/summary/tables-read.md) | [alloc tables-read.md](ecs-uds/alloc-summary/tables-read.md) |
| `group_batch` | [tables-group_batch.md](ecs-vpc/summary/tables-group_batch.md) | [alloc tables-group_batch.md](ecs-vpc/alloc-summary/tables-group_batch.md) | [tables-group_batch.md](ecs-uds/summary/tables-group_batch.md) | [alloc tables-group_batch.md](ecs-uds/alloc-summary/tables-group_batch.md) |
| `write` | [tables-write.md](ecs-vpc/summary/tables-write.md) | [alloc tables-write.md](ecs-vpc/alloc-summary/tables-write.md) | [tables-write.md](ecs-uds/summary/tables-write.md) | [alloc tables-write.md](ecs-uds/alloc-summary/tables-write.md) |
| `tx_pipeline` | [tables-tx_pipeline.md](ecs-vpc/summary/tables-tx_pipeline.md) | [alloc tables-tx_pipeline.md](ecs-vpc/alloc-summary/tables-tx_pipeline.md) | [tables-tx_pipeline.md](ecs-uds/summary/tables-tx_pipeline.md) | [alloc tables-tx_pipeline.md](ecs-uds/alloc-summary/tables-tx_pipeline.md) |
| `tls` | [tables-tls.md](ecs-vpc/summary/tables-tls.md) | [alloc tables-tls.md](ecs-vpc/alloc-summary/tables-tls.md) | — | — |
| `tls_connect` | [tables-tls_connect.md](ecs-vpc/summary/tables-tls_connect.md) | [alloc tables-tls_connect.md](ecs-vpc/alloc-summary/tables-tls_connect.md) | — | — |
| `copy_in` | [tables-copy_in.md](ecs-vpc/summary/tables-copy_in.md) | [alloc tables-copy_in.md](ecs-vpc/alloc-summary/tables-copy_in.md) | [tables-copy_in.md](ecs-uds/summary/tables-copy_in.md) | [alloc tables-copy_in.md](ecs-uds/alloc-summary/tables-copy_in.md) |
| `copy_out` | [tables-copy_out.md](ecs-vpc/summary/tables-copy_out.md) | [alloc tables-copy_out.md](ecs-vpc/alloc-summary/tables-copy_out.md) | [tables-copy_out.md](ecs-uds/summary/tables-copy_out.md) | [alloc tables-copy_out.md](ecs-uds/alloc-summary/tables-copy_out.md) |
| `concurrency` | [tables-concurrency.md](ecs-vpc/summary/tables-concurrency.md) | [alloc tables-concurrency.md](ecs-vpc/alloc-summary/tables-concurrency.md) | [tables-concurrency.md](ecs-uds/summary/tables-concurrency.md) | [alloc tables-concurrency.md](ecs-uds/alloc-summary/tables-concurrency.md) |

## 双赛道代表性实测指标摘要

所有高吞吐阶段（`read D=64`、`group_batch`、`tls D=64`、`copy_in`、`copy_out`、`concurrency D=64 K=256`）的顶级配置单轮有效样本量均满足 `N >= 10^8`，按 `N_lat × (1 − p) >= 1` 门控连续分辨至 `p99.999999`。

### 1. 双机私网赛道（`ecs-vpc`）

| 场景 | 代表配置对比 | 吞吐 | `p50` (µs) | `p99` (µs) | `p99.9999` (µs) | `p99.999999` (µs) | 客户端核 | `alloc/op` (`B/op`) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `read` (`D=1`) | `compio-multishot` / `compio` vs `tokio-tpc` / `zero-compio` / `sqlx` / `pgx` | **397.8k** / **393.9k** vs 368.6k / 368.3k / 353.0k / 279.0k QPS | **79.9** / 80.6 vs 86.0 / 85.8 / 90.4 / 103.7 | **100.9** / 102.4 vs 108.5 / 112.1 / 117.2 / 215.0 | **514.0** / 531.0 vs 650.7 / 564.9 / 456.2 / 3,209 | — | **1.67** / 1.75 vs 1.94 / 1.91 / 1.94 / 1.47 | **0.000 (0 B)** / 1.000 vs 10.023 / 5.000 / 6.011 / 12.002 |
| `read` (`D=64`) | `compio-ring` / `compio` / `compio-multishot` vs `pgx` / `tokio-tpc` / `tokio` / `zero-compio` | **2,258.0k** / **2,228.6k** / **2,214.8k** vs 1,532.4k / 1,210.6k / 884.5k / 675.5k QPS | 832.5 / 850.9 / 861.2 vs 556.0 / 805.9 / 832.5 / 363.5 | 3,845 / 3,866 / 3,862 vs 2,326 / 1,246 / 5,416 / 623.4 | 7,195 / 6,921 / 7,580 vs 6,481 / 3,183 / 12,945 / 2,826 | 8,580 / 7,678 / 8,640 vs 7,184 / 3,587 / 15,335 / 3,475 | **1.00** vs 1.96 / 2.00 / 1.98 / 1.75 | 0.102 / 0.091 / **0.000 (0 B)** vs 12.094 / 14.393 / 13.366 / 3.174 |
| `group_batch` (`D=64` / `256`) | `compio-group:64` / `256` vs `zero-compio-group:64` / `pgx-group:64` / `pgx-batch:64` | **2,104.4k** / **2,235.5k** vs 2,067.5k / 1,972.4k / 1,316.1k QPS | **468.2** / 1,656 vs 474.1 / 855.0 / 587.5 | **660.5** / 2,448 vs 664.6 / 3,511 / 2,471 | 1,943 / 4,026 vs 1,689 / 8,143 / 6,326 | **2,055** / 4,137 vs 2,228 / 8,168 / 6,455 | **0.39** / **0.29** vs 0.71 / 1.56 / 1.96 | **0.016 (2 B)** / **0.008 (1 B)** vs 2.031 / 8.125 / 16.140 |
| `write` (3 往返事务) | `compio-multishot` / `compio-pool` vs `zero-compio` / `tokio-tpc` / `sqlx` / `pgx` | **112.8k** / **110.8k** vs 106.1k / 105.3k / 99.9k / 84.9k tx/s | **532.2** / 548.6 vs 574.2 / 570.9 / 581.4 / 654.3 | 1,402 / **1,314** vs 1,377 / 1,468 / 3,448 / 3,369 | 6,343 / **5,447** vs 7,514 / 8,746 / 7,463 / 7,661 | — | **1.40** / 1.46 vs 1.54 / 1.54 / 1.62 / 1.48 | **0.000 (0 B)** / 3.000 vs 9.000 / 26.037 / 18.033 / 11.000 |
| `tx_pipeline` (1 往返事务) | `compio-tx-pipeline` vs `zero-compio-tx-pipeline` / `pgx-tx-pipeline` | **157.2k** vs 150.8k / 147.6k tx/s | **355.8** vs 366.8 / 364.5 | 2,156 vs 2,121 / 3,309 | 7,662 vs 7,523 / 7,085 | — | **0.51** vs 0.62 / 1.13 | **1.000 (128 B)** vs 6.001 / 26.001 |
| `tls` (`D=64`, `MLKEM1024`) | `compio-ring` / `compio` / `compio-service` vs `pgx` / `tokio-tpc` / `tokio` / `zero-compio` | **2,228.3k** / **2,204.9k** / **2,107.6k** vs 1,257.1k / 987.2k / 747.1k / 496.0k QPS | 863.2 / 861.2 / 953.3 vs 699.4 / 967.7 / 965.6 / 517.9 | 3,823 / 3,812 / **1,699** vs 2,668 / 1,502 / 6,612 / 659.7 | 7,745 / 8,032 / **4,126** vs 6,924 / 2,260 / 16,253 / 3,131 | 9,894 / 8,641 / **4,800** vs 7,726 / 2,600 / 17,738 / — | 2.00 vs 1.98 / 2.00 / 1.99 / 1.89 | **1.127 (92 B)** / 1.126 / 1.090 vs 12.094 / 15.433 / 14.698 / 9.674 |
| `tls_connect` (`MLKEM1024`) | `compio` vs `zero-compio` / `sqlx` / `tokio-tpc` / `pgx` / `diesel` | **1,847.4** vs 1,660.0 / 1,297.9 / 1,204.7 / 1,141.4 / 1,038.6 conn/s | **4,272** vs 4,740 / 6,149 / 6,583 / 6,923 / 7,525 | **5,283** vs 6,199 / 6,751 / 8,785 / 9,728 / 9,434 | — | — | **1.48** vs 1.50 / 1.54 / 1.72 / 1.92 / 1.56 | **135.4 (47.7 KiB)** vs 245.1 / 181.6 / 203.2 / 706.5 / 293.2 |
| `copy_in` (WAL `fsync` 受限) | `compio-multishot` / `compio` (`C=4`) vs `tokio-tpc` / `pgx` / `diesel-sync-copy` / `sqlx` | 2.22M / 2.09M vs 2.23M / 2.14M / 2.21M / 2.07M rows/s | 2,246 / 1,889 vs 2,244 / 1,842 / 2,240 / 1,904 | 11,063 / 2,503 vs 11,308 / 2,463 / 11,434 / 2,528 | — | — | **0.03** / **0.03** vs 0.04 / 0.06 / 0.05 / 0.04 | **0.000 (0 B)** / 0.002 vs 0.021 / 0.011 / 0.010 / 0.001 |
| `copy_out` | `diesel-sync-copy` / `compio-multishot` / `compio` vs `pgx` / `sqlx` / `tokio` | 22.78M / **22.20M** / **20.31M** vs 16.97M / 14.09M / 13.78M rows/s | 0.06 / **0.04** / **0.03** vs 0.09 / 0.12 / 0.11 | 0.10 / **0.09** / **0.05** vs 1.25 / 1.29 / 0.22 | 2,016 / **217.1** / 5,037 vs 22,052 / 31,814 / 2,394 | 207,683 / 103,780 / **5,725** vs 47,018 / 52,884 / 3,341 | 1.90 / **1.65** / **1.00** vs 1.99 / 1.99 / 2.00 | **0.000 (0 B)** vs 0.000 / 0.000 / 0.036 |
| `concurrency` (`D=1, K=256`) | `compio-pool` vs `deadpool` / `diesel` / `pgxpool` / `compio-pool-crate` / `sqlx-pool` | **213.1k** vs 206.2k / 199.8k / 183.4k / 135.9k / 102.2k QPS | **1,201** vs 1,242 / 1,283 / 1,355 / 124.2 / 2,502 | **1,254** vs 1,285 / 1,330 / 2,237 / 154.5 / 2,597 | **1,984** vs 2,363 / 1,986 / 4,675 / 12,001,289 / 3,548 | — | **0.75** vs 0.94 / 1.59 / 1.29 / 1.75 / 0.98 | **1.000 (128 B)** vs 10.023 / 28.020 / 9.008 / 3.002 / 8.019 |
| `concurrency` (`D=64, K=256`) | `compio-service` vs `tokio-tpc-mux` / `tokio-mux` / `pgx-mux` / `compio-bridge` | **1,616.3k** vs 1,132.4k / 821.5k / 809.4k / 506.9k QPS | **155.9** vs 222.7 / 311.6 / 280.6 / 502.5 | **234.5** vs 319.0 / 383.7 / 967.7 / 850.9 | **2,295** vs 2,631 / 2,423 / 4,663 / 1,296 | **2,522** vs 3,503 / 2,718 / 5,344 / — | 2.00 vs 2.00 / 1.98 / 1.85 / 1.38 | **0.205 (26 B)** vs 13.885 / 11.866 / 12.009 / 16.066 |

### 2. 同机 Unix 域套接字赛道（`ecs-uds`）

| 场景 | 代表配置对比 | 吞吐 | `p50` (µs) | `p99` (µs) | `p99.9999` (µs) | `p99.999999` (µs) | 客户端核 | `alloc/op` (`B/op`) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `read` (`D=1`) | `compio` / `compio-pool` / `compio-multishot` vs `zero-compio` / `tokio-tpc` / `sqlx` / `pgx` | **641.5k** / **634.1k** / **612.1k** vs 543.3k / 453.5k / 400.4k / 375.2k QPS | 49.4 / 50.0 / **25.9** vs 57.9 / 35.7 / 38.5 / 73.7 | 58.9 / 58.2 / **32.1** vs 70.4 / 43.0 / 67.1 / 229.9 | 302.8 / 235.3 / **104.0** vs 165.9 / 195.5 / 113.5 / 4,927 | — | 2.00 | 1.000 / 1.000 / **0.000 (0 B)** vs 5.000 / 10.023 / 6.011 / 12.001 |
| `read` (`D=64`) | `compio-ring` (`C=32`) / `compio` (`C=16`) vs `pgx` / `tokio-tpc` / `tokio` / `zero-compio` | **2,274.7k** / **2,098.4k** vs 1,294.9k / 996.7k / 862.7k / 755.0k QPS | 787.5 / **458.2** vs 648.2 / 1,029 / 734.2 / 338.9 | 3,825 / **691.2** vs 2,885 / 1,097 / 6,989 / 360.2 | 8,314 / **778.1** vs 8,800 / 1,375 / 16,607 / 427.7 | 8,896 / **813.6** vs 9,656 / 1,671 / 19,048 / — | 2.00 | 0.131 / 0.137 (`multishot` **0.000**) vs 12.094 / 14.413 / 13.657 / 3.193 |
| `group_batch` (`D=64` / `256`) | `compio-group:64` / `256` vs `zero-compio-group:64` / `pgx-group:64` / `pgx-batch:64` | **2,225.2k** / **2,247.5k** vs 2,193.2k / 1,895.5k / 1,366.0k QPS | **424.7** / 1,584 vs 427.5 / 436.2 / 562.4 | **664.6** / 2,582 vs 666.6 / 1,750 / 2,403 | 1,875 / 3,830 vs 1,226 / 5,750 / 6,243 | 2,375 / 3,931 vs 1,813 / 5,893 / 6,323 | **0.37** / **0.29** vs 0.83 / 1.48 / 1.96 | **0.016 (2 B)** / **0.008 (1 B)** vs 2.031 / 8.125 / 16.140 |
| `write` (3 往返事务) | `compio-multishot` / `compio-service` vs `zero-compio` / `tokio-tpc` / `sqlx` / `pgx` | **151.0k** / **148.0k** vs 137.2k / 132.4k / 115.7k / 99.1k tx/s | **375.6** / 383.7 vs 432.4 / 439.0 / 489.0 / 535.3 | 2,364 / 2,567 vs **1,693** / 2,209 / 3,489 / 3,673 | **6,127** / 7,920 vs 6,926 / 10,985 / 8,239 / 8,989 | — | **1.61** / 1.70 vs 1.66 / 1.73 / 1.68 / 1.50 | **0.000 (0 B)** / 3.000 vs 9.000 / 26.036 / 18.034 / 11.000 |
| `tx_pipeline` (1 往返事务) | `compio-tx-pipeline` vs `zero-compio-tx-pipeline` / `pgx-tx-pipeline` | **204.6k** vs 194.0k / 177.1k tx/s | **277.5** vs 291.3 / 306.7 | **1,191** vs 1,830 / 2,057 | 6,023 vs 12,741 / 5,844 | — | **0.88** vs 1.02 / 1.23 | **1.000 (128 B)** vs 6.000 / 26.001 |
| `copy_in` (WAL `fsync` 受限) | `compio-sync` / `pgx` / `diesel-sync-copy` / `tokio` / `compio` / `compio-multishot` | 2.23M / 2.23M / 2.22M / 2.20M / 2.19M / 2.18M rows/s | 1,725 / 1,721 / 1,721 / 1,715 / **1,713** / 1,717 | 3,395 / 4,186 / 4,603 / 5,295 / 5,763 / 5,960 | — | — | 0.10 / 0.07 / 0.06 / 0.06 / 0.05 / **0.04** | 0.027 / 0.011 / 0.010 / 0.021 / 0.002 / **0.000 (0 B)** |
| `copy_out` | `compio` / `compio-multishot` vs `diesel-sync-copy` / `pgx` / `tokio-tpc` / `sqlx` | **33.65M (2,485 MiB/s)** / **32.70M (2,415 MiB/s)** vs 24.87M / 17.13M / 14.88M / 13.86M rows/s | **0.04** / **0.04** vs 0.06 / 0.10 / 0.10 / 0.12 | **0.07** / 0.08 vs 0.14 / 1.63 / 0.19 / 1.65 | 464.5 / 545.6 vs **388.3** / 1,518 / 638.9 / 2,520 | 692.3 / **658.2** vs 730.8 / 7,970 / 908.1 / 10,272 | 2.00 | **0.000 (0 B)** vs 0.000 / 0.000 / 0.036 / 0.000 |
| `concurrency` (`D=1, K=64` / `256`) | `compio-pool` vs `compio-pool-crate` / `deadpool` / `pgxpool` / `sqlx-pool` | **555.3k** (`K=64`) / **554.7k** (`K=256`) vs 417.7k (`K=64`) / 363.7k / 273.6k / 178.6k QPS | 115.7 (`K=64`) / 461.8 (`K=256`) vs 36.9 / 174.8 / 213.5 / 358.1 | 136.2 / **486.9** vs 54.0 / 207.6 / 769.0 / 382.2 | **239.8** / **591.2** vs 12,000,078 / 312.8 / 3,592 / 490.6 | — | 2.00 vs 2.00 / 1.94 / 1.71 / 1.94 | **1.000 (128 B)** vs 1.550 / 10.023 / 9.009 / 8.019 |
| `concurrency` (`D=64, K=256`) | `compio-service` vs `tokio-tpc-mux` / `tokio-mux` / `pgx-mux-drain` / `pgx-mux` / `compio-bridge` | **1,842.5k** vs 972.6k / 805.7k / 757.2k / 752.1k / 437.4k QPS | **164.9** vs 260.4 / 319.0 / 302.8 / 311.8 / 586.2 | **195.6** vs 375.6 / 565.0 / 1,111 / 1,119 / 959.5 | 486.7 vs **484.4** / 778.5 / 5,699 / 4,960 / 1,306 | 1,046 vs **676.1** / — / — / — / — | 2.00 vs 2.00 / 2.00 / 1.92 / 1.94 / 1.31 | **0.096 (12 B)** vs 14.016 / 12.479 / 12.051 / 12.039 / 16.135 |

## 全链路性能优势的微架构成因

在不受磁盘持久化 `fsync` 或物理网络固定 RTT 封顶的所有客户端受限场景中，`compio-postgres` 在吞吐、单核 CPU 效率、系统调用次数、稳态堆分配与高并发尾延迟上同时取得领先，核心源于以下五层全链路协同设计：

1. **单线程 Worker-Per-Core 与 `io_uring` 完成式/多发射通路（消除跨线程调度与系统调用开销）**：
   - 连接、预备语句与池化状态严格归属所属 Compio worker 线程，全程无跨线程 `Mutex`、原子工作窃取或跨运行时通道切换（对比 `compio-bridge` 单轮 `2.6M–4.1M` 次上下文切换、多线程 `tokio` `342k` 次切换，本库在 `ecs-vpc` `read D=64` 完成 `10^8` 次查询全程仅 `212–319` 次上下文切换）。
   - Unix 完成式驱动结合乐观非阻塞 `MSG_DONTWAIT` 直写/续读、`io_uring` `IORING_CQE_F_SOCK_NONEMPTY` 续读判定与 `PreferMultishot` 内核缓冲环，使稳态用户态 `read/write` 系统调用降至 `0.000 calls/op`，单操作客户端总 CPU 耗时压至 **`0.44 µs/op`**（`group_batch D=256` 下仅消耗 **`0.29` 逻辑核**即驱动 **`2.25M QPS`**，折合单逻辑核处理能力超 **`7.7M QPS`**）。
2. **双层 96 字节预烘焙报文模板、64 槽内联在途环与多帧融合排空（稳态零堆分配）**：
   - `PreparedStatement` 在预备阶段直接将 `Bind + Execute [+ Sync]` 固定字节预烘焙进 3 条缓存行内，0–4 个定长标量整块直写 `TxRing` 并原位回填参数，配合连接内嵌的 64 槽 2 字节列布局索引环与接收侧单次借用多帧融合连续排空，彻底消除每次查询的临时参数容器、在途节点与行缓冲重分配。
   - 实测 `compio-multishot` 在明文点查、写事务与 `COPY IN/OUT` 下为严格 **`0.000 alloc/op (0 B)`**，常规完成式在高深度流水线下摊薄至 **`0.008–0.137 alloc/op (1–18 B)`**（对照选型普遍为 `3.2–78 alloc/op`、`186 B–18.9 KiB/op`）。
3. **单往返流水线写事务（`PreparedTransaction`）与预备语句零拷贝 `COPY`**：
   - `PreparedTransaction` 将 `[BEGIN, 业务预备语句, COMMIT, Sync]` 合并为单次网络往返并跳过服务端重复 SQL 解析，在 `synchronous_commit=on` 下将单物理核持久化写吞吐提升至 VPC **`157.2k tx/s`**（仅耗 `0.51` 核）与 UDS **`204.6k tx/s`**（`p99` 较 `zero-postgres` 低 `35%`、较 Go `pgx` 低 `42%`）。
   - `copy_out_prepared` 跳过每批 SQL 解析并在连续接收缓冲上融合排空 `CopyData` 帧，在同机 UDS 达到 **`33.65M rows/s`（`2,485 MiB/s` = `2.43 GiB/s`）**，领先 C `libpq` 同步流 `35%`、Go `pgx` `1.96 倍`、`tokio-postgres` `2.26 倍`。
4. **无缓冲后量子 TLS 1.3（`MLKEM1024` + 256 位 AEAD）就地加解密与握手合包**：
   - 直接驱动 `rustls::UnbufferedClientConnection`，发送侧跨多段 `TxRing` 合并加密为满帧 16 KiB TLS 1.3 记录，接收侧直接在密文缓冲或 `io_uring` `BufferRef` 上零拷贝就地解密排空（保持 16 KiB 记录驻留 L1d 缓存），使后量子 `tls D=64` 达到 **`2.23M QPS`**（相对明文损耗仅 `1.3%`，为 Go `pgx` 的 **1.77 倍**、`tokio-tpc` 的 **2.26 倍**、多线程 `tokio` 的 **2.98 倍**、`zero-postgres` 的 **4.49 倍**）。
   - 新建连接将 `ClientFinished` 与首帧加密 `StartupMessage` 单次合并写出，并基于 `sha2::compress256` 预计算 `SCRAM-SHA-256-PLUS` 中间态，使 `tls_connect` 以 **`1,847.4 conn/s`** 与最低每连接分配（`135.4 allocs / 47.7 KiB`）领先全部 10 套驱动与 ORM。
5. **服务层严格 FIFO `LocalPool`、侵入式 Slab FIFO `BatchDispatcher` 与定容双环 `BatchRing`**：
   - `LocalPool` 在存在排队协程时严格按 FIFO 直接移交热连接租约，在同机 UDS `concurrency`（`D=1, K=64`）跑出 **`555.3k QPS`**（领先 `deadpool` **1.53 倍**、`pgxpool` **2.03 倍**、`sqlx-pool` **3.11 倍**、`zero-postgres Pool` **3.38 倍**）的同时，将 `p99.9999` 稳定在 `239.8 µs`。
   - `BatchDispatcher` 通过侵入式双向链表 Slab FIFO（O(1) 入队与中段取消）与借用式 `submit` 将高并发异步任务自动聚合为连接内流水线，在 `K=256` 下达到 VPC **`1.62M QPS`** 与 UDS **`1.84M QPS`**（`p99 = 195.6 µs`，`0.096 alloc/op`），领先 `tokio-tpc-mux` **1.43–1.89 倍**、`tokio-mux` **1.97–2.29 倍**、Go `pgx-mux` **2.00–2.45 倍**、`compio + tokio 桥接` **3.19–4.21 倍**；`BatchRing` 进一步免除每请求独立 `Future`/`Waker`，在单连接流水线下达 **`2.26M–2.27M QPS`**。

## 物理瓶颈归因与诚实边界说明

1. **单客户端线程推满 30 / 28 核 PostgreSQL 服务端（`db_saturated` 唯一触发者）**：
   - 在全部 1,000 个正式测量单元中，所有非本库客户端均在自身 2 个客户端逻辑核打满时远未触及数据库 CPU 上限（数据库仅消耗 `2.3–10.0` 核）；唯独本库在 `C=32, D=64`（`ecs-vpc` 的 `read`、`tls` 与 `ecs-uds` 的 `compio-ring`）中，**仅凭客户端 `1.00` 个逻辑核（`0.44 µs/op`）即可驱动服务端全部 `29.99 / 30.00`（或 `28.00 / 28.00`）个逻辑核满载**，触发 `db_saturated = 1` 诚实标注。
   - 在未触及数据库饱和的 `C=16, D=64`（如 `ecs-uds` `compio` `2,098.4k QPS`、`ecs-vpc` `compio-service` `tls` `2,107.6k QPS`）与单 `Sync` 组批 `compio-group:256`（客户端仅耗 **`0.29` 核**即达 `2,247.5k QPS`，折合每客户端逻辑核超 **`7.7M QPS`**）下，本库同样大幅领先。
2. **`COPY IN` 受限于单块云盘持久化 WAL `fsync` 带宽（全客户端持平）**：
   - 双机私网与同机 UDS 下全部 9 套实现的 `copy_in` 吞吐均收敛在 `2.07M–2.23M rows/s`（`147.6–159.6 MiB/s`），客户端 CPU 仅占 `0.03–0.10` 核，物理上限完全由服务端单块 NVMe 云盘的 `WALWrite` + `fsync` 与检查点刷盘决定；在该 I/O 受限场景下，`compio-multishot` 保持最低客户端 CPU（`0.03–0.04` 核）与严格 **`0.000 alloc/row (0 B)`**。
3. **`COPY OUT` 双赛道差异（私网 TCP C `libpq` 略高 2.6% vs 同机 UDS 本库反超 35%）**：
   - 在 `ecs-vpc` 私网 TCP（`C=4`）下，基于 C `libpq` 同步阻塞读取的 `diesel-sync-copy`（`22.78M rows/s`，`1.90` 核）比 `compio-multishot`（`22.20M rows/s`，`1.65` 核）高约 `2.6%`，但 `compio-multishot` 客户端 CPU 更低且 `p99.9999` 行交付间隔低 **9.3 倍**（`217.1 µs` vs `2,015.9 µs`），单线程 `compio`（`W=1`）更以 `1.00` 核跑出 `20.31M rows/s` 且 `p99.999999` 低 **36 倍**；
   - 在剥离网卡软中断的 `ecs-uds` 同机套接字下，`compio`（**`33.65M rows/s` / `2.43 GiB/s`**）与 `compio-multishot`（**`32.70M rows/s` / `2.36 GiB/s`**）凭借预备语句扩展协议与多帧融合连续排空反超 `diesel-sync-copy`（`24.87M rows/s`）达 **1.35 倍**、领先 Go `pgx` **1.96 倍**、领先 `tokio-postgres` **2.26 倍**。
4. **连接池排队公平性（外部 `compio-pool` 饥饿长尾 vs 内置 `LocalPool` 严格 FIFO）**：
   - 在 `concurrency` 独占租借（`C=16, K=64/256`）中，外部通用池 `compio-pool 0.1.0`（`compio-pool-crate`）因非公平唤醒导致热协程反复抢占归还连接，呈现双峰分布（`p50` 仅 `36.9–124.2 µs`，被饿死协程在 `p99.99`–`p99.9999` 拖尾至 `12.0 s`）；本库内置 `LocalPool` 在存在排队者时严格按 FIFO 直接移交租约，吞吐夺冠（UDS `555.3k QPS`）的同时将 `p99.9999` 稳定控制在 `239.8–591.2 µs`。
5. **完成式单次接收、`PreferMultishot` 与无缓冲后量子 TLS 分配构成**：
   - 本库协议栈与双环队列稳态零堆分配：单次完成式接收每次向 `compio-driver` 挂载 `Recv` 分配 1 个 `128 B` Op 槽位（`D=1` 为 `1.000 alloc/op`，`D=64` 批量收发摊薄至 `0.09–0.21 alloc/op`）；`compio-multishot` 复用内核 Provided Buffer Ring，在明文 `read`、`write`、`copy_in`、`copy_out` 下实现严格 **`0.000 alloc/op (0.0 B/op)`**（每 worker 预留 `4 MiB` 缓冲池使稳态 RSS 增加约 `3–7 MiB`）。
   - `tls D=64` 下 `compio-multishot` 的 `1.062 alloc/op (83.4 B/op)` 来自上游 `rustls`（`aws-lc-rs`）`UnbufferedClientConnection` 逐条 TLS 1.3 记录的 AEAD 状态开销，本库就地解密通路本身零中间缓冲分配。

## 关键对照图表预览

### 双机私网（`ecs-vpc`）

![双机私网点查吞吐对照](ecs-vpc/charts/throughput-read.png)

![双机私网高深度流水线分位延迟](ecs-vpc/charts/latency-read-d64.png)

![双机私网写事务与后量子 TLS 吞吐](ecs-vpc/charts/workloads-write-tls.png)

![双机私网单往返流水线事务吞吐](ecs-vpc/charts/throughput-tx-pipeline.png)

![双机私网后量子 TLS 建连吞吐](ecs-vpc/charts/throughput-tls-connect.png)

![双机私网点查 CPU 与分配拆解](ecs-vpc/charts/resource-breakdown-read.png)

### 同机 Unix 域套接字（`ecs-uds`）

![同机 UDS 点查吞吐对照](ecs-uds/charts/throughput-read.png)

![同机 UDS 单在途分位延迟](ecs-uds/charts/latency-d1.png)

![同机 UDS COPY 批量吞吐对照](ecs-uds/charts/workloads-copy.png)

![同机 UDS 并发多路复用吞吐与尾延迟](ecs-uds/charts/concurrency-multiplexed.png)

![同机 UDS 点查 CPU 与分配拆解](ecs-uds/charts/resource-breakdown-read.png)

## 渲染归档图表

安装绘图依赖：

```sh
python3 -m pip install -r bench-compare/requirements-charts.txt
```

基于双机私网赛道汇总重新生成全部图表：

```sh
python3 -B bench-compare/make_charts.py \
    --results-dir bench-compare/results/ecs-vpc/summary \
    --alloc-dir bench-compare/results/ecs-vpc/alloc-summary \
    --out-dir bench-compare/results/ecs-vpc/charts
```

基于同机 Unix 域套接字赛道汇总重新生成全部图表：

```sh
python3 -B bench-compare/make_charts.py \
    --results-dir bench-compare/results/ecs-uds/summary \
    --alloc-dir bench-compare/results/ecs-uds/alloc-summary \
    --out-dir bench-compare/results/ecs-uds/charts
```
