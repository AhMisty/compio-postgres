# 对照基准结果归档目录契约

本文件定义 `compio-postgres` 与主流 Rust / Go PostgreSQL 客户端在专用 Linux 节点上的结果归档目录结构与图表渲染契约。
本地运行 `run-all.sh`、`campaign.py`、`summarize.py` 或 `make_charts.py` 在 `results/<run-id>/` 下生成的原始记录、汇总 CSV 与 PNG 图表
默认由 `bench-compare/.gitignore` 忽略，仅在完成复核与封存后按需显式发布正式归档批次。

硬件拓扑、内核参数与数据库基线定义见[双机内网测试环境](../environments/ecs-x86_64.md)；
工作负载、适配器对齐边界、样本门槛与分位统计口径见[对照基准说明](../README.md)。

## 推荐赛道与目录组织

正式全量压测按以下两个独立传输赛道归档至子目录：

- **`ecs-vpc/`（双机私网赛道）**：客户端节点（固定单物理核 `2` 逻辑线程）经私网连接独立 PostgreSQL 19 节点，
  覆盖明文与后量子 TLS 1.3 全部 9 个阶段
  （`read`、`group_batch`、`write`、`tx_pipeline`、`tls`、`tls_connect`、`copy_in`、`copy_out`、`concurrency`）。
- **`ecs-uds/`（同机 Unix 域套接字赛道）**：在同一多核节点实行客户端、监控器与 PostgreSQL 19 三方物理核严格隔离，
  覆盖明文全部 7 个阶段（`read`、`group_batch`、`write`、`tx_pipeline`、`copy_in`、`copy_out`、`concurrency`）。

每个赛道子目录统一包含三组产物：

- `summary/`：`native` 主赛道由 `campaign.py`（全阶段 `assemble` 子命令）或 `summarize.py` 生成的 `build-info.json`
  （含 `campaign.json`）、逐阶段跨轮中位数 `summary-<phase>.csv`、`tables-<phase>.md` 及 `timeseries-<phase>.csv`。
- `alloc-summary/`：同参数 `allocations` 诊断赛道的 `build-info.json`（含 `campaign.json`）、`summary-<phase>.csv`、
  `tables-<phase>.md` 与 `heap-timeseries-<phase>.csv`（提供精确 `allocs_per_op` 与 `alloc_bytes_per_op`）。
- `charts/`：由 `make_charts.py` 叠加 `native` 吞吐/分位延迟/CPU 与各阶段 `allocations` 每操作堆分配计数及字节渲染的全部 PNG 图表
  （含全阶段 `resource-breakdown-*.png` 与 `allocations-*.png`）。

## 渲染归档图表

安装绘图依赖：

```sh
python3 -m pip install -r bench-compare/requirements-charts.txt
```

基于双机私网赛道汇总生成总览与分位延迟图表：

```sh
python3 -B bench-compare/make_charts.py \
    --results-dir bench-compare/results/ecs-vpc/summary \
    --alloc-dir bench-compare/results/ecs-vpc/alloc-summary \
    --out-dir bench-compare/results/ecs-vpc/charts
```

基于同机 Unix 域套接字赛道汇总生成总览与分位延迟图表：

```sh
python3 -B bench-compare/make_charts.py \
    --results-dir bench-compare/results/ecs-uds/summary \
    --alloc-dir bench-compare/results/ecs-uds/alloc-summary \
    --out-dir bench-compare/results/ecs-uds/charts
```
