#!/usr/bin/env python3
"""将对照基准汇总结果与 200 ms 时序采样绘制为高清晰度 PNG 图表。"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
from itertools import islice
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

import build_info
from summarize import CLIENT_ORDER as CLIENTS, DISPLAY, PERCENTILES as REPORT_PERCENTILES, display_name

COPY_NAMES = DISPLAY | {
    "compio": "compio-postgres (completion)",
    "tokio": "tokio-postgres (multi-thread)",
    "tokio-tpc": "tokio-postgres (thread-per-core)",
}

SHORT_NAMES = {
    "diesel-sync-copy": "diesel-pq",
    "seaorm-sqlx-copy": "sea-sqlx",
    "compio": "compio",
    "compio-ring": "cpg-ring",
    "compio-multishot": "cpg-ms",
    "compio-group": "cpg-grp",
    "compio-tx-pipeline": "cpg-txp",
    "compio-pool": "cpg-pool",
    "compio-pool-crate": "ext-pool",
    "compio-service": "cpg-svc",
    "zero-compio": "zero",
    "zero-compio-group": "zero-grp",
    "zero-compio-pool": "zero-p",
    "zero-compio-tx-pipeline": "zero-txp",
    "compio-bridge": "cpg-brg",
    "compio-sync": "cpg-sync",
    "tokio": "tokio",
    "tokio-tpc": "tok-tpc",
    "tokio-tpc-mux": "tok-tmux",
    "tokio-mux": "tok-mux",
    "deadpool": "deadpool",
    "sqlx": "sqlx",
    "sqlx-pool": "sqlx-p",
    "diesel": "diesel",
    "seaorm": "seaorm",
    "pgx": "pgx",
    "pgx-group": "pgx-grp",
    "pgx-batch": "pgx-bat",
    "pgx-tx-pipeline": "pgx-txp",
    "pgxpool": "pgx-p",
    "pgx-mux": "pgx-mux",
    "pgx-mux-drain": "pgx-drain",
}

COLORS = {
    "diesel-sync-copy": (109, 40, 217),
    "seaorm-sqlx-copy": (49, 46, 129),
    "compio": (14, 116, 144),
    "compio-ring": (8, 145, 178),
    "compio-multishot": (6, 182, 212),
    "compio-group": (15, 118, 110),
    "compio-tx-pipeline": (5, 150, 105),
    "compio-pool": (56, 189, 248),
    "compio-pool-crate": (96, 165, 250),
    "compio-service": (2, 132, 199),
    "zero-compio": (101, 163, 13),
    "zero-compio-group": (77, 124, 15),
    "zero-compio-pool": (132, 204, 22),
    "zero-compio-tx-pipeline": (63, 98, 18),
    "compio-bridge": (100, 116, 139),
    "compio-sync": (148, 163, 184),
    "tokio": (234, 88, 12),
    "tokio-tpc": (194, 65, 12),
    "tokio-tpc-mux": (154, 52, 18),
    "tokio-mux": (251, 146, 60),
    "deadpool": (245, 158, 11),
    "sqlx": (124, 58, 237),
    "sqlx-pool": (167, 139, 250),
    "diesel": (22, 163, 74),
    "seaorm": (220, 38, 38),
    "pgx": (217, 70, 239),
    "pgx-group": (134, 25, 143),
    "pgx-batch": (162, 28, 175),
    "pgx-tx-pipeline": (147, 51, 234),
    "pgxpool": (244, 114, 182),
    "pgx-mux": (192, 38, 211),
    "pgx-mux-drain": (111, 17, 115),
}

PERCENTILES = [(f"{name}_us", "p" + f"{100 * numerator / denominator:.8f}".rstrip("0").rstrip("."))
               for name, numerator, denominator in REPORT_PERCENTILES]

INK = (24, 24, 27)
MUTED = (100, 116, 139)
GRID = (226, 232, 240)
PANEL = (248, 250, 252)


def load_font(size: int) -> ImageFont.ImageFont:
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        pass
    for name in ("DejaVuSans.ttf", "LiberationSans-Regular.ttf", "Arial.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def draw_text(draw: ImageDraw.ImageDraw, pos: tuple[float, float], text: str, font: ImageFont.ImageFont, fill=INK, anchor="la") -> None:
    draw.text(pos, text, font=font, fill=fill, anchor=anchor)


def format_compact(v: float) -> str:
    if v >= 1_000_000:
        return f"{v / 1_000_000:.2f}M"
    if v >= 10_000:
        return f"{v / 1_000:.1f}k"
    if v >= 100:
        return f"{v:.0f}"
    if v >= 10:
        return f"{v:.1f}"
    return f"{v:.3g}" if 0 < v < 0.01 else f"{v:.2f}"


class Canvas:
    def __init__(self, width: int, height: int, title: str, subtitle: str = "") -> None:
        self.image = Image.new("RGB", (width, height), "white")
        self.draw = ImageDraw.Draw(self.image)
        self.width = width
        self.height = height
        self.font_title = load_font(26)
        self.font_sub = load_font(15)
        self.font_label = load_font(15)
        self.font_tick = load_font(13)
        self.font_small = load_font(12)
        draw_text(self.draw, (width / 2, 18), title, self.font_title, anchor="ma")
        self.top = 92
        if subtitle:
            draw_text(self.draw, (width / 2, 52), subtitle, self.font_sub, MUTED, anchor="ma")
            self.top = 96

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.image.save(path)


def nice_ticks(y_min: float, y_max: float) -> list[float]:
    span = y_max - y_min
    if span <= 0:
        return [y_min]
    mag = 10.0 ** math.floor(math.log10(span / 5))
    step = mag
    for mult in (1.0, 2.0, 2.5, 5.0, 10.0):
        step = mult * mag
        if span / step <= 8:
            break
    ticks = []
    idx = 0
    while y_min + step * idx <= y_max + step * 1e-9 and idx < 40:
        ticks.append(y_min + step * idx)
        idx += 1
    return ticks


def draw_frame(canvas: Canvas, left: int, top: int, right: int, bottom: int, y_label: str, y_min: float, y_max: float, log_scale: bool = False) -> None:
    d = canvas.draw
    d.rectangle((left, top, right, bottom), fill=PANEL, outline=GRID)
    draw_text(d, (left, top - 24), y_label, canvas.font_label, MUTED)
    if log_scale:
        low = max(y_min, 1e-9)
        hi = max(y_max, low * 10)
        b_dec = math.floor(math.log10(low))
        t_dec = math.ceil(math.log10(hi))
        ticks = [m * 10.0**dec for dec in range(b_dec, t_dec + 1) for m in (1, 2, 5) if low <= m * 10.0**dec <= hi]
        low_log, hi_log = math.log10(low), math.log10(hi)
    else:
        ticks = nice_ticks(y_min, y_max)
    for val in ticks:
        frac = ((math.log10(val) - low_log) / (hi_log - low_log)) if log_scale else (0.0 if y_max <= y_min else (val - y_min) / (y_max - y_min))
        y = bottom - frac * (bottom - top)
        d.line((left, y, right, y), fill=GRID, width=1)
        draw_text(d, (left - 8, y), format_compact(val), canvas.font_tick, MUTED, anchor="rm")
    d.line((left, bottom, right, bottom), fill=MUTED, width=1)
    d.line((left, top, left, bottom), fill=MUTED, width=1)


def draw_vertical_text(canvas: Canvas, x: float, y: float, text: str, font: ImageFont.ImageFont, fill=INK) -> None:
    bbox = canvas.draw.textbbox((0, 0), text, font=font)
    tw, th = max(1, bbox[2] - bbox[0] + 4), max(1, bbox[3] - bbox[1] + 4)
    txt = Image.new("RGBA", (tw, th), (255, 255, 255, 0))
    ImageDraw.Draw(txt).text((2, 0), text, font=font, fill=fill + (255,))
    rot = txt.rotate(90, expand=True)
    canvas.image.paste(rot, (int(round(x - rot.width / 2)), int(round(y - rot.height))), rot)


def draw_bar_group(
    canvas: Canvas,
    left: float,
    right: float,
    top: float,
    bottom: float,
    values: list[tuple[str, float, tuple[int, int, int]]],
    y_max: float,
    labels: list[str],
    label_y_offset: int = 0,
    saturation: list[bool] | None = None,
) -> None:
    d = canvas.draw
    if not values:
        return
    slot = (right - left) / len(values)
    bw = slot * 0.74
    for i, (_, val, color) in enumerate(values):
        cx = left + slot * (i + 0.5)
        h = 0.0 if y_max <= 0 else max(0.0, min(1.0, val / y_max)) * (bottom - top)
        d.rectangle((cx - bw / 2, bottom - h, cx + bw / 2, bottom), fill=color, outline=(255, 255, 255))
        value_label = format_compact(val) + ("*" if saturation and saturation[i] else "")
        if slot < 42:
            draw_vertical_text(canvas, cx, bottom - h - 4, value_label, canvas.font_small, INK)
        else:
            draw_text(d, (cx, bottom - h - 3), value_label, canvas.font_small, INK, anchor="ms")
    ly = bottom + 8 + label_y_offset
    for line in labels:
        draw_text(d, ((left + right) / 2, ly), line, canvas.font_tick, INK, anchor="ma")
        ly += 15


def draw_legend(canvas: Canvas, x: float, y: float, items: list[tuple[str, tuple[int, int, int]]], cols: int = 1) -> None:
    d = canvas.draw
    col_w = (canvas.width - x - 30) / cols
    for idx, (label, color) in enumerate(items):
        cx = x + (idx % cols) * col_w
        cy = y + (idx // cols) * 20
        d.rectangle((cx, cy + 3, cx + 14, cy + 14), fill=color)
        draw_text(d, (cx + 20, cy), label, canvas.font_tick, INK)


def opt_float(raw: dict[str, str], key: str) -> float | None:
    value = raw.get(key)
    return float(value) if value not in (None, "") else None


def load_summary_csv(path: Path) -> list[dict[str, object]]:
    if not path.is_file():
        return []
    rows = []
    with path.open(newline="", encoding="utf-8") as handle:
        for raw in csv.DictReader(handle):
            if path.stem.startswith("summary-"):
                phase = path.stem.removeprefix("summary-")
                expected_workload = {"group_batch": "read", "tx_pipeline": "write"}.get(phase, phase)
                if raw["phase"] != phase or raw["workload"] != expected_workload:
                    raise ValueError(f"{path.name} 的阶段或负载与文件名不符")
            row: dict[str, object] = {
                "phase": raw["phase"],
                "workload": raw["workload"],
                "client": raw["client"],
                "connections": int(raw["connections"]),
                "requests_s": opt_float(raw, "requests_s"),
                "inclusive_batches_s": opt_float(raw, "inclusive_batches_s"),
                "workers": int(raw["workers"]),
                "inflight": int(raw["inflight"]),
                "concurrency": int(raw["concurrency"]),
                "samples": int(raw["samples"]),
                "rate": float(raw["rate"]),
                "payload_mib_s": float(raw["payload_mib_s"]),
                "mean_us": float(raw["mean_us"]),
                "max_us": float(raw["max_us"]),
                "client_cores": float(raw["client_cores"]),
                "client_user_cores": opt_float(raw, "client_user_cores"),
                "client_sys_cores": opt_float(raw, "client_sys_cores"),
                "client_host_iowait_cores": opt_float(raw, "client_host_iowait_cores"),
                "client_host_softirq_cores": opt_float(raw, "client_host_softirq_cores"),
                "client_us": float(raw["client_us_per_query"]),
                "read_write_calls_per_op": opt_float(raw, "read_write_calls_per_op"),
                "allocs_per_op": opt_float(raw, "allocs_per_op"),
                "alloc_bytes_per_op": opt_float(raw, "alloc_bytes_per_op"),
                "voluntary_switches": opt_float(raw, "voluntary_switches"),
                "involuntary_switches": opt_float(raw, "involuntary_switches"),
                "db_cores": float(raw["db_cores"]),
                "db_user_cores": opt_float(raw, "db_user_cores"),
                "db_sys_cores": opt_float(raw, "db_sys_cores"),
                "db_host_iowait_cores": opt_float(raw, "db_host_iowait_cores"),
                "db_host_softirq_cores": opt_float(raw, "db_host_softirq_cores"),
                "db_saturated": bool(int(raw["db_saturated"])),
                "db_us": float(raw["db_us_per_query"]),
                "rss_mib": float(raw["rss_mib"]),
                "steady_rss_mib": float(raw["steady_rss_mib"]),
                "db_memory_mib": float(raw["db_memory_mib"]),
                "rx": float(raw["rx_bytes_per_query"]),
                "tx": float(raw["tx_bytes_per_query"]),
                "db_rx": opt_float(raw, "db_rx_bytes_per_query"),
                "db_tx": opt_float(raw, "db_tx_bytes_per_query"),
                "db_cpu_budget_cores": opt_float(raw, "db_cpu_budget_cores"),
                "db_cpu_mask_hex": (raw.get("db_cpu_mask_hex") or "").strip() or None,
            }
            for col, _ in PERCENTILES:
                flag = "resolvable_" + col[: -len("_us")]
                raw_val = raw.get(col, "")
                resolvable = int(float(raw.get(flag, 1))) if raw_val != "" else 0
                row[flag] = resolvable
                row[col] = float(raw_val) if resolvable else None
            rows.append(row)
    return rows


def client_order(c: str) -> int:
    return CLIENTS.index(c) if c in CLIENTS else 999


def db_note(rows):
    return " | * DB CPU reached 92% of measured budget in at least one round" if any(r["db_saturated"] for r in rows) else ""


def chart_bars_by_group(rows: list[dict[str, object]], group_key: str, group_fmt, title: str, subtitle: str, y_label: str, val_key: str, out_path: Path) -> None:
    if not rows:
        return
    other = "inflight" if group_key == "concurrency" else "concurrency"
    clients = sorted({str(r["client"]) for r in rows}, key=client_order)
    # 并发阶段按 (K, D) 区分轨道；按深度分组时，若同深度下客户端因独立选参而并发数不同，按深度合并同组对比避免条形图碎裂。
    if group_key == "concurrency":
        group_keys = sorted({(int(r[group_key]), int(r[other])) for r in rows})
        lookup = {(int(r[group_key]), int(r[other]), str(r["client"])): r for r in rows}
    else:
        depths = sorted({int(r[group_key]) for r in rows})
        distinct_k = {d: {int(r[other]) for r in rows if int(r[group_key]) == d} for d in depths}
        group_keys = [(d, next(iter(distinct_k[d])) if len(distinct_k[d]) == 1 else None) for d in depths]
        lookup = {(int(r[group_key]), None if len(distinct_k[int(r[group_key])]) > 1 else int(r[other]), str(r["client"])): r for r in rows}
    max_val = max(float(r[val_key]) for r in rows)
    canvas = Canvas(1680, 920, title, subtitle + db_note(rows))
    left, right, top, bottom = 110, 1590, canvas.top + 45, 760
    draw_frame(canvas, left, top, right, bottom, y_label, 0.0, max_val * 1.18)
    slot = (right - left) / len(group_keys)
    for idx, (group, secondary) in enumerate(group_keys):
        gl = left + slot * idx + slot * 0.06
        gr = left + slot * (idx + 1) - slot * 0.06
        subset = [lookup[group, secondary, c] for c in clients if (group, secondary, c) in lookup]
        vals = [(r["client"], float(r[val_key]), COLORS.get(r["client"], MUTED)) for r in subset]
        labels = [group_fmt(group)]
        if secondary is not None:
            labels.append(f"{'D' if other == 'inflight' else 'K'}={secondary}")
        else:
            labels.append("K=per-client")
        draw_bar_group(canvas, gl, gr, top, bottom, vals, max_val * 1.18, labels,
                       saturation=[r["db_saturated"] for r in subset])
    draw_legend(canvas, left + 20, bottom + 48, [(DISPLAY.get(c, c), COLORS.get(c, MUTED)) for c in clients], cols=5)
    canvas.save(out_path)


def chart_latency_curve(
    rows: list[dict[str, object]],
    depth: int,
    title: str,
    out_path: Path,
    *,
    copy_out: bool = False,
    concurrency: int | None = None,
) -> None:
    filtered = [
        r for r in rows
        if int(r["inflight"]) == depth
        and (concurrency is None or int(r["concurrency"]) == concurrency)
    ]
    filtered.sort(key=lambda r: client_order(str(r["client"])))
    if not filtered:
        return
    def resolved(row, column):
        return int(row.get("resolvable_" + column.removesuffix("_us"), 1)) == 1

    percs = [(col, label) for col, label in PERCENTILES if any(resolved(r, col) for r in filtered)]
    if not percs:
        return
    vals = [float(r[col]) for r in filtered for col, _ in percs if resolved(r, col)]
    low, high = min(vals) * 0.85, max(vals) * 1.15
    log_scale = low > 0
    scale = "log" if log_scale else "linear"
    caption = "First row includes COPY startup. Subsequent samples measure time between rows. " if copy_out else ""
    canvas = Canvas(1600, 960, title, caption + f"median of rounds; {scale} scale; N*(1-p) >= 1" + db_note(filtered))
    left, right, top, bottom = 130, 1520, canvas.top + 45, 735
    high = max(high, low * 10 if log_scale else low + 1e-9)
    metric = "row delivery interval" if copy_out else "latency"
    draw_frame(canvas, left, top, right, bottom, f"{metric} (us, {scale} scale)", low, high, log_scale=log_scale)
    axis = math.log10 if log_scale else float
    axis_low, axis_high = axis(low), axis(high)
    step = (right - left) / max(1, len(percs) - 1)
    for r in filtered:
        c = str(r["client"])
        color = COLORS.get(c, MUTED)
        pts = []
        for idx, (col, _) in enumerate(percs):
            if not resolved(r, col):
                break
            frac = (axis(float(r[col])) - axis_low) / (axis_high - axis_low)
            pts.append((left + step * idx, bottom - frac * (bottom - top)))
        if len(pts) >= 2:
            canvas.draw.line(pts, fill=color, width=3)
        for px, py in pts:
            canvas.draw.ellipse((px - 5, py - 5, px + 5, py + 5), fill=color, outline=(255, 255, 255))
    for idx, (_, label) in enumerate(percs):
        draw_text(canvas.draw, (left + step * idx, bottom + 8), label, canvas.font_tick, INK, anchor="ma")
    def name(r):
        client = str(r["client"])
        return COPY_NAMES.get(client, client) if copy_out else display_name(client, r["workload"], depth)
    draw_legend(
        canvas,
        left,
        bottom + 48,
        [(name(r) + ("*" if r["db_saturated"] else ""), COLORS.get(str(r["client"]), MUTED)) for r in filtered],
        cols=5,
    )
    canvas.save(out_path)


def chart_copy_rates(panels, title, unit, destination):
    """横向对齐各适配器，用同一刻度显示实际提供的 COPY 面板。"""
    def configuration(row):
        return (row["client"], row["connections"], row["workers"], row["concurrency"])

    inputs = [row for _, rows, _ in panels for row in rows]
    configs = sorted({configuration(row) for row in inputs}, key=lambda k: (client_order(k[0]), k))
    shapes = {key[1:] for key in configs}
    highest = max(float(row[field]) for _, rows, field in panels for row in rows)
    scale = highest or 1.0
    subtitle = "Median of independent rounds"
    if len(shapes) == 1:
        connections, workers, _ = next(iter(shapes))
        subtitle += f"  |  {connections} connections, {workers} configured workers"
    width = 1420 if len(panels) == 1 else 1740
    first_row, spacing = 152, 46
    bottom = first_row + (len(configs) - 1) * spacing + 24
    canvas = Canvas(width, bottom + 72, title, subtitle + db_note(inputs))
    labels = []
    for client, connections, workers, concurrency in configs:
        label = COPY_NAMES.get(client, client)
        if len(shapes) > 1:
            label += f"  (C={connections}, W={workers}, K={concurrency})"
        labels.append(label)
    left = 42 + math.ceil(max(canvas.draw.textlength(label, font=canvas.font_label) for label in labels))
    for i, label in enumerate(labels):
        draw_text(canvas.draw, (left - 14, first_row + i * spacing), label, canvas.font_label, anchor="rm")
    panel_width = (width - left - 35) / len(panels)
    for index, (heading, rows, field) in enumerate(panels):
        start = left + index * panel_width
        end = start + panel_width - 74
        draw_text(canvas.draw, (start, first_row - 55), f"{heading} ({unit})", canvas.font_label)
        for tick in nice_ticks(0, scale):
            x = start + (end - start) * tick / scale
            canvas.draw.line((x, first_row - 20, x, bottom), fill=GRID)
            draw_text(canvas.draw, (x, bottom + 8), format_compact(tick), canvas.font_tick, MUTED, anchor="ma")
        by_config = {configuration(row): row for row in rows}
        for i, key in enumerate(configs):
            row = by_config.get(key)
            y = first_row + i * spacing
            if row is None:
                draw_text(canvas.draw, (start + 6, y), "—", canvas.font_tick, MUTED, anchor="lm")
                continue
            value = float(row[field])
            x = start + (end - start) * value / scale
            if x > start:
                canvas.draw.rectangle((start, y - 10, x, y + 10), fill=COLORS.get(key[0], MUTED))
            draw_text(canvas.draw, (x + 6, y), format_compact(value) + ("*" if row["db_saturated"] else ""),
                      canvas.font_label, anchor="lm")
    canvas.save(destination)


def chart_two_panel_bars(left_rows: list[dict[str, object]], right_rows: list[dict[str, object]], left_title: str, right_title: str, left_label: str, right_label: str, val_key: str, main_title: str, out_path: Path) -> None:
    if not left_rows and not right_rows:
        return
    effective_title = main_title
    if left_rows and not right_rows:
        effective_title = left_title + " Throughput"
    elif right_rows and not left_rows:
        effective_title = right_title + " Throughput"
    canvas = Canvas(1720, 960, effective_title, "median of independent rounds" + db_note(left_rows + right_rows))
    all_clients = sorted({str(r["client"]) for r in (left_rows + right_rows)}, key=client_order)

    def plot_half(rows, x0, x1, sub_t, ylab):
        if not rows:
            return
        rows = sorted(rows, key=lambda r: (client_order(str(r["client"])), int(r["inflight"])))
        ymax = max(float(r[val_key]) for r in rows) * 1.24
        draw_frame(canvas, x0, canvas.top + 50, x1, 730, ylab, 0.0, ymax)
        draw_text(canvas.draw, ((x0 + x1) / 2, canvas.top + 22), sub_t, canvas.font_label, INK, anchor="ma")
        slot = (x1 - x0) / len(rows)
        tiers = 3 if slot < 45 else (2 if slot < 68 else 1)
        for i, r in enumerate(rows):
            c = str(r["client"])
            gl = x0 + slot * i + slot * 0.1
            gr = x0 + slot * (i + 1) - slot * 0.1
            tag = SHORT_NAMES.get(c, c) + ("*" if r["db_saturated"] else "")
            if int(r["inflight"]) > 1:
                tag += f" d{int(r['inflight'])}"
            draw_bar_group(
                canvas,
                gl,
                gr,
                canvas.top + 50,
                730,
                [(tag, float(r[val_key]), COLORS.get(c, MUTED))],
                ymax,
                [tag],
                label_y_offset=((i % tiers) * 18 if tiers > 1 else 0),
            )

    if left_rows and right_rows:
        plot_half(left_rows, 100, 825, left_title, left_label)
        plot_half(right_rows, 925, 1650, right_title, right_label)
    elif left_rows:
        plot_half(left_rows, 100, 1650, left_title, left_label)
    else:
        plot_half(right_rows, 100, 1650, right_title, right_label)
    draw_legend(canvas, 100, 830, [(DISPLAY.get(c, c), COLORS.get(c, MUTED)) for c in all_clients], cols=5)
    canvas.save(out_path)


TS_METRICS = (("client_cores", "Client CPU cores"), ("db_cores", "Database CPU cores"),
              ("client_rss_mib", "Client RSS (MiB)"), ("db_memory_mib", "Database cgroup memory (MiB)"))
TS_CPU_SPLIT_METRICS = (("client_user_cores", "Client user CPU cores"), ("client_sys_cores", "Client sys CPU cores"),
                        ("db_user_cores", "Database user CPU cores"), ("db_sys_cores", "Database sys CPU cores"))
TS_KERNEL_METRICS = (("client_host_iowait_cores", "Client host iowait (cores)"),
                     ("client_host_softirq_cores", "Client host softirq (cores)"),
                     ("db_host_iowait_cores", "Database host iowait (cores)"),
                     ("db_host_softirq_cores", "Database host softirq (cores)"))
TS_NET_METRICS = (
    ("client_rx_mib_s", "Client NIC RX (MiB/s)"),
    ("client_tx_mib_s", "Client NIC TX (MiB/s)"),
    ("db_rx_mib_s", "Database NIC RX (MiB/s)"),
    ("db_tx_mib_s", "Database NIC TX (MiB/s)"),
)


def timeseries_header(ts_path: Path) -> set[str]:
    with ts_path.open("r", newline="", encoding="utf-8") as source:
        reader = csv.reader(source)
        return set(next(reader, ()))


def chart_timeseries(ts_path: Path, title: str, out_path: Path, *, phase="") -> None:
    """按实测 D、K 分图，对同组分页使用相同刻度。每条记录读取两次，无需把时序装入内存。"""
    render_timeseries_pages(ts_path, TS_METRICS, title, out_path, phase=phase)


def render_timeseries_pages(
    ts_path: Path,
    metrics: tuple[tuple[str, str], ...],
    title: str,
    out_path: Path,
    *,
    phase: str = "",
) -> None:
    limits = {}
    blocks = {}
    rounds = {}
    workloads = {}
    panel_count = len(metrics)
    height = 220 + panel_count * 255
    with ts_path.open("rb") as source:
        reader = csv.DictReader(map(bytes.decode, source))
        fields = reader.fieldnames
        previous = None
        start = source.tell()
        for row in reader:
            key = row["client"], int(row["inflight"]), int(row["concurrency"])
            workloads.setdefault(key, row.get("workload") or phase)
            number = int(row["round"])
            if rounds.setdefault(key, number) != number:
                raise ValueError("同一配置的代表时序跨越多轮，无法绘制")
            bounds = limits.setdefault(key[1:], [0.0] * (1 + panel_count))
            for i, field in enumerate(("rel_sec", *(name for name, _ in metrics))):
                bounds[i] = max(bounds[i], float(row[field]))
            # 汇总器按配置输出连续记录。保存偏移和记录数，分页时直接定位，不反复扫描整份 CSV。
            if key != previous:
                blocks.setdefault(key, []).append([start, 0])
            blocks[key][-1][1] += 1
            start = source.tell()
            previous = key
        configs = {}
        for key in blocks:
            configs.setdefault(key[1:], []).append(key)
        page_count = sum(math.ceil(len(group) / 8) for group in configs.values())
        number = 0
        for (depth, concurrency), group in sorted(configs.items()):
            bounds = limits[depth, concurrency]
            group.sort(key=lambda k: (client_order(k[0]), k[0]))
            for offset in range(0, len(group), 8):
                number += 1
                page = group[offset:offset + 8]
                label = f"Representative round per client | D={depth}, K={concurrency}"
                if page_count > 1:
                    label += f" | page {number}/{page_count}"
                destination = out_path if number == 1 else out_path.with_stem(
                    f"{out_path.stem}-{number:02d}-d{depth}-k{concurrency}")
                canvas = Canvas(1680, height, title, label)
                left, right = 110, 1590
                x_max = max(1e-6, bounds[0])
                scales = []
                for i, (_, metric) in enumerate(metrics):
                    top, bottom = canvas.top + 30 + i * 255, canvas.top + 225 + i * 255
                    y_max = max(0.5, bounds[i + 1] * 1.15)
                    draw_frame(canvas, left, top, right, bottom, metric, 0.0, y_max)
                    for tick in range(6):
                        x = left + tick * (right - left) / 5
                        canvas.draw.line((x, bottom, x, bottom + 5), fill=MUTED)
                        draw_text(canvas.draw, (x, bottom + 10), f"{tick * x_max / 5:.3g}",
                                  canvas.font_tick, MUTED, anchor="ma")
                    scales.append((bottom, (bottom - top) / y_max))
                for key in page:
                    rows = read_series_blocks(source, fields, blocks[key])
                    draw_resource_series(canvas, rows, metrics, COLORS.get(key[0], MUTED),
                                         scales, x_max, left, right)
                draw_text(canvas.draw, (850, height - 100), "elapsed time (seconds)", canvas.font_tick, MUTED, anchor="ma")
                items = []
                for client, d, k in page:
                    wl = workloads.get((client, d, k), phase)
                    name = COPY_NAMES.get(client, client) if wl in ("copy_in", "copy_out") else display_name(client, wl, d)
                    items.append((f"{name} (round {rounds[client, d, k]})", COLORS.get(client, MUTED)))
                draw_legend(canvas, left, height - 70, items, cols=4)
                canvas.save(destination)


def read_series_blocks(source, fields, blocks):
    for pos, count in blocks:
        source.seek(pos)
        yield from islice(csv.DictReader(map(bytes.decode, source), fieldnames=fields), count)


def draw_resource_series(canvas, rows, metrics, color, scales, x_max, left, right):
    # 保存同一像素列的首尾及极值；分段维护间隔不连线。
    previous = current = None

    def flush(column, preceding):
        segment, x, first, last, low, high = column
        for i, (bottom, factor) in enumerate(scales):
            canvas.draw.line((x, bottom - high[i] * factor, x, bottom - low[i] * factor), fill=color, width=2)
            if preceding and preceding[0] == segment:
                _, old_x, old_last = preceding
                canvas.draw.line((old_x, bottom - old_last[i] * factor, x, bottom - first[i] * factor),
                                 fill=color, width=2)
        return segment, x, last

    for row in rows:
        segment = row.get("segment", "")
        x = left + round(float(row["rel_sec"]) / x_max * (right - left))
        values = [float(row[name]) for name, _ in metrics]
        if current is None or current[:2] != [segment, x]:
            if current is not None:
                previous = flush(current, previous)
            current = [segment, x, values, values, values[:], values[:]]
        else:
            current[3] = values
            for i, value in enumerate(values):
                current[4][i] = min(current[4][i], value)
                current[5][i] = max(current[5][i], value)
    if current is not None:
        flush(current, previous)


def chart_cost_and_bytes(rows: list[dict[str, object]], title: str, out_path: Path) -> None:
    if not rows:
        return
    rows = sorted(
        rows,
        key=lambda r: (client_order(str(r["client"])), int(r["inflight"])),
    )
    canvas = Canvas(
        1920,
        1320,
        title,
        "Client vs DB CPU cost (top), Client NIC RX/TX bytes per op (middle), and RSS Memory (bottom)" + db_note(rows),
    )
    left, right = 110, 1830
    slot = (right - left) / len(rows)

    cpu_max = max(max(float(r["client_us"]), float(r["db_us"])) for r in rows) * 1.24
    draw_frame(canvas, left, canvas.top + 35, right, 450, "CPU us / op", 0.0, cpu_max)
    for i, r in enumerate(rows):
        gl, gr = left + slot * i + slot * 0.08, left + slot * (i + 1) - slot * 0.08
        lbls = [SHORT_NAMES.get(str(r["client"]), str(r["client"])) + ("*" if r["db_saturated"] else ""), f"d{int(r['inflight'])}"]
        draw_bar_group(
            canvas,
            gl,
            gr,
            canvas.top + 35,
            450,
            [("client", float(r["client_us"]), (14, 116, 144)), ("db", float(r["db_us"]), (234, 88, 12))],
            cpu_max,
            lbls,
        )
    draw_legend(canvas, right - 380, canvas.top + 10, [("client CPU", (14, 116, 144)), ("database CPU", (234, 88, 12))], cols=2)

    net_max = max(max(float(r["rx"]), float(r["tx"])) for r in rows) * 1.24
    draw_frame(canvas, left, 535, right, 865, "NIC RX / TX (B / op)", 0.0, max(1.0, net_max))
    for i, r in enumerate(rows):
        gl, gr = left + slot * i + slot * 0.08, left + slot * (i + 1) - slot * 0.08
        lbls = [SHORT_NAMES.get(str(r["client"]), str(r["client"])) + ("*" if r["db_saturated"] else ""), f"d{int(r['inflight'])}"]
        draw_bar_group(
            canvas,
            gl,
            gr,
            535,
            865,
            [("rx B/op", float(r["rx"]), (2, 132, 199)), ("tx B/op", float(r["tx"]), (245, 158, 11))],
            max(1.0, net_max),
            lbls,
        )
    draw_legend(canvas, right - 380, 510, [("NIC rx B/op", (2, 132, 199)), ("NIC tx B/op", (245, 158, 11))], cols=2)

    rss_max = max(max(float(r["rss_mib"]), float(r["steady_rss_mib"])) for r in rows) * 1.24
    draw_frame(canvas, left, 950, right, 1245, "Client RSS Memory (MiB)", 0.0, max(1.0, rss_max))
    for i, r in enumerate(rows):
        gl, gr = left + slot * i + slot * 0.08, left + slot * (i + 1) - slot * 0.08
        lbls = [SHORT_NAMES.get(str(r["client"]), str(r["client"])) + ("*" if r["db_saturated"] else ""), f"d{int(r['inflight'])}"]
        draw_bar_group(
            canvas,
            gl,
            gr,
            950,
            1245,
            [("Peak RSS", float(r["rss_mib"]), (22, 163, 74)), ("Steady RSS", float(r["steady_rss_mib"]), (74, 222, 128))],
            max(1.0, rss_max),
            lbls,
        )
    draw_legend(canvas, right - 380, 925, [("Peak RSS MiB", (22, 163, 74)), ("Steady RSS MiB", (74, 222, 128))], cols=2)
    canvas.save(out_path)


def _campaign_phases(data: dict[str, object]) -> set[str]:
    if "phases" in data:
        raw_phases = data["phases"]
        if not isinstance(raw_phases, list) or not all(isinstance(p, str) for p in raw_phases):
            raise ValueError("阶段归档的阶段列表格式无效")
        return set(raw_phases)
    phase = data.get("phase")
    if not isinstance(phase, str) or not phase:
        raise ValueError("阶段归档缺少有效阶段标识")
    return {phase}


def source_identity(directory: Path, mode: str) -> str:
    """读取阶段归档、直跑的 summary 子目录或独立分发构建清单的源码身份。"""
    sources = set()
    field = directory / "campaign.json"
    if field.is_file():
        data = json.loads(field.read_text(encoding="utf-8"))
        phases = {p.stem.removeprefix("summary-") for p in directory.glob("summary-*.csv")}
        expected_phases = _campaign_phases(data)
        transport = data.get("transport")
        if transport is not None and transport not in ("tcp", "unix"):
            raise ValueError("阶段归档的传输模式无效")
        if transport == "unix" and (expected_phases & {"tls", "tls_connect"}):
            raise ValueError("Unix 域套接字归档不得包含 TLS 阶段")
        if data.get("mode") != mode or not (bool(phases) and phases <= expected_phases):
            raise ValueError("阶段归档与待绘图模式或阶段不一致")
        sources.add(data.get("source"))
    field = directory / "build-info.json"
    if not field.is_file() and directory.name == "summary":
        field = directory.parent / "build-info.json"
    if field.is_file():
        data = json.loads(field.read_text(encoding="utf-8"))
        build_info.validate_info(data)
        if data.get("mode") != mode:
            raise ValueError("绘图输入的构建模式不符")
        sources.add(data["source_sha256"])
    if len(sources) != 1:
        raise ValueError("双轨绘图需要每套汇总对应的唯一源码身份")
    source = sources.pop()
    if not isinstance(source, str) or not re.fullmatch("[0-9a-f]{64}", source):
        raise ValueError("绘图输入的源码摘要无效")
    return source


def validate_dual_campaigns(res_dir: Path, alloc_dir: Path) -> None:
    """校验双轨 campaign.json 归档对称性，以及阶段集合、传输模式与数据库运行环境一致性。"""
    native_path = res_dir / "campaign.json"
    alloc_path = alloc_dir / "campaign.json"
    if native_path.is_file() != alloc_path.is_file():
        raise ValueError("双轨汇总目录的 campaign.json 归档记录不对称")
    if not native_path.is_file():
        return
    native_meta = json.loads(native_path.read_text(encoding="utf-8"))
    alloc_meta = json.loads(alloc_path.read_text(encoding="utf-8"))
    if _campaign_phases(native_meta) != _campaign_phases(alloc_meta):
        raise ValueError("双轨 campaign.json 的阶段集合不一致")
    if native_meta.get("transport", "tcp") != alloc_meta.get("transport", "tcp"):
        raise ValueError("双轨 campaign.json 的传输环境不一致")
    native_cond = native_meta.get("conditions")
    alloc_cond = alloc_meta.get("conditions")
    if isinstance(native_cond, dict) or isinstance(alloc_cond, dict):
        if not (isinstance(native_cond, dict) and isinstance(alloc_cond, dict)):
            raise ValueError("双轨 campaign.json 的运行条件记录不对称")
        shared_keys = ("client", "database", "target", "budget", "mask")
        if {k: native_cond.get(k) for k in shared_keys} != {k: alloc_cond.get(k) for k in shared_keys}:
            raise ValueError("双轨 campaign.json 的传输或数据库运行环境不一致")


def overlay_allocations(
    rows: list[dict[str, object]],
    alloc_rows: list[dict[str, object]],
) -> tuple[list[dict[str, object]], bool]:
    """按同阶段、同连接数/线程数及在途配置，叠加分配构建的堆计数。"""
    if not rows or not alloc_rows:
        return rows, False
    def key(row):
        return tuple(row[field] for field in ("phase", "workload", "client", "connections", "workers", "inflight", "concurrency"))

    lookup = {key(row): row for row in alloc_rows}
    native_keys = {key(row) for row in rows}
    if len(lookup) != len(alloc_rows) or len(native_keys) != len(rows) or lookup.keys() != native_keys:
        raise ValueError("两个构建的阶段、连接数、worker、深度或并发配置存在错配或重复")
    if any(row["allocs_per_op"] is None or row["alloc_bytes_per_op"] is None for row in alloc_rows):
        raise ValueError("分配构建的堆分配次数或字节数缺失")
    for row in rows:
        peer = lookup[key(row)]
        if row.get("db_cpu_mask_hex") is not None and peer.get("db_cpu_mask_hex") is not None:
            if row["db_cpu_mask_hex"] != peer["db_cpu_mask_hex"]:
                raise ValueError("双轨汇总的数据库 CPU 亲和掩码不一致")
        if row.get("db_cpu_budget_cores") is not None and peer.get("db_cpu_budget_cores") is not None:
            if not math.isclose(
                float(row["db_cpu_budget_cores"]),
                float(peer["db_cpu_budget_cores"]),
                rel_tol=1e-9,
                abs_tol=1e-9,
            ):
                raise ValueError("双轨汇总的数据库 CPU 预算核数不一致")
    return [row | {field: lookup[key(row)][field] for field in ("allocs_per_op", "alloc_bytes_per_op")}
            for row in rows], True


def _bar_labels(row: dict[str, object]) -> list[str]:
    labels = [
        SHORT_NAMES.get(str(row["client"]), str(row["client"])) + ("*" if row["db_saturated"] else ""),
        f"d{int(row['inflight'])}",
    ]
    if row.get("phase") == "concurrency" or row.get("workload") == "concurrency":
        labels.append(f"k{int(row['concurrency'])}")
    return labels


def chart_resource_breakdown(
    rows: list[dict[str, object]],
    title: str,
    out_path: Path,
    alloc_overlaid: bool = False,
) -> None:
    """绘制客户端/数据库 CPU 分项（user/sys/iowait/softirq）与读写调用/分配/切换明细。"""
    eligible = [r for r in rows if r["client_user_cores"] is not None and r["db_user_cores"] is not None]
    if not eligible:
        return
    eligible.sort(key=lambda r: (client_order(str(r["client"])), int(r["inflight"]), int(r["concurrency"])))
    has_allocs = all(r["allocs_per_op"] is not None for r in eligible)
    bottom_desc = "read/write calls & allocs per op" if has_allocs else "read/write calls/op & ctx switches (x10k)"
    source_note = " | CPU & calls from native; allocs/op from allocations track" if (has_allocs and alloc_overlaid) else ""
    canvas = Canvas(
        1920,
        1320,
        title,
        f"Client CPU split (top), DB CPU split (middle), and {bottom_desc} (bottom){source_note}" + db_note(eligible),
    )
    left, right = 110, 1830
    slot = (right - left) / len(eligible)
    label_for = _bar_labels

    client_vals = [
        (
            float(r["client_user_cores"] or 0.0),
            float(r["client_sys_cores"] or 0.0),
            float(r["client_host_iowait_cores"] or 0.0),
            float(r["client_host_softirq_cores"] or 0.0),
        )
        for r in eligible
    ]
    c_max = max(0.1, max(max(v) for v in client_vals) * 1.24)
    draw_frame(canvas, left, canvas.top + 35, right, 450, "Client CPU split (cores)", 0.0, c_max)
    for i, (r, (u, s, iow, sir)) in enumerate(zip(eligible, client_vals)):
        gl, gr = left + slot * i + slot * 0.06, left + slot * (i + 1) - slot * 0.06
        draw_bar_group(
            canvas, gl, gr, canvas.top + 35, 450,
            [("user", u, (14, 116, 144)), ("sys", s, (234, 88, 12)),
             ("iowait", iow, (245, 158, 11)), ("softirq", sir, (124, 58, 237))],
            c_max, label_for(r),
        )
    draw_legend(canvas, right - 580, canvas.top + 10,
                [("user", (14, 116, 144)), ("sys", (234, 88, 12)),
                 ("host iowait", (245, 158, 11)), ("host softirq", (124, 58, 237))], cols=4)

    db_vals = [
        (
            float(r["db_user_cores"] or 0.0),
            float(r["db_sys_cores"] or 0.0),
            float(r["db_host_iowait_cores"] or 0.0),
            float(r["db_host_softirq_cores"] or 0.0),
        )
        for r in eligible
    ]
    d_max = max(0.1, max(max(v) for v in db_vals) * 1.24)
    draw_frame(canvas, left, 535, right, 865, "Database CPU split (cores)", 0.0, d_max)
    for i, (r, (u, s, iow, sir)) in enumerate(zip(eligible, db_vals)):
        gl, gr = left + slot * i + slot * 0.06, left + slot * (i + 1) - slot * 0.06
        draw_bar_group(
            canvas, gl, gr, 535, 865,
            [("user", u, (2, 132, 199)), ("sys", s, (220, 38, 38)),
             ("iowait", iow, (245, 158, 11)), ("softirq", sir, (168, 85, 247))],
            d_max, label_for(r),
        )
    draw_legend(canvas, right - 580, 510,
                [("user", (2, 132, 199)), ("sys", (220, 38, 38)),
                 ("host iowait", (245, 158, 11)), ("host softirq", (168, 85, 247))], cols=4)

    if has_allocs:
        b_vals = [
            (float(r["read_write_calls_per_op"] or 0.0), float(r["allocs_per_op"] or 0.0))
            for r in eligible
        ]
        b_label = "read/write calls & allocs / op"
        b_legend = [("read+write calls/op", (20, 184, 166)), ("allocs/op", (217, 70, 239))]
    else:
        b_vals = [
            (
                float(r["read_write_calls_per_op"] or 0.0),
                (float(r["voluntary_switches"] or 0.0) + float(r["involuntary_switches"] or 0.0)) / 10_000.0,
            )
            for r in eligible
        ]
        b_label = "read/write calls/op & ctx switches (x10k)"
        b_legend = [("read+write calls/op", (20, 184, 166)), ("ctx switches (x10k)", (217, 70, 239))]
    b_max = max(0.1, max(max(v) for v in b_vals) * 1.24)
    draw_frame(canvas, left, 950, right, 1245, b_label, 0.0, b_max)
    for i, (r, (v1, v2)) in enumerate(zip(eligible, b_vals)):
        gl, gr = left + slot * i + slot * 0.08, left + slot * (i + 1) - slot * 0.08
        draw_bar_group(
            canvas, gl, gr, 950, 1245,
            [(b_legend[0][0], v1, b_legend[0][1]), (b_legend[1][0], v2, b_legend[1][1])],
            b_max, label_for(r),
        )
    draw_legend(canvas, right - 440, 925, b_legend, cols=2)
    canvas.save(out_path)


def chart_allocations_detail(rows: list[dict[str, object]], title: str, out_path: Path) -> None:
    """绘制专用的每操作堆分配次数与堆分配字节数双栏图（当整组均含完整分配计数时生成）。"""
    eligible = [r for r in rows if r["allocs_per_op"] is not None and r["alloc_bytes_per_op"] is not None]
    if not eligible or len(eligible) != len(rows):
        return
    eligible.sort(key=lambda r: (client_order(str(r["client"])), int(r["inflight"]), int(r["concurrency"])))
    canvas = Canvas(1920, 980, title, "Heap allocations/op (top) and allocated bytes/op (bottom)" + db_note(eligible))
    left, right = 110, 1830
    slot = (right - left) / len(eligible)
    a_max = max(0.1, max(float(r["allocs_per_op"] or 0.0) for r in eligible) * 1.24)
    b_max = max(1.0, max(float(r["alloc_bytes_per_op"] or 0.0) for r in eligible) * 1.24)
    draw_frame(canvas, left, canvas.top + 35, right, 465, "allocs / op", 0.0, a_max)
    draw_frame(canvas, left, 545, right, 895, "allocated bytes / op", 0.0, b_max)
    for i, r in enumerate(eligible):
        gl, gr = left + slot * i + slot * 0.1, left + slot * (i + 1) - slot * 0.1
        c = str(r["client"])
        lbls = _bar_labels(r)
        color = COLORS.get(c, MUTED)
        draw_bar_group(canvas, gl, gr, canvas.top + 35, 465, [("allocs", float(r["allocs_per_op"] or 0.0), color)], a_max, lbls)
        draw_bar_group(canvas, gl, gr, 545, 895, [("bytes", float(r["alloc_bytes_per_op"] or 0.0), color)], b_max, lbls)
    canvas.save(out_path)


def _overlay_phase(
    phase: str,
    rows: list[dict[str, object]],
    alloc_dir: Path | None,
) -> tuple[list[dict[str, object]], bool]:
    if not alloc_dir:
        return rows, False
    alloc_rows = load_summary_csv(alloc_dir / f"summary-{phase}.csv")
    if bool(rows) != bool(alloc_rows):
        raise ValueError(f"双轨汇总目录的 summary-{phase}.csv 存在性不一致")
    return overlay_allocations(rows, alloc_rows)


def _emit_breakdown_and_allocations(
    rows: list[dict[str, object]],
    overlaid: bool,
    phase_slug: str,
    title_prefix: str,
    out_dir: Path,
) -> None:
    has_allocs = bool(rows) and all(r["allocs_per_op"] is not None for r in rows)
    chart_resource_breakdown(
        rows,
        f"{title_prefix} CPU Split, Read/Write Calls & Allocations"
        if has_allocs
        else f"{title_prefix} CPU Split, Read/Write Calls & Context Switches",
        out_dir / f"resource-breakdown-{phase_slug}.png",
        alloc_overlaid=overlaid,
    )
    chart_allocations_detail(
        rows,
        f"{title_prefix} Heap Allocations & Bytes per Op",
        out_dir / f"allocations-{phase_slug}.png",
    )


def connection_shape(rows):
    shapes = {(int(row["connections"]), int(row["workers"])) for row in rows}
    if len(shapes) == 1:
        connections, workers = shapes.pop()
        return f"{connections} {'conn' if connections == 1 else 'conns'}, {workers} {'worker' if workers == 1 else 'workers'}"
    return "connections and workers vary by configuration (see summary)"


def main() -> None:
    parser = argparse.ArgumentParser(description="从 summary-*.csv 和 timeseries-*.csv 生成对照基准图表")
    parser.add_argument("--results-dir", required=True, help="包含 summary-*.csv 的目录")
    parser.add_argument("--out-dir", required=True, help="PNG 图表输出目录")
    parser.add_argument(
        "--alloc-dir",
        default=None,
        help="可选 allocations 轨道汇总目录，为各阶段资源分解图与分配明细图叠加 allocs/op 及 alloc_bytes/op（CPU 仍取自 --results-dir）",
    )
    parser.add_argument("--client-cpu-label", default="1 physical core / 2 HT threads", help="客户端绑核说明")
    args = parser.parse_args()

    res_dir = Path(args.results_dir)
    alloc_dir = Path(args.alloc_dir) if args.alloc_dir else None
    out_dir = Path(args.out_dir)

    read_rows = load_summary_csv(res_dir / "summary-read.csv")
    group_rows = load_summary_csv(res_dir / "summary-group_batch.csv")
    write_rows = load_summary_csv(res_dir / "summary-write.csv")
    tx_pipe_rows = load_summary_csv(res_dir / "summary-tx_pipeline.csv")
    tls_rows = load_summary_csv(res_dir / "summary-tls.csv")
    handshake_rows = load_summary_csv(res_dir / "summary-tls_connect.csv")
    cin_rows = load_summary_csv(res_dir / "summary-copy_in.csv")
    cout_rows = load_summary_csv(res_dir / "summary-copy_out.csv")
    conc_rows = load_summary_csv(res_dir / "summary-concurrency.csv")

    if alloc_dir:
        if source_identity(res_dir, "native") != source_identity(alloc_dir, "allocations"):
            raise ValueError("两套绘图输入来自不同源码构建")
        validate_dual_campaigns(res_dir, alloc_dir)
    read_breakdown_rows, read_overlaid = _overlay_phase("read", read_rows, alloc_dir)
    group_breakdown_rows, group_overlaid = _overlay_phase("group_batch", group_rows, alloc_dir)
    write_breakdown_rows, write_overlaid = _overlay_phase("write", write_rows, alloc_dir)
    tx_pipe_breakdown_rows, tx_pipe_overlaid = _overlay_phase("tx_pipeline", tx_pipe_rows, alloc_dir)
    tls_breakdown_rows, tls_overlaid = _overlay_phase("tls", tls_rows, alloc_dir)
    handshake_breakdown_rows, handshake_overlaid = _overlay_phase("tls_connect", handshake_rows, alloc_dir)
    cin_breakdown_rows, cin_overlaid = _overlay_phase("copy_in", cin_rows, alloc_dir)
    cout_breakdown_rows, cout_overlaid = _overlay_phase("copy_out", cout_rows, alloc_dir)
    conc_breakdown_rows, conc_overlaid = _overlay_phase("concurrency", conc_rows, alloc_dir)

    if read_rows:
        chart_bars_by_group(
            read_rows,
            "inflight",
            lambda d: f"Inflight D={d}",
            f"Per-Statement Sync Point Read Throughput ({args.client_cpu_label})",
            f"primary-key lookup, {connection_shape(read_rows)}, median of rounds",
            "queries / sec",
            "rate",
            out_dir / "throughput-read.png",
        )
        for depth in sorted({int(r["inflight"]) for r in read_rows}):
            if depth == 1:
                chart_latency_curve(read_rows, 1, "Single-Inflight Point Read Latency (D=1)", out_dir / "latency-d1.png")
            else:
                chart_latency_curve(read_rows, depth, f"READ D={depth} latency", out_dir / f"latency-read-d{depth}.png")
        read_cost_rows = [r for r in read_rows if int(r["inflight"]) in (1, 64)] or read_rows
        chart_cost_and_bytes(read_cost_rows, "Point Read Resource Cost, Network Bytes & Memory", out_dir / "cost-bytes.png")
        read_breakdown_rows = [r for r in read_breakdown_rows if int(r["inflight"]) in (1, 64)] or read_breakdown_rows
        _emit_breakdown_and_allocations(read_breakdown_rows, read_overlaid, "read", "Point Read", out_dir)
    if group_rows:
        chart_bars_by_group(
            group_rows,
            "inflight",
            lambda d: f"Batch Size D={d}",
            f"Single-Sync Group Batch Throughput ({args.client_cpu_label})",
            f"one Sync per batch, {connection_shape(group_rows)}, median of rounds",
            "queries / sec",
            "rate",
            out_dir / "throughput-group-batch.png",
        )
        for depth in sorted({int(r["inflight"]) for r in group_rows}):
            chart_latency_curve(group_rows, depth, f"GROUP BATCH D={depth} latency", out_dir / f"latency-group-batch-d{depth}.png")
        _emit_breakdown_and_allocations(group_breakdown_rows, group_overlaid, "group-batch", "Group Batch", out_dir)
    if tx_pipe_rows:
        chart_bars_by_group(
            tx_pipe_rows,
            "inflight",
            lambda d: f"Inflight D={d}",
            f"Single-Roundtrip Pipelined Write Transaction Throughput ({args.client_cpu_label})",
            f"BEGIN + UPDATE..RETURNING + COMMIT in 1 RTT, {connection_shape(tx_pipe_rows)}, median of rounds",
            "tx / sec",
            "rate",
            out_dir / "throughput-tx-pipeline.png",
        )
        for depth in sorted({int(r["inflight"]) for r in tx_pipe_rows}):
            chart_latency_curve(tx_pipe_rows, depth, f"TX PIPELINE D={depth} latency", out_dir / f"latency-tx-pipeline-d{depth}.png")
        _emit_breakdown_and_allocations(tx_pipe_breakdown_rows, tx_pipe_overlaid, "tx-pipeline", "Pipelined Write Tx", out_dir)
    if tls_rows:
        chart_bars_by_group(
            tls_rows,
            "inflight",
            lambda d: f"Inflight D={d}",
            f"TLS 1.3 (verify-full) Point Read Throughput ({args.client_cpu_label})",
            f"PQ TLS 1.3 (MLKEM1024 / X25519MLKEM768, TLS_AES_256_GCM_SHA384) + SCRAM, {connection_shape(tls_rows)}, median of rounds",
            "queries / sec",
            "rate",
            out_dir / "throughput-tls.png",
        )
        for depth in sorted({int(r["inflight"]) for r in tls_rows}):
            chart_latency_curve(tls_rows, depth, f"TLS D={depth} latency", out_dir / f"latency-tls-d{depth}.png")
        tls_breakdown_rows = [r for r in tls_breakdown_rows if int(r["inflight"]) in (1, 64)] or tls_breakdown_rows
        _emit_breakdown_and_allocations(tls_breakdown_rows, tls_overlaid, "tls", "TLS 1.3", out_dir)
    if write_rows:
        for depth in sorted({int(r["inflight"]) for r in write_rows}):
            suffix = "" if depth == 1 else f"-d{depth}"
            chart_latency_curve(write_rows, depth, f"Transactional Write Latency (D={depth})", out_dir / f"latency-write{suffix}.png")
        _emit_breakdown_and_allocations(write_breakdown_rows, write_overlaid, "write", "Transactional Write", out_dir)
    if write_rows or tls_rows:
        chart_two_panel_bars(write_rows, tls_rows, "Transactional Write (BEGIN; UPDATE ... RETURNING; COMMIT)", "TLS 1.3 (verify-full) Point Read", "tx / sec", "queries / sec", "rate", "Write Transaction & TLS 1.3 Throughput", out_dir / "workloads-write-tls.png")
    if handshake_rows:
        drivers = [r for r in handshake_rows if r["client"] not in ("diesel", "seaorm")]
        orms = [r for r in handshake_rows if r["client"] in ("diesel", "seaorm")]
        chart_two_panel_bars(drivers, orms, "Driver authenticated", "ORM ready (includes initialization)",
                             "connections / sec", "connections / sec", "rate", "Fresh TLS 1.3 Connections",
                             out_dir / "throughput-tls-connect.png")
        for scope, rows in (("driver", drivers), ("orm", orms)):
            if rows:
                chart_latency_curve(rows, 1, f"Fresh TLS connection latency ({scope})",
                                    out_dir / f"latency-tls-connect-{scope}.png")
        _emit_breakdown_and_allocations(handshake_breakdown_rows, handshake_overlaid, "tls-connect", "Fresh TLS 1.3 Connection", out_dir)
    if cin_rows and all(r["inclusive_batches_s"] is not None for r in cin_rows):
        batch_col = "requests_s" if all(r.get("requests_s") is not None for r in cin_rows) else "rate"
        chart_copy_rates([("Driver-reported batches", cin_rows, batch_col),
                          ("Including row verification and reset", cin_rows, "inclusive_batches_s")],
                         "COPY IN batch throughput", "batches/s", out_dir / "copy-in-maintenance.png")
    if cin_rows:
        chart_latency_curve(cin_rows, 1, "COPY IN batch latency", out_dir / "latency-copy-in.png")
        _emit_breakdown_and_allocations(cin_breakdown_rows, cin_overlaid, "copy-in", "COPY IN", out_dir)
    if cin_rows or cout_rows:
        panels = [(name, rows, "payload_mib_s") for name, rows in (("COPY IN", cin_rows), ("COPY OUT", cout_rows)) if rows]
        title = " and ".join(name for name, _, _ in panels) + " payload throughput"
        chart_copy_rates(panels, title, "MiB/s", out_dir / "workloads-copy.png")
    if cout_rows:
        chart_latency_curve(cout_rows, 1, "COPY OUT row delivery intervals", out_dir / "latency-copy-out.png", copy_out=True)
        _emit_breakdown_and_allocations(cout_breakdown_rows, cout_overlaid, "copy-out", "COPY OUT", out_dir)
    if conc_rows:
        excl_rows = [r for r in conc_rows if int(r["inflight"]) == 1]
        mux_rows = [r for r in conc_rows if int(r["inflight"]) > 1]
        if excl_rows:
            chart_bars_by_group(
                excl_rows,
                "concurrency",
                lambda k: f"Concurrency K={k}",
                "Track A: Exclusive Connection Pools (D=1 per Connection)",
                "median throughput of the measured connection-pool configurations",
                "queries / sec",
                "rate",
                out_dir / "concurrency-exclusive.png",
            )
            for concurrency in sorted({int(r["concurrency"]) for r in excl_rows}):
                chart_latency_curve(
                    excl_rows, 1, f"Track A Exclusive Pool Latency (K={concurrency})",
                    out_dir / f"latency-concurrency-exclusive-k{concurrency}.png",
                    concurrency=concurrency,
                )
        if mux_rows:
            chart_bars_by_group(
                mux_rows,
                "concurrency",
                lambda k: f"Concurrency K={k}",
                "Track B: Multiplexed / Pipelined Services",
                "median throughput by concurrency and per-connection depth",
                "queries / sec",
                "rate",
                out_dir / "concurrency-multiplexed.png",
            )
            for depth, concurrency in sorted({(int(r["inflight"]), int(r["concurrency"])) for r in mux_rows}):
                chart_latency_curve(
                    mux_rows, depth, f"Track B Multiplexed Latency (D={depth}, K={concurrency})",
                    out_dir / f"latency-concurrency-multiplexed-d{depth}-k{concurrency}.png",
                    concurrency=concurrency,
                )
        _emit_breakdown_and_allocations(conc_breakdown_rows, conc_overlaid, "concurrency", "Concurrency", out_dir)

    for ts in sorted(res_dir.glob("timeseries-*.csv")):
        phase = ts.stem.removeprefix("timeseries-")
        chart_timeseries(ts, f"Resource profile: {phase}", out_dir / f"timeseries-{phase}.png", phase=phase)
        cols = timeseries_header(ts)
        if {name for name, _ in TS_CPU_SPLIT_METRICS}.issubset(cols):
            render_timeseries_pages(ts, TS_CPU_SPLIT_METRICS, f"CPU user/sys split: {phase}", out_dir / f"timeseries-cpu-split-{phase}.png", phase=phase)
        if {name for name, _ in TS_KERNEL_METRICS}.issubset(cols):
            render_timeseries_pages(ts, TS_KERNEL_METRICS, f"Host iowait & softirq: {phase}", out_dir / f"timeseries-kernel-{phase}.png", phase=phase)
        if {name for name, _ in TS_NET_METRICS}.issubset(cols):
            render_timeseries_pages(ts, TS_NET_METRICS, f"Client & Database NIC RX/TX throughput: {phase}", out_dir / f"timeseries-net-{phase}.png", phase=phase)

    print(f"图表已生成至 {out_dir}")


if __name__ == "__main__":
    main()
