#!/usr/bin/env python3
"""对每种唯一有效的 Cargo 特性组合运行严格 Clippy 与可选 rustdoc 检查。"""

import argparse
import itertools
import json
from pathlib import Path
import subprocess


def selections(features):
    # default 仅是默认特性别名，展开后与其他特性组合完全等价；排除后只检查所有唯一有效闭包。
    selectable = [name for name in sorted(features) if name != "default"]
    seen = set()
    for size in range(len(selectable) + 1):
        for selection in itertools.combinations(selectable, size):
            # Cargo 自动启用本包特性的传递依赖，同一闭包只需构建一次。
            enabled = set(selection)
            pending = list(selection)
            while pending:
                for dep in features[pending.pop()]:
                    if dep in features and dep not in enabled:
                        pending.append(dep)
                        enabled.add(dep)
            closure = frozenset(enabled)
            if closure not in seen:
                seen.add(closure)
                yield selection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shards", type=int, default=1, help="并行任务总数")
    parser.add_argument("--shard", type=int, default=0, help="当前任务序号，从 0 开始")
    parser.add_argument(
        "--with-rustdoc",
        action="store_true",
        help="同时对每个特性组合运行 cargo rustdoc --lib -- -D warnings",
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"], cwd=root
    )
    combinations = list(selections(json.loads(metadata)["packages"][0]["features"]))
    if not 0 <= args.shard < args.shards <= len(combinations):
        parser.error("任务序号或任务总数超出可用组合范围")
    subset = combinations[args.shard::args.shards]
    for selection in subset:
        feature_args = ["--features", ",".join(selection)] if selection else []
        clippy_cmd = [
            "cargo",
            "clippy",
            "--locked",
            "--all-targets",
            "--no-default-features",
            *feature_args,
            "--",
            "-D",
            "warnings",
        ]
        subprocess.run(clippy_cmd, cwd=root, check=True)
        if args.with_rustdoc:
            doc_cmd = [
                "cargo",
                "rustdoc",
                "--locked",
                "--lib",
                "--no-default-features",
                *feature_args,
                "--",
                "-D",
                "warnings",
            ]
            subprocess.run(doc_cmd, cwd=root, check=True)
    print(f"已检查 {len(subset)} 种 Cargo 特性组合，共 {len(combinations)} 种。")


if __name__ == "__main__":
    main()
