#!/usr/bin/env python3
"""核对正式对照使用的编译输入、工具链和可执行文件。"""

import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "bench-compare"
BINARIES = ("compio", "compio-sync", "compio-bridge", "zero-compio", "zero-compio-tls", "tokio", "sqlx", "diesel", "seaorm", "pgx")
TEXT_SUFFIXES = {".rs", ".toml", ".lock", ".go", ".mod", ".sum", ".py", ".sh", ".sql", ".md"}


def digest(path):
    if path.suffix in TEXT_SUFFIXES:
        return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def fingerprint(paths):
    result = hashlib.sha256()
    for path in sorted(paths, key=lambda p: p.relative_to(ROOT).as_posix()):
        result.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        result.update(bytes.fromhex(digest(path)))
    return result.hexdigest()


def source_id():
    paths = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "rust-toolchain.toml",
             BENCH / "Cargo.toml", BENCH / "Cargo.lock", BENCH / "common/Cargo.toml", BENCH / "build.sh", BENCH / "build_info.py",
             BENCH / "go-pgx-client/go.mod", BENCH / "go-pgx-client/go.sum", BENCH / "go-pgx-client/write.sql"]
    paths.extend((ROOT / "src").rglob("*.rs"))
    paths.extend((BENCH / "common/src").rglob("*.rs"))
    for name in BINARIES:
        if name not in ("pgx", "zero-compio-tls"):
            package = BENCH / f"{name}-client"
            paths.append(package / "Cargo.toml")
            paths.extend((package / "src").rglob("*.rs"))
    paths.extend(p for p in (BENCH / "go-pgx-client").glob("*.go") if not p.name.endswith("_test.go"))
    return fingerprint(paths)


def method_id():
    return fingerprint(BENCH / name for name in (
        "run-all.sh", "run-matrix.sh", "build_info.py", "tuning.py", "summarize.py", "copy_segments.py", "topology.py",
        "client_monitor.py", "clock_probe.py", "tcp_snapshot.py", "db_monitor.py", "db_bottlenecks.py", "db_kernel.py", "db_postgres.py",
        "paired_diagnostics.py", "paired_report.py", "capture-info.sh", "campaign.py", "campaign_process.py",
        "campaign_resources.py", "campaign_bundle.py", "campaign_derived.py", "provision-role.sql",
    ))


def binary_ids(directory):
    return {f"compare-{name}": digest(directory / f"compare-{name}") for name in BINARIES}


def digest_values(values):
    serialized = json.dumps(values, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()


# Cargo 从实际启动目录向上查找配置，不会从 --manifest-path 的位置向上查找。
# 记录能够影响编译、构建脚本、目标与依赖来源的设置。归档仅包含整个快照的摘要。
CARGO_TABLES = {"build", "profile", "target", "host", "env", "unstable", "target-applies-to-host",
                "resolver", "paths", "patch", "source"}
NATIVE_ENV = {"PATH", "RUSTUP_TOOLCHAIN", "PG_CONFIG", "LD", "AS", "NM", "RUSTC", "RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP",
              "RUST_TARGET_PATH", "CARGO_ENCODED_RUSTFLAGS", "CARGO_INCREMENTAL", "HOST", "TARGET",
              "CC", "CXX", "AR", "RANLIB", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
              "TARGET_CC", "TARGET_CXX", "TARGET_AR", "TARGET_CFLAGS", "TARGET_CXXFLAGS",
              "HOST_CC", "HOST_CXX", "HOST_AR", "HOST_CFLAGS", "HOST_CXXFLAGS", "PKG_CONFIG",
              "LIB", "LIBPATH", "INCLUDE", "SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "SOURCE_DATE_EPOCH"}
NATIVE_PREFIXES = ("CARGO_BUILD_", "CARGO_PROFILE_", "CARGO_TARGET_", "CARGO_HOST_", "CARGO_CFG_",
                   "CC_", "CXX_", "AR_", "RANLIB_", "CFLAGS_", "CXXFLAGS_", "CPPFLAGS_", "LDFLAGS_",
                   "PKG_CONFIG_", "PQ_LIB_", "LIBPQ_", "CGO_")
GO_BUILD_KEYS = ("GOVERSION", "GOOS", "GOARCH", "GO386", "GOAMD64", "GOARM", "GOARM64",
                 "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM", "GOEXPERIMENT",
                 "GOFLAGS", "GOFIPS140", "GOWORK", "CGO_ENABLED", "GO_EXTLINK_ENABLED", "CC", "CXX",
                 "AR", "GCCGO", "PKG_CONFIG", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS",
                 "CGO_FFLAGS", "CGO_LDFLAGS")


def cargo_configurations(cwd, cargo_home):
    def load(path, parents=()):
        identity = path.resolve()
        if identity in parents:
            raise ValueError("Cargo 配置包含循环引用")
        with path.open("rb") as source:
            config = tomllib.load(source)
        for item in config.get("include", []):
            name = item if isinstance(item, str) else item["path"]
            included = path.parent / name
            if isinstance(item, dict) and item.get("optional") and not included.exists():
                continue
            yield from load(included, (*parents, identity))
        selected = {key: value for key, value in config.items() if key in CARGO_TABLES}
        if selected:
            # 同一相对路径从不同配置目录解析时可能指向不同的 linker 或 .json 目标。
            yield str(path), selected

    cwd = cwd.resolve()
    locations = [cargo_home, *(parent / ".cargo" for parent in reversed(cwd.parents)), cwd / ".cargo"]
    for location in dict.fromkeys(path.resolve() for path in locations):
        # 当两种文件名同时存在，Cargo 优先使用无扩展名版本。
        path = location / "config"
        if not path.is_file():
            path = location / "config.toml"
        if path.is_file():
            yield from load(path)


def cargo_settings(cwd, environment, cargo_home):
    layers = list(cargo_configurations(cwd, cargo_home))
    configured_env = {key for _, settings in layers for key in settings.get("env", {})}
    variables = {key: value for key, value in environment.items()
                 if key in configured_env or key in NATIVE_ENV or key.startswith(NATIVE_PREFIXES)}
    return {"configuration": layers, "environment": variables}


def version(*args, cwd=None):
    # 编译配置、代理地址和私有路径可能出现在工具错误输出中。
    return subprocess.check_output(args, cwd=cwd or ROOT, text=True, stderr=subprocess.PIPE).strip()


def go_settings(directory):
    # go env 会合并进程环境、go env -w 的用户设置、模块和编译器本身的默认值。
    return json.loads(version("go", "env", "-json", *GO_BUILD_KEYS, cwd=directory))


def build_inputs():
    go_dir = BENCH / "go-pgx-client"
    go = go_settings(go_dir)
    home = ROOT / (os.environ.get("CARGO_HOME") or str(Path.home() / ".cargo"))
    rust = cargo_settings(ROOT, os.environ, home)
    rustc = version(os.environ.get("RUSTC", "rustc"), "-vV")
    data = dict(source_sha256=source_id(), flags_sha256=digest_values({"rust": rust, "go": go}),
                rustc=rustc, cargo=version("cargo", "-V"), go=go["GOVERSION"],
                libpq=version("pkg-config", "--modversion", "libpq"))
    with (ROOT / "rust-toolchain.toml").open("rb") as toolchain:
        rust_version = tomllib.load(toolchain)["toolchain"]["channel"]
    go_version = next(l.split()[1] for l in (go_dir / "go.mod").read_text().splitlines()
                      if l.startswith("go "))
    if ("release: " + rust_version not in rustc.splitlines() or data["go"] != "go" + go_version
            or not data["libpq"].startswith("19.")):
        raise ValueError("实际编译器或 libpq 开发版本与对照配置不符")
    return data


def cargo_executable(messages, name):
    paths = set()
    for line in messages:
        message = json.loads(line)
        target = message.get("target", {})
        if (message.get("reason") == "compiler-artifact" and target.get("name") == name
                and "bin" in target.get("kind", ()) and message.get("executable")):
            paths.add(message["executable"])
    if len(paths) != 1:
        raise ValueError("Cargo 未返回唯一的目标程序路径")
    return paths.pop()


def validate_info(data):
    if not all(isinstance(data.get(k), str) and data[k] for k in ("rustc", "cargo", "go", "libpq")):
        raise ValueError("构建记录缺少工具链信息")
    binaries = data.get("binaries")
    if not isinstance(binaries, dict) or set(binaries) != {f"compare-{n}" for n in BINARIES}:
        raise ValueError("对照程序清单不完整")
    digests = [data.get("source_sha256"), data.get("flags_sha256"), *binaries.values()]
    if any(not isinstance(v, str) or not re.fullmatch("[0-9a-f]{64}", v) for v in digests):
        raise ValueError("构建记录的摘要无效")


def check_archive(directory, parameters):
    data = json.loads((directory / "build-info.json").read_text(encoding="utf-8"))
    validate_info(data)
    expected_mode = "allocations" if parameters["ALLOC_TIMESERIES"] == "1" else "native"
    if (data["mode"] != expected_mode or data["source_sha256"] != parameters.get("SOURCE_SHA256")
            or parameters.get("COMPLETE_SOURCE_SHA256") != data["source_sha256"]
            or not re.fullmatch("[0-9a-f]{64}", parameters.get("METHOD_SHA256", ""))
            or parameters["METHOD_SHA256"] != parameters.get("COMPLETE_METHOD_SHA256")):
        raise ValueError("本阶段缺少一致的编译输入、方法或完成记录")
    hashes = {}
    for line in (directory / "binaries.sha256").read_text(encoding="ascii").splitlines():
        checksum, name = line.split()
        if name in hashes:
            raise ValueError("二进制摘要清单含重复项")
        hashes[name] = checksum
    if set(hashes) != {f"compare-{n}" for n in BINARIES} or hashes != data["binaries"]:
        raise ValueError("测量时留存的程序摘要与构建记录不符")
    return data


def main(args):
    if not args or args[0] in ("-h", "--help"):
        print("用法：python3 build_info.py <source|method|snapshot|cargo-executable <二进制名>|stamp <目录> <native|allocations> <摘要>|verify <目录> <native|allocations>>")
        return
    action = args[0]
    if action in ("source", "method"):
        print(source_id() if action == "source" else method_id())
        return
    if action == "snapshot":
        print(digest_values(build_inputs()))
        return
    if action == "cargo-executable":
        print(cargo_executable(sys.stdin, args[1]))
        return
    directory, mode = Path(args[1]), args[2]
    if mode not in ("native", "allocations"):
        raise ValueError("构建模式无效")
    path = directory / "build-info.json"
    if action == "stamp":
        inputs = build_inputs()
        if digest_values(inputs) != args[3]:
            raise ValueError("构建期间源码、工具链或编译设置已变化，无法签发构建记录")
        data = dict(mode=mode, **inputs, binaries=binary_ids(directory))
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        temporary.replace(path)
    elif action == "verify":
        data = json.loads(path.read_text(encoding="utf-8"))
        validate_info(data)
        if (data["mode"] != mode or data["source_sha256"] != source_id()
                or data["binaries"] != binary_ids(directory)):
            raise ValueError("二进制、构建模式或当前源码与构建记录不符，请重新构建")
        print(data["source_sha256"])
    else:
        raise ValueError("未知的构建记录操作")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, tomllib.TOMLDecodeError) as error:
        sys.exit(f"构建工具或配置读取失败（{type(error).__name__}）")
    except (KeyError, IndexError, ValueError) as error:
        sys.exit(f"构建记录核验失败：{error}")
