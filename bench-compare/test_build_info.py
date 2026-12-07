"""用临时 Cargo 和 Go 工程验证构建输入采集及签发，所有配置写入测试目录。"""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import build_info


def has_runner_bash():
    shell = os.environ.get("BASH") or (
        "bash" if sys.platform.startswith("linux") and shutil.which("bash") else None
    )
    if not shell:
        return False
    try:
        completed = subprocess.run(
            [
                shell,
                "-c",
                "((BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4))) && command -v python3 >/dev/null",
            ],
            capture_output=True,
            timeout=5,
            check=False,
        )
        return completed.returncode == 0
    except OSError:
        return False


class BuildInfoTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cwd = self.root / "source"
        self.cwd.mkdir()
        self.home = self.root / "cargo-home"
        self.home.mkdir()

    def test_cargo_layers_include_only_searched_directories_and_follow_includes(self):
        cfg = self.cwd / ".cargo"
        inherited = self.root / ".cargo"
        pkg = self.cwd / "bench" / ".cargo"
        for directory in (cfg, inherited, pkg):
            directory.mkdir(parents=True)
        (self.home / "config.toml").write_text('[build]\nrustflags=["--cfg=global"]\n', encoding="utf-8")
        (inherited / "config").write_text('[profile.release]\nlto="thin"\n', encoding="utf-8")
        (inherited / "config.toml").write_text('[profile.release]\nlto="off"\n', encoding="utf-8")
        (cfg / "config.toml").write_text('include=["included.toml",{path="optional.toml", optional=true}]\n', encoding="utf-8")
        (cfg / "included.toml").write_text('include=["target.toml"]\n[env]\nCPG_RECEIPT_PROBE="test"\n', encoding="utf-8")
        target = cfg / "target.toml"
        target.write_text('[target.\'cfg(unix)\']\nrustflags=["--cfg=target_one"]\n', encoding="utf-8")
        env = {"CPG_RECEIPT_PROBE": "environment"}
        selected = lambda: build_info.digest_values(build_info.cargo_settings(self.cwd, env, self.home))
        before = selected()
        (inherited / "config.toml").write_text('[profile.release]\nlto="fat"\n', encoding="utf-8")
        (pkg / "config.toml").write_text('[profile.release]\ncodegen-units=9\n', encoding="utf-8")
        self.assertEqual(selected(), before)
        for mutate in (
            lambda: target.write_text('[target.\'cfg(unix)\']\nrustflags=["--cfg=target_two"]\n', encoding="utf-8"),
            lambda: (inherited / "config").write_text('[profile.release]\nlto="fat"\n', encoding="utf-8"),
            lambda: (cfg / "optional.toml").write_text('[profile.release.build-override]\nopt-level=1\n', encoding="utf-8"),
            lambda: env.update(CPG_RECEIPT_PROBE="changed"),
            lambda: env.update(CARGO_BUILD_RUSTFLAGS="-Copt-level=2"),
        ):
            before = selected()
            mutate()
            self.assertNotEqual(selected(), before)

    @unittest.skipUnless(shutil.which("cargo") and shutil.which("rustc"), "需要稳定版 Cargo 和 rustc")
    def test_actual_cargo_build_uses_receipted_settings_and_reported_executable(self):
        config_dir = self.cwd / ".cargo"
        config_dir.mkdir()
        crate = self.cwd / "bench" / "adapter"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text('[package]\nname="receipt-probe"\nversion="0.0.0"\nedition="2024"\n', encoding="utf-8")
        (crate / "src/main.rs").write_text(
            'fn main() { println!("{} {}", env!("CPG_RECEIPT_PROBE"), cfg!(debug_assertions)); }\n',
            encoding="utf-8",
        )
        env = dict(os.environ, CARGO_HOME=str(self.home), CARGO_TARGET_DIR=str(self.root / "artifacts"),
                   CARGO_NET_OFFLINE="true")
        for key in ("CPG_RECEIPT_PROBE", "CARGO_BUILD_TARGET", "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS"):
            env.pop(key, None)
        compiler = subprocess.check_output(["rustc", "-vV"], cwd=self.cwd, env=env, text=True, encoding="utf-8")
        host = next(line.split(": ", 1)[1] for line in compiler.splitlines() if line.startswith("host: "))
        (config_dir / "config.toml").write_text(f'include=["settings.toml"]\n[build]\ntarget="{host}"\n', encoding="utf-8")
        previous = None
        for label, assertions in (("initial", "false"), ("changed", "true")):
            (config_dir / "settings.toml").write_text(
                f'[env]\nCPG_RECEIPT_PROBE="{label}"\n[profile.release]\ndebug-assertions={assertions}\n',
                encoding="utf-8",
            )
            digest = build_info.digest_values(build_info.cargo_settings(self.cwd, env, self.home))
            self.assertNotEqual(previous, digest)
            previous = digest
            completed = subprocess.run(
                ["cargo", "build", "--offline", "--release", "--bin", "receipt-probe",
                 "--manifest-path", str(crate / "Cargo.toml"), "--message-format=json-render-diagnostics"],
                cwd=self.cwd, env=env, capture_output=True, text=True, encoding="utf-8", check=True,
            )
            binary = Path(build_info.cargo_executable(completed.stdout.splitlines(), "receipt-probe"))
            self.assertIn(host, binary.parts)
            self.assertEqual(subprocess.check_output([binary], text=True, encoding="utf-8").strip(), f"{label} {assertions}")

    @unittest.skipUnless(shutil.which("go"), "需要 Go 工具链")
    def test_go_environment_file_is_observed_with_process_overrides(self):
        (self.cwd / "go.mod").write_text("module fixture.invalid/receipt\n\ngo 1.23\n", encoding="utf-8")
        with patch.dict(os.environ, {"GOENV": str(self.root / "goenv"), "GOWORK": "off",
                                     "GOTOOLCHAIN": "local"}):
            os.environ.pop("GOFLAGS", None)
            before = build_info.go_settings(self.cwd)
            subprocess.run(["go", "env", "-w", "GOFLAGS=-tags=receipt"], cwd=self.cwd,
                           capture_output=True, check=True)
            after = build_info.go_settings(self.cwd)
            self.assertNotEqual(build_info.digest_values(before), build_info.digest_values(after))
            self.assertEqual(after["GOFLAGS"], "-tags=receipt")
            os.environ["GOFLAGS"] = "-tags=override"
            self.assertEqual(build_info.go_settings(self.cwd)["GOFLAGS"], "-tags=override")

    def test_stamp_compares_inputs_from_both_sides_of_build(self):
        for name in build_info.BINARIES:
            (self.cwd / f"compare-{name}").write_text(f"test-only:{name}", encoding="utf-8")
        inputs = dict(source_sha256="1" * 64, flags_sha256="2" * 64, rustc="test-rustc",
                      cargo="test-cargo", go="test-go", libpq="test-libpq")
        with patch.object(build_info, "build_inputs", return_value=inputs):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                build_info.main(["snapshot"])
            stamp = ["stamp", str(self.cwd), "native", output.getvalue().strip()]
            build_info.main(stamp)
            path = self.cwd / "build-info.json"
            original = path.read_bytes()
            build_info.validate_info(json.loads(original))
            for key in ("flags_sha256", "source_sha256", "rustc", "cargo", "go", "libpq"):
                with self.subTest(key=key), patch.dict(inputs, {key: "changed"}), self.assertRaises(ValueError):
                    build_info.main(stamp)
                self.assertEqual(path.read_bytes(), original)

    def test_config_change_between_snapshot_and_stamp_prevents_record(self):
        bench = self.cwd / "bench-compare"
        go_dir = bench / "go-pgx-client"
        go_dir.mkdir(parents=True)
        rust_version, go_version = "1.100.1", "1.27.4"
        (go_dir / "go.mod").write_text(f"module local.test/probe\n\ngo {go_version}\n", encoding="utf-8")
        (self.cwd / "rust-toolchain.toml").write_text(f'[toolchain]\nchannel="{rust_version}"\n', encoding="utf-8")
        (self.cwd / ".cargo").mkdir()
        config = self.cwd / ".cargo" / "config.toml"
        output = self.cwd / "bin"
        output.mkdir()
        for name in build_info.BINARIES:
            (output / f"compare-{name}").write_text("fixture", encoding="utf-8")
        # 工具版本固定，本项只改构建目录中由 Cargo 实际查找的 release 配置。
        def version(command, *arguments):
            return {"rustc": f"release: {rust_version}", "go": f"go{go_version}", "cargo": f"cargo {rust_version}",
                    "pkg-config": "19.0"}[command]

        with (patch.multiple(build_info, ROOT=self.cwd, BENCH=bench),
              patch.object(build_info, "version", side_effect=version),
              patch.object(build_info, "go_settings", return_value={"GOVERSION": f"go{go_version}"}),
              patch.object(build_info, "source_id", return_value="1" * 64),
              patch.dict(os.environ, {"CARGO_HOME": str(self.home), "RUSTC": "rustc"})):
            config.write_text('[profile.release]\ncodegen-units=1\n', encoding="utf-8")
            result = io.StringIO()
            with contextlib.redirect_stdout(result):
                build_info.main(["snapshot"])
            stamp = ["stamp", str(output), "native", result.getvalue().strip()]
            config.write_text('[profile.release]\ncodegen-units=4\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "构建期间"):
                build_info.main(stamp)
            self.assertFalse((output / "build-info.json").exists())
            config.write_text('[profile.release]\ncodegen-units=1\n', encoding="utf-8")
            build_info.main(stamp)
            receipt = json.loads((output / "build-info.json").read_text(encoding="utf-8"))
            self.assertNotIn("codegen-units", str(receipt))
            self.assertEqual(receipt["flags_sha256"], build_info.build_inputs()["flags_sha256"])

    def test_multiple_rust_target_executables_cannot_be_signed_as_one(self):
        def artifact(executable):
            return json.dumps({"reason": "compiler-artifact", "target": {"name": "probe", "kind": ["bin"]},
                               "executable": executable})
        with self.assertRaises(ValueError):
            build_info.cargo_executable([artifact("/a/probe"), artifact("/b/probe")], "probe")

    def test_fingerprints_normalize_crlf_on_text_inputs_only(self):
        files = [
            self.cwd / "Cargo.toml",
            self.cwd / "Cargo.lock",
            self.cwd / "src/lib.rs",
            self.cwd / "bench-compare/go-pgx-client/go.mod",
            self.cwd / "bench-compare/go-pgx-client/main.go",
            self.cwd / "bench-compare/go-pgx-client/write.sql",
            self.cwd / "bench-compare/run-all.sh",
            self.cwd / "bench-compare/build_info.py",
            self.cwd / "bench-compare/README.md",
        ]
        for item in files:
            item.parent.mkdir(parents=True, exist_ok=True)
            item.write_bytes(f"line1:{item.name}\nline2\n".encode("utf-8"))
        with patch.object(build_info, "ROOT", self.cwd):
            lf_fp = build_info.fingerprint(files)
            for item in files:
                item.write_bytes(item.read_bytes().replace(b"\n", b"\r\n"))
            crlf_fp = build_info.fingerprint(files)
        self.assertEqual(lf_fp, crlf_fp)

        binary = self.cwd / "compare-compio"
        binary.write_bytes(b"\x7fELF\r\npayload\n")
        raw_digest = build_info.digest(binary)
        binary.write_bytes(b"\x7fELF\npayload\n")
        self.assertNotEqual(raw_digest, build_info.digest(binary))

    @unittest.skipUnless(has_runner_bash(), "需要构建入口使用的 Bash 4.4+ 与 python3")
    def test_build_script_isolates_archives_with_equal_timestamps(self):
        # 使用真实 build.sh 和 source 指纹，探针在首次 Cargo 调用时记录两类缓存的实际位置。
        with patch.object(build_info, "fingerprint", side_effect=list):
            inputs = build_info.source_id()
        for original in inputs:
            target = self.cwd / original.relative_to(build_info.ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, target)
            os.utime(target, (0, 0))
        bench = self.cwd / "bench-compare"
        hook = self.root / "cargo-probe.sh"
        hook.write_text(
            'rustup() { echo rustc; }\n'
            'python3() { case "${2-}" in snapshot) echo probe;; cargo-executable) cat >/dev/null;; '
            '*) "$PROBE_PYTHON" "$@";; esac; }\n'
            'cargo() { printf "%s\\n" "$CARGO_TARGET_DIR" "$CARGO_BUILD_BUILD_DIR" > cache-paths; return 83; }\n',
            encoding="utf-8", newline="\n",
        )
        sources = []
        for revision in ("first", "other", "first"):
            client = bench / "sqlx-client/src/main.rs"
            client.write_text(revision, encoding="utf-8")
            os.utime(client, (0, 0))
            with patch.multiple(build_info, ROOT=self.cwd, BENCH=bench):
                source = build_info.source_id()
            env = dict(os.environ, BASH_ENV=hook.as_posix(), PROBE_PYTHON=Path(sys.executable).as_posix(),
                       CARGO_TARGET_DIR="cache root", CARGO_BUILD_BUILD_DIR="shared intermediate directory")
            completed = subprocess.run([os.environ.get("BASH", "bash"), (bench / "build.sh").as_posix()],
                                       cwd=self.cwd, env=env, capture_output=True)
            self.assertEqual(completed.returncode, 83)
            self.assertEqual((self.cwd / "cache-paths").read_text(encoding="utf-8").splitlines(), [f"cache root/{source}"] * 2)
            sources.append(source)
        self.assertNotEqual(sources[0], sources[1])
        self.assertEqual(sources[0], sources[2])


if __name__ == "__main__":
    unittest.main()
