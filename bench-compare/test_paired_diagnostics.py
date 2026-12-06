"""覆盖自然到时、主动停止时的管道尾部和每个探针的独立状态。"""

import argparse
import csv
from contextlib import nullcontext
import io
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock

import paired_report


COLLECTOR = Path(__file__).with_name("paired_diagnostics.py")
VALID = '{"interval":1,"counter-value":"7","pcnt-running":100}\n'
LAST = '{"interval":2,"counter-value":"3","pcnt-running":100}\n'
INVALID = '{"interval":1.5,"counter-value":"<not counted>","pcnt-running":0}\n'


class CollectorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / "group"
        self.directory.mkdir()
        (self.directory / "cgroup.procs").write_text("", encoding="utf-8")
        self.module = runpy.run_path(str(COLLECTOR))
        self.collect = self.module["collect"]

    def simulate(self, stopped, invalid):
        stop = self.module["StopRequest"]()
        processes = []
        ready = threading.Barrier(3)

        class Simulated:
            def __init__(self, *args, **kwargs):
                self.pid = len(processes) + 1
                self.closed = False
                self.done = False
                self.returncode = None
                self.release = threading.Event()
                self.stdout = self
                processes.append(self)

            def __iter__(self):
                yield VALID
                ready.wait(timeout=5)
                if stopped:
                    stop.request("SIGTERM")
                    if not self.release.wait(timeout=5):
                        raise TimeoutError("探针没有收到停止请求")
                if invalid and self.pid == 1:
                    yield INVALID
                yield LAST
                self.done = True
                self.returncode = 0

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                if not self.done:
                    raise subprocess.TimeoutExpired("simulated", timeout)
                return self.returncode

            def close(self):
                if not self.done:
                    raise AssertionError("读取线程尚未消费管道尾部")
                self.closed = True

        def terminate(proc, signum):
            self.assertEqual(signum, signal.SIGTERM)
            proc.release.set()

        def read(path, *args, **kwargs):
            if path == Path("/proc/sys/kernel/random/boot_id"):
                return "11111111-1111-1111-1111-111111111111"
            return "0::/observer\n" if path == Path("/proc/self/cgroup") else original(path, *args, **kwargs)

        output = self.root / "out"
        args = argparse.Namespace(seconds=3 if stopped else 1, interval_ms=500, role="client", libc=None, output=output)
        original = Path.read_text
        with (patch.dict(self.collect.__globals__, {"CGROUP_ROOT": self.root, "signal_group": terminate}),
              patch.object(Path, "read_text", read), patch("shutil.which", return_value="/fixture/perf"),
              patch("subprocess.Popen", Simulated), patch("subprocess.run", return_value=argparse.Namespace(stdout="1.0", stderr="")),
              patch.object(os, "uname", return_value=argparse.Namespace(release="fixture"), create=True)):
            result = self.collect(args, self.directory, stop)
        self.assertTrue(all(p.closed for p in processes))
        data = paired_report.archive(output, "client")
        self.assertGreaterEqual(data["finished_monotonic_ns"], data["started_monotonic_ns"])
        self.assertEqual(data["termination"], "SIGTERM" if stopped else "exited")
        if stopped:
            self.assertLessEqual(data["started_monotonic_ns"], data["stop_requested_monotonic_ns"])
            self.assertLessEqual(data["stop_requested_monotonic_ns"], data["finished_monotonic_ns"])
        else:
            self.assertNotIn("stop_requested_monotonic_ns", data)
        self.assertEqual(result, int(stopped or invalid))
        for name in paired_report.PERF:
            stats = data["probes"][name]
            self.assertEqual(stats["status"], "interrupted" if stopped else
                             "unavailable_or_partial" if invalid and name == "syscalls" else "ok")
            self.assertEqual(stats["termination"], "SIGTERM" if stopped else "exited")
            self.assertEqual(stats["samples"], 2)
            self.assertEqual(stats["invalid_samples"], int(invalid and name == "syscalls"))
            self.assertEqual(stats["exit_code"], 0)
            self.assertGreaterEqual(stats["first_received_monotonic_ns"], stats["launch_monotonic_ns"])
            with (output / f"{name}.csv").open(encoding="utf-8", newline="") as file:
                samples = list(csv.DictReader(file))
            self.assertEqual(stats["last_received_monotonic_ns"], int(samples[-1]["received_monotonic_ns"]))
            self.assertEqual([s["count_in_interval"] for s in samples], ["7", "3"])

    def test_database_scope_requires_the_observed_postmaster_and_its_backend(self):
        pg = Mock(is_local=True, backend_pid=1234)
        pg.sample.return_value = {"pg_target_id": "a" * 64}
        proc = self.root / "proc/1234"
        proc.mkdir(parents=True)
        (proc / "status").write_text("Name: postgres\nPPid: 42\n", encoding="utf-8")
        pids = self.directory / "cgroup.procs"
        with patch("db_postgres.PostgresSampler", return_value=nullcontext(pg)):
            for members in ("", "42", "1234", "1235\n43"):
                pids.write_text(members, encoding="utf-8")
                with self.subTest(members=members), self.assertRaisesRegex(ValueError, "postmaster"):
                    self.module["database_identity"](self.directory, None, proc.parent)
            pids.write_text("42\n1234\n", encoding="utf-8")
            self.assertEqual(self.module["database_identity"](self.directory, None, proc.parent), "a" * 64)

    def test_natural_completion(self):
        self.simulate(stopped=False, invalid=False)

    def test_sigterm_preserves_tail_and_rejected_count_for_each_reader(self):
        self.simulate(stopped=True, invalid=True)

    def test_early_bad_probe_does_not_mark_natural_peer_results_partial(self):
        self.simulate(stopped=False, invalid=True)

    def test_libc_reader_retains_real_reason_and_matching_calls(self):
        path = self.root / "libc.csv"
        stats = {"samples": 0, "invalid_samples": 0, "reason": None, "observed_calls": False}
        raw = ('permission denied\n{"type":"map","data":{"@allocation":{"calls":2,"bytes":12}}}\n'
               '{"type":"attached_probes","data":3}\n{"type":"map","data":{"@allocation":{"calls":-1,"bytes":0}}}\n'
               '{"type":"lost_events","data":1}\n{"type":')
        self.module["consume"](argparse.Namespace(stdout=io.StringIO(raw)), "libc", path, stats)
        self.assertEqual((stats["samples"], stats["invalid_samples"], stats["reason"], stats["observed_calls"]),
                         (1, 3, "permission_denied", True))

    @unittest.skipUnless(sys.platform.startswith("linux"), "验证 Linux 信号、进程组和真实管道")
    def test_signal_reaps_isolated_tools_and_drains_last_stdout(self):
        tool = self.root / "perf"
        tool.write_text(f"#!{sys.executable}\n" + """
import json, os, signal, subprocess, sys, time
from pathlib import Path
if '--version' in sys.argv:
    print('perf version 1.0')
    sys.exit(0)
def item(t):
    print(json.dumps({'interval':t,'counter-value':'9','pcnt-running':100}),flush=True)
def stop(*args):
    item(2)
    helper.wait(timeout=4)
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
helper = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'])
Path(os.environ['PROBE_FIXTURE'], str(helper.pid) + '.child').touch()
item(1)
Path(os.environ['PROBE_FIXTURE'], str(os.getpid()) + '.ready').touch()
while True:
    time.sleep(.1)
""", encoding="utf-8")
        tool.chmod(0o700)
        driver = """
import argparse, os, runpy, signal, sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
m=runpy.run_path(sys.argv[1])
root=Path(os.environ['PROBE_FIXTURE'])
m['collect'].__globals__['CGROUP_ROOT']=root
stop=m['StopRequest']()
signal.signal(signal.SIGTERM,stop.signal)
sys.exit(m['collect'](argparse.Namespace(seconds=20,interval_ms=500,role='client',libc=None,output=root/'out'),
                      root/'group',stop))
"""
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"], PROBE_FIXTURE=str(self.root))
        proc = subprocess.Popen([sys.executable, "-B", "-c", driver, str(COLLECTOR)], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        try:
            deadline = time.monotonic() + 8
            while len(list(self.root.glob("*.ready"))) < 3 and time.monotonic() < deadline:
                self.assertIsNone(proc.poll())
                time.sleep(.01)
            self.assertEqual(len(list(self.root.glob("*.ready"))), 3)
            proc.terminate()
            _, error = proc.communicate(timeout=8)
            self.assertEqual(proc.returncode, 1, error)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)
            proc.stderr.close()
        state = paired_report.archive(self.root / "out", "client")
        for name in paired_report.PERF:
            item = state["probes"][name]
            self.assertEqual((item["status"], item["samples"], item["invalid_samples"], item["exit_code"]),
                             ("interrupted", 2, 0, 0))
        for suffix in (".ready", ".child"):
            flags = list(self.root.glob("*" + suffix))
            self.assertEqual(len(flags), 3)
            self.assertFalse(any(Path("/proc", flag.stem).exists() for flag in flags))


if __name__ == "__main__":
    unittest.main()
