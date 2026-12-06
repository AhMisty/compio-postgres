"""验证边界锚点与业务期间的探测共享同一时序文件并回收子进程。"""

from concurrent.futures import ThreadPoolExecutor
import csv
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import clock_probe


class ClockProbeTests(unittest.TestCase):
    def test_partial_group_and_failed_group(self):
        probes = Mock(side_effect=[5, None, 7, None, 9])
        rows = clock_probe.group(probes, iter(range(100, 111)).__next__).splitlines()
        self.assertEqual(rows, ["100,101,5,102", "100,105,7,106", "100,109,9,110"])
        with self.assertRaisesRegex(ValueError, "不足"):
            clock_probe.group(Mock(side_effect=[5, None, None, None, 9]), lambda: 100)

    def test_no_process_for_short_window_and_failures_propagate(self):
        process = Mock()
        process.poll.side_effect = [None, 1]
        with patch("clock_probe.time.monotonic", side_effect=[10, 69, 70]), \
             patch("clock_probe.subprocess.Popen", return_value=process) as spawn:
            clock = clock_probe.PeriodicClock("clock.csv")
            clock.poll()
            spawn.assert_not_called()
            clock.poll()
            spawn.assert_called_once()
            clock.poll()
            with self.assertRaisesRegex(ValueError, "探测失败"):
                clock.poll()

    @unittest.skipUnless(sys.platform.startswith("linux"), "正式锚点文件位于 Linux 压测节点")
    def test_concurrent_writers_append_complete_groups(self):
        def probe():
            time.sleep(.002)
            return clock_probe.timestamp()

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "clock.csv"
            with ThreadPoolExecutor(2) as pool:
                tasks = [pool.submit(clock_probe.append_group, path, probe) for _ in range(2)]
                for task in tasks:
                    task.result(timeout=5)
            with path.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 10)
            self.assertEqual(len({r["anchor"] for r in rows[:5]}), 1)
            self.assertEqual(len({r["anchor"] for r in rows[5:]}), 1)
            self.assertGreaterEqual(int(rows[5]["client_send_ms"]), int(rows[4]["client_receive_ms"]))

    @unittest.skipUnless(sys.platform.startswith("linux"), "正式采样子进程使用 Linux 进程组")
    def test_cancel_reaps_probe_and_its_active_psql(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            psql = root / "psql"
            psql.write_text(f"#!{sys.executable}\nimport os,time\nfrom pathlib import Path\n"
                            "p=Path(os.environ['PROBE_STARTED']); t=p.with_suffix('.tmp'); t.write_text(str(os.getpid()), encoding='utf-8'); t.replace(p)\ntime.sleep(20)\n",
                            encoding="utf-8")
            psql.chmod(0o700)
            mark = root / "started"
            env = {**{"CPG_" + key: "fixture" for key in ("HOST", "PORT", "USER", "DATABASE", "PASSWORD")},
                   "PATH": str(root) + os.pathsep + os.environ["PATH"], "PROBE_STARTED": str(mark)}
            dest = root / "clock.csv"
            with patch.dict(os.environ, env), clock_probe.PeriodicClock(dest) as clock:
                clock.next = 0
                clock.poll()
                deadline = time.monotonic() + 5
                while not mark.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(mark.exists())
                pid = int(mark.read_text(encoding="utf-8"))
            self.assertIsNotNone(clock.process.returncode)
            self.assertFalse(Path(f"/proc/{pid}").exists())
            self.assertEqual(dest.read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
