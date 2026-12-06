"""验证进程退出、PID 复用以及独立计量窗口的采样完整性。"""

import csv
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

import summarize


class ClientMonitorTests(unittest.TestCase):
    monitor = runpy.run_path(str(Path(__file__).with_name("client_monitor.py")))

    def sample(self, identities, io=(11, 13), status=(1, 2, 3, 4)):
        def result(value):
            return Mock(side_effect=value) if isinstance(value, Exception) else Mock(return_value=value)

        collect = self.monitor["process_sample"]
        with patch.dict(collect.__globals__, {
            "proc_cpu": Mock(side_effect=identities),
            "proc_io_syscalls": result(io), "proc_status_metrics": result(status),
            "net_bytes": result((8, 9)), "host_cpu_jiffies": result((7, 6, 5, 4)),
        }):
            return collect(7, 12345, 100, {2, 3}, "test")

    def test_sample_requires_one_live_process_identity(self):
        identity = (12345, 29, 31)
        self.assertEqual(self.sample([identity, identity])[2:], (60, 29, 31, 1, 2, 3, 4, 11, 13, 8, 9, 7, 6, 5, 4))
        ended = self.monitor["TargetEnded"]
        for final, failure in ((ended(), FileNotFoundError()), (ended(), KeyError("VmRSS")),
                               ((54321, 0, 0), (11, 13))):
            with self.subTest(final=final, failure=failure), self.assertRaises(ended):
                self.sample([identity, final], io=failure)
        for error in (PermissionError(), ValueError("计数无效")):
            with self.subTest(error=error), self.assertRaises(type(error)):
                self.sample([identity, ended()], io=error)
        self.assertIsNone(self.sample([identity], status=None))

    def test_missing_required_fields_get_one_new_sample_with_its_own_time(self):
        function = self.monitor["next_sample"]
        missing = self.monitor["MissingProcessFields"]
        args = (7, 12345, 100, {2, 3}, "test")
        ended = self.monitor["TargetEnded"]
        identity = (12345, 29, 31)
        recovered = (1250, 1250000000, 61)
        for identities, later, expected in (
            ([identity, identity], recovered, recovered),
            ([identity, identity], missing("VmRSS"), ValueError),
            ([identity, identity], PermissionError(), PermissionError),
            ([identity, ended()], None, ended),
            ([(54321, 29, 31)], None, ended),
        ):
            with self.subTest(identities=identities, later=later):
                reads = Mock(side_effect=[missing("VmRSS"), later])
                sleep = Mock()
                with (patch.dict(function.__globals__, process_sample=reads, proc_cpu=Mock(side_effect=identities)),
                      patch.object(function.__globals__["time"], "sleep", sleep)):
                    if isinstance(expected, type):
                        with self.assertRaises(expected):
                            function(*args, .117)
                    else:
                        self.assertIs(function(*args, .117), expected)
                self.assertEqual(reads.call_count, 1 if expected is ended else 2)
                self.assertEqual(sleep.call_count, int(len(identities) == 2))
                if sleep.called:
                    sleep.assert_called_once_with(.117)

    def test_window_distinguishes_short_runs_and_missing_data_and_reports_gaps(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cpu.csv"
            with path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=summarize.TS_CLIENT_HEADER)
                writer.writeheader()
                for tick in (1000, 1300, 1450, 2100):
                    writer.writerow(dict.fromkeys(summarize.TS_CLIENT_HEADER, 0)
                                    | dict(unix_ms=tick, monotonic_ns=tick * 1_000_000))
            window = dict(started_unix_ms=1050, finished_unix_ms=2250)
            self.assertEqual(summarize.client_window(path, window), (0.8, 650.0, 250))
            for finish, reason in ((1100, "短于"), (4099, "缺少")):
                start = finish - (50 if finish == 1100 else 1000)
                with self.assertRaisesRegex(SystemExit, reason):
                    summarize.client_window(path, dict(started_unix_ms=start, finished_unix_ms=finish))
            with path.open("a", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=summarize.TS_CLIENT_HEADER)
                for i in (1, 0):
                    writer.writerow(dict.fromkeys(summarize.TS_CLIENT_HEADER, 1)
                                    | dict(unix_ms=3100-i, monotonic_ns=(3100-i)*1_000_000, syscw=i))
            with self.assertRaisesRegex(SystemExit, "倒退"):
                summarize.client_window(path, window)


if __name__ == "__main__":
    unittest.main()
