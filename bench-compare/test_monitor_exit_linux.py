"""用真实 Linux /proc 记录检验压测子进程退出时的最后一次采样。"""

from contextlib import contextmanager, redirect_stderr
from concurrent.futures import ThreadPoolExecutor
import csv
import io
import os
from pathlib import Path
import runpy
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("client_monitor.py")
CHILD = """import os, sys
from pathlib import Path
Path('/proc/self/comm').write_text('compare-exit', encoding='utf-8')
print('ready', flush=True)
sys.stdin.buffer.read(1)
os._exit(0)
"""


@contextmanager
def live_client():
    proc = subprocess.Popen([sys.executable, "-B", "-c", CHILD], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        with selectors.DefaultSelector() as ready:
            ready.register(proc.stdout, selectors.EVENT_READ)
            if not ready.select(5) or proc.stdout.readline() != b"ready\n":
                raise RuntimeError("短进程未就绪")
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        proc.stdin.close()
        proc.stdout.close()


def unreaped_exit(proc):
    # WNOWAIT 保留真实的 /proc/<pid> 和创建时钟，直到监视器自行结束。
    proc.stdin.write(b"x")
    proc.stdin.flush()
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
            return
        time.sleep(.001)
    raise RuntimeError("短进程未退出")


@unittest.skipUnless(sys.platform.startswith("linux"), "需要真实 Linux /proc")
class MonitorExitLinuxTests(unittest.TestCase):
    def test_monitor_command_finishes_while_zombie_pid_still_exists(self):
        with tempfile.TemporaryDirectory() as tmp, live_client() as child:
            cpus = ",".join(map(str, sorted(os.sched_getaffinity(child.pid))))
            output = Path(tmp) / "cpu.csv"
            cmd = [sys.executable, "-B", str(SCRIPT), str(child.pid), str(output), "50"]
            monitor = subprocess.Popen(cmd, env=dict(os.environ, CLIENT_CPUS=cpus, CPG_INTERFACE="lo"),
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                stop = time.monotonic() + 5
                while time.monotonic() < stop and monitor.poll() is None:
                    if output.is_file() and len(output.read_text(encoding="utf-8").splitlines()) >= 3:
                        break
                    time.sleep(.01)
                else:
                    self.fail("监视器未取得两个完整的活动样本")
                unreaped_exit(child)
                self.assertEqual(monitor.wait(timeout=5), 0, monitor.stderr.read().decode("utf-8"))
                self.assertNotIn("\nVmRSS:", Path(f"/proc/{child.pid}/status").read_text(encoding="utf-8"))
                with output.open(encoding="utf-8", newline="") as handle:
                    rows = list(csv.DictReader(handle))
                self.assertGreaterEqual(len(rows), 2)
                self.assertTrue(all(int(r["hwm_kib"]) >= int(r["rss_kib"]) > 0 for r in rows))
            finally:
                if monitor.poll() is None:
                    monitor.kill()
                monitor.wait(timeout=5)
                monitor.stderr.close()

    def test_last_missing_memory_record_is_dropped(self):
        program = runpy.run_path(str(SCRIPT))
        main = program["main"]
        namespace = main.__globals__
        original = namespace["read_text"]
        confirm = namespace["confirm_incomplete"]
        ticks = os.sysconf("SC_CLK_TCK")
        with tempfile.TemporaryDirectory() as tmp, live_client() as child:
            output = Path(tmp) / "cpu.csv"
            stat = f"/proc/{child.pid}/stat"
            status = f"/proc/{child.pid}/status"
            start, _, _ = namespace["proc_cpu"](child.pid, ticks)
            reads, confirmations, active_stat = 0, [], None
            deadline = time.monotonic() + 5

            def read(path):
                nonlocal reads, active_stat
                if time.monotonic() >= deadline:
                    self.fail("监视器未在目标退出后结束")
                if path == status:
                    reads += 1
                    if reads == 2:
                        # stat 和 status 各自是快照。用同一 PID 的真实退出前 stat 与退出后
                        # status 固定跨文件的可见顺序，避免测试依赖亚毫秒调度时机。
                        active_stat = original(stat)
                        unreaped_exit(child)
                        final_status = original(status)
                        self.assertNotIn("\nVmRSS:", final_status)
                        self.assertNotIn("\nVmHWM:", final_status)
                        self.assertEqual(original(stat).rsplit(")", 1)[1].split()[0], "Z")
                        return final_status
                if path == stat and active_stat is not None:
                    snapshot, active_stat = active_stat, None
                    return snapshot
                return original(path)

            def check_identity(pid, identity, freq, interval):
                nonlocal active_stat
                confirmations.append((pid, identity))
                # 新一周期的身份复核必须重新访问内核，不能沿用尚未消费的早期 stat 快照。
                active_stat = None
                return confirm(pid, identity, freq, interval)

            cpus = ",".join(map(str, sorted(os.sched_getaffinity(child.pid))))
            old_handlers = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
            try:
                with (patch.dict(namespace, read_text=read, confirm_incomplete=check_identity),
                      patch.dict(os.environ, CLIENT_CPUS=cpus, CPG_INTERFACE="lo"),
                      patch.object(sys, "argv", [str(SCRIPT), str(child.pid), str(output), "50"]),
                      redirect_stderr(io.StringIO())):
                    main()
            finally:
                for sig, previous in old_handlers.items():
                    signal.signal(sig, previous)
            self.assertEqual(confirmations, [(child.pid, start)])
            self.assertEqual(reads, 2)
            with output.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertGreater(int(rows[0]["rss_kib"]), 0)
            self.assertGreaterEqual(int(rows[0]["hwm_kib"]), int(rows[0]["rss_kib"]))

    def test_old_start_cannot_sample_another_live_process(self):
        program = runpy.run_path(str(SCRIPT))
        ticks = os.sysconf("SC_CLK_TCK")
        with live_client() as first:
            start, _, _ = program["proc_cpu"](first.pid, ticks)
            unreaped_exit(first)
        time.sleep(2 / ticks)
        with live_client() as successor:
            other, _, _ = program["proc_cpu"](successor.pid, ticks)
            self.assertNotEqual(other, start)
            with self.assertRaises(program["TargetEnded"]):
                program["process_sample"](successor.pid, start, ticks, os.sched_getaffinity(successor.pid), "lo")
            with self.assertRaises(program["TargetEnded"]):
                program["confirm_incomplete"](successor.pid, start, ticks, .05)
            self.assertIsNone(successor.poll())

    def test_exit_during_one_confirmation_interval(self):
        program = runpy.run_path(str(SCRIPT))
        confirm = program["confirm_incomplete"]
        proc_cpu = program["proc_cpu"]
        ticks = os.sysconf("SC_CLK_TCK")
        with live_client() as child, ThreadPoolExecutor(max_workers=1) as pool:
            start, _, _ = proc_cpu(child.pid, ticks)
            alive = threading.Event()

            def observe(pid, tick_rate):
                measured = proc_cpu(pid, tick_rate)
                alive.set()
                return measured

            def finish():
                self.assertTrue(alive.wait(3), "未在等待结束前确认进程身份")
                time.sleep(.01)
                unreaped_exit(child)

            done = pool.submit(finish)
            with patch.dict(confirm.__globals__, proc_cpu=observe), self.assertRaises(program["TargetEnded"]):
                confirm(child.pid, start, ticks, .5)
            done.result(timeout=5)


if __name__ == "__main__":
    unittest.main()
