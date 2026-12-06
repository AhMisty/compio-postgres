"""在独立 Linux 会话中验证正常退出、发压停止和脱离原进程组的后代回收。"""

import os
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import campaign_process


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux subreaper 与真实会话")
class SupervisorTests(unittest.TestCase):
    def test_controller_loss_keeps_work_lease_and_records_the_real_exit(self):
        import ctypes
        import fcntl
        libc = ctypes.CDLL(None, use_errno=True)
        previous = ctypes.c_int()
        self.assertEqual(libc.prctl(37, ctypes.byref(previous), 0, 0, 0), 0)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)
        self.addCleanup(libc.prctl, 36, previous.value, 0, 0, 0)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workload = """
import pathlib,sys,time
r=pathlib.Path(sys.argv[1]);(r/'active').touch()
deadline=time.monotonic()+8
while not (r/'go').exists() and time.monotonic()<deadline: time.sleep(.01)
"""
            controller = """
import campaign_process as c,fcntl,os,pathlib,sys
r=pathlib.Path(sys.argv[1])
with (r/'lease').open('ab') as h:
    fcntl.flock(h,fcntl.LOCK_EX)
    c.run([sys.executable,'-B','-c',sys.argv[2],str(r)],os.environ.copy(),(h.fileno(),),
          lambda pid:(r/'supervisor').write_text(str(pid), encoding='utf-8'),(r/'exit.json','test-ticket'))
"""
            parent = subprocess.Popen([sys.executable, "-B", "-c", controller, str(root), workload],
                                      cwd=Path(__file__).parent)
            try:
                deadline = time.monotonic() + 5
                while not (root/"active").exists() and time.monotonic() < deadline:
                    self.assertIsNone(parent.poll())
                    time.sleep(.01)
                self.assertTrue((root/"active").exists())
                parent.kill()
                parent.wait(timeout=2)
                with (root/"lease").open("ab") as other:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    (root/"go").touch()
                    supervisor = int((root/"supervisor").read_text(encoding="utf-8"))
                    self.assertEqual(os.waitpid(supervisor,0)[0],supervisor)
                    fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
                saved = json.loads((root/"exit.json").read_text(encoding="utf-8"))
                self.assertEqual((saved["code"],saved["termination"],saved["ticket"]),(0,"exited","test-ticket"))
            finally:
                (root/"go").touch(exist_ok=True)
                if parent.poll() is None:
                    parent.terminate()
                    parent.wait(timeout=8)

    def test_budget_deadline_stops_measurement_and_recovers_descendants(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "child"
            code = ("import os,sys,time; from pathlib import Path; "
                    "p=Path(sys.argv[1]); t=p.with_suffix('.tmp'); t.write_text(str(os.getpid()), encoding='utf-8'); t.replace(p); time.sleep(30)")
            status, cause = campaign_process.run([sys.executable, "-B", "-c", code, str(marker)],
                                                  os.environ.copy(), (), deadline_ms=time.time_ns() // 10**6 + 1500)
            self.assertNotEqual(status, 0)
            self.assertEqual(cause, "budget_expired")
            self.assertFalse(Path("/proc", marker.read_text(encoding="utf-8")).exists())

    def test_preserves_normal_exit(self):
        with tempfile.TemporaryFile() as lease:
            code, outcome = campaign_process.run([sys.executable, "-B", "-c", "raise SystemExit(17)"],
                                                 os.environ.copy(), (lease.fileno(),))
        self.assertEqual((code, outcome), (17, "exited"))

    def test_root_finishes_first_with_detached_child(self):
        with tempfile.TemporaryDirectory() as temp:
            flag = Path(temp) / "child"
            inner = "import os,sys,signal,time; from pathlib import Path; signal.signal(signal.SIGTERM,signal.SIG_IGN); p=Path(sys.argv[1]); t=p.with_suffix('.tmp'); t.write_text(str(os.getpid()), encoding='utf-8'); t.replace(p); time.sleep(20)"
            command = [sys.executable, "-B", "-c",
                     "import subprocess,sys,time;from pathlib import Path;"
                     "subprocess.Popen([sys.executable,'-B','-c',sys.argv[1],sys.argv[2]],start_new_session=True);"
                     "exec('while not Path(sys.argv[2]).exists(): time.sleep(.01)')", inner, str(flag)]
            driver = "import campaign_process as c,sys,json;print(json.dumps(c._supervise(sys.argv[1:],(),grace=.15)))"
            result = subprocess.run([sys.executable, "-B", "-c", driver, *command], cwd=Path(__file__).parent,
                                  capture_output=True, text=True, encoding="utf-8", timeout=8, check=True)
            self.assertIn("descendant_cleanup_forced", result.stdout)
            self.assertFalse(Path("/proc", flag.read_text(encoding="utf-8")).exists())

    def test_sigterm_to_controller_delivers_stop_to_actual_command(self):
        with tempfile.TemporaryDirectory() as temp:
            mark = Path(temp) / "started"
            finished = Path(temp) / "stopped"
            workload = """import os,signal,sys,time
from pathlib import Path
def stop(*args):
    Path(sys.argv[2]).touch()
    sys.exit(9)
signal.signal(signal.SIGTERM,stop)
p=Path(sys.argv[1]); t=p.with_suffix('.tmp'); t.write_text(str(os.getpid()), encoding='utf-8'); t.replace(p)
while True: time.sleep(.1)
"""
            driver = "import campaign_process as c,os,sys,json;print(json.dumps(c.run(sys.argv[1:],os.environ.copy(),())))"
            proc = subprocess.Popen([sys.executable, "-B", "-c", driver, sys.executable, "-B", "-c", workload, str(mark), str(finished)],
                                  cwd=Path(__file__).parent, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, encoding="utf-8")
            try:
                deadline = time.monotonic() + 4
                while not mark.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(mark.exists())
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=8)
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertIn('[9, "SIGTERM"]', stdout)
                self.assertTrue(finished.exists())
                self.assertFalse(Path("/proc", mark.read_text(encoding="utf-8")).exists())
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=8)
                proc.stdout.close()
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
