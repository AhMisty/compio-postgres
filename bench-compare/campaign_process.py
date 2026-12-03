#!/usr/bin/env python3
"""隔离 Linux 正式单元的进程树，等待已派生任务全部退出后再交接工作盘租约。"""

import ctypes
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


class Stop:
    def __init__(self):
        self.signal = None
        self.previous = {}

    def catch(self, signum, frame):
        # Popen 返回并登记子进程之前只记录意图，消除未取得句柄就展开的竞态。
        if self.signal is None:
            self.signal = signum

    def __enter__(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            self.previous[sig] = signal.signal(sig, self.catch)
        return self

    def __exit__(self, *_):
        for sig, handler in self.previous.items():
            signal.signal(sig, handler)


def _children():
    pid = os.getpid()
    return [int(p) for p in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]


def _signal(pid, signum, group=False):
    try:
        if group:
            os.killpg(pid, signum)
        else:
            os.kill(pid, signum)
    except ProcessLookupError:
        pass


def _supervise(command, lock_fds, grace=30, deadline_ms=None):
    # 独立的单线程监督进程仅拥有本次命令的子孙。即使中间 Bash 先退出、
    # timeout 或诊断工具另建了进程组，遗留后代也会被此进程收养。
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    if prctl(36, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "无法设置 Linux 子进程回收器")
    _children()
    budget_end = None
    if deadline_ms is not None:
        remaining = (deadline_ms - time.time_ns() // 1_000_000) / 1000
        if remaining <= 0:
            return 1, "budget_expired"
        budget_end = time.monotonic() + remaining
    with Stop() as stop:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=sys.stderr,
            start_new_session=True,
            pass_fds=lock_fds,
        )
        deadline = None
        cause = "exited"
        forced = False
        gave_term = False
        try:
            while True:
                expired = budget_end is not None and (time.monotonic() >= budget_end or
                                                      time.time_ns() // 1_000_000 >= deadline_ms)
                if (stop.signal is not None or expired) and not gave_term:
                    cause = "budget_expired" if expired else signal.Signals(stop.signal).name
                    # 已回收的组长 PID 不再用于发信号；其子孙随后从直接子进程表回收。
                    if proc.returncode is None:
                        _signal(proc.pid, signal.SIGTERM, group=True)
                    for child in _children():
                        if proc.returncode is not None or child != proc.pid:
                            _signal(child, signal.SIGTERM)
                    gave_term = True
                    deadline = time.monotonic() + grace
                if proc.poll() is not None:
                    while True:
                        try:
                            waited, _ = os.waitpid(-1, os.WNOHANG)
                        except ChildProcessError:
                            waited = 0
                        if waited == 0:
                            break
                    if not _children():
                        break
                    if deadline is None:
                        deadline = time.monotonic() + grace
                if deadline is not None and time.monotonic() >= deadline:
                    # 只向本进程尚未回收的直接子进程发信号。杀死中间父进程后，
                    # 后代自动移交，再处理新一层；等待内核释放期间保持工作锁。
                    if not gave_term:
                        cause = "descendant_cleanup"
                        for child in _children():
                            _signal(child, signal.SIGTERM)
                        gave_term = True
                        deadline = time.monotonic() + min(3, grace)
                    else:
                        forced = True
                        for child in _children():
                            _signal(child, signal.SIGKILL)
                time.sleep(.1)
        finally:
            if proc.returncode is None:
                _signal(proc.pid, signal.SIGKILL, group=True)
                proc.wait()
            while children := _children():
                for child in children:
                    _signal(child, signal.SIGKILL)
                try:
                    os.waitpid(-1, 0)
                except ChildProcessError:
                    break
        code = proc.returncode
        if cause != "exited" and code == 0:
            code = 1
        return code, cause + ("_forced" if forced else "")


def run(command, env, lock_fds, on_start=None, receipt=None, deadline_ms=None):
    """监督命令自然收尾或转发停止请求；孤儿任务存活期间继续独占本次工作锁。"""
    if not sys.platform.startswith("linux"):
        raise OSError("正式执行需要 Linux")
    path, ticket = receipt if receipt else ("", "")
    argv = [sys.executable, "-B", str(Path(__file__).resolve()), ",".join(map(str, lock_fds)), str(path), ticket, str(deadline_ms or 0), *command]
    with Stop() as stop:
        worker = subprocess.Popen(argv, env=env, pass_fds=lock_fds, start_new_session=True,
                                  stdout=subprocess.PIPE, text=True, encoding="utf-8")
        sent = False
        try:
            if on_start:
                on_start(worker.pid)
            while worker.poll() is None:
                if stop.signal is not None and not sent:
                    _signal(worker.pid, stop.signal)
                    sent = True
                time.sleep(.1)
            result = worker.stdout.read()
        finally:
            if worker.poll() is None:
                _signal(worker.pid, signal.SIGTERM)
                worker.wait()
            worker.stdout.close()
        if result:
            record = json.loads(result)
            return record["code"], record["termination"]
        return worker.returncode or 1, "supervisor_ended_without_receipt"


if __name__ == "__main__":
    if not sys.argv[1:] or sys.argv[1] in ("-h", "--help"):
        print("用法：python3 campaign_process.py <保留FD列表> <回执路径> <票据> <预算到期毫秒或0> <命令...>")
        sys.exit(0)
    fds = tuple(int(fd) for fd in sys.argv[1].split(",") if fd)
    path, ticket = sys.argv[2:4]
    code, termination = _supervise(sys.argv[5:], fds, deadline_ms=int(sys.argv[4]) or None)
    result = {"code": code, "termination": termination}
    if path:
        # 调用它的控制器可能已经崩溃；由仍持有工作锁的监督进程记下真实清理结果。
        target = Path(path)
        state = result | {"ticket": ticket, "end_ms": time.time_ns() // 1_000_000}
        with tempfile.TemporaryDirectory(dir=target.parent) as temp:
            saved = Path(temp) / "exit.json"
            with saved.open("x", encoding="utf-8") as out:
                json.dump(state, out)
                out.flush()
                os.fsync(out.fileno())
            os.link(saved, target)
            fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    try:
        os.write(sys.stdout.fileno(), (json.dumps(result) + "\n").encode())
    except BrokenPipeError:
        pass
