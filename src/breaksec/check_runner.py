"""Run the Python checks in processes of their own, so that a hostile file can't keep BREAK busy.

Semgrep has its own time limit. A slow regular expression in Python can't be interrupted,
except by ending the process that it runs in. So the checks run in other processes: one for a
small repo, a few for a large one. BREAK gives each process the name of one check at a time and
gets its findings back.

A hostile file can also make a check use gigabytes. So each process has a limit on its memory
(see processes.limit_memory, also for what macOS can't do).

Ctrl+C reaches every process in the terminal. The check processes ignore it, so that only BREAK
answers, and BREAK ends them.
"""

from __future__ import annotations

import gc
import multiprocessing
import os
import signal
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from importlib import import_module
from multiprocessing.connection import Connection, wait

from breaksec.models import Finding, Repo
from breaksec.processes import computer_memory, end_children_with_us, end_with_us, limit_memory

CHECKS_TIMEOUT_SECONDS = 120  # for all checks together...
SECONDS_PER_MEGABYTE = 10  # ...and more for a large repo
BYTES_PER_PROCESS = 500_000  # a start takes about half a second, so a small repo gets only one
MAX_PROCESSES = 4
# What one process may use at least. The Python checks need about 80 times the size of the
# Python code, so this is enough for an app with 30 MB of it (some 700,000 lines).
PROCESS_BYTES = 3_000_000_000

# "spawn" starts a fresh Python on every system.
_PROCESSES = multiprocessing.get_context("spawn")


def run_checks(repo: Repo, names: list[str]) -> tuple[list[Finding], list[str]]:
    """The findings of these check modules, and a warning for each one that didn't finish."""
    if not names:
        return [], []
    size = sum(map(len, repo.files.values()))
    limit = CHECKS_TIMEOUT_SECONDS + size // 1_000_000 * SECONDS_PER_MEGABYTE
    gigabytes = computer_memory()
    count = min(1 + size // BYTES_PER_PROCESS, MAX_PROCESSES, max((os.cpu_count() or 1) // 2, 1))
    count = min(count, max(gigabytes // 4, 1))  # a computer with little memory gets fewer
    # All processes together may use half of the computer's memory, or more if that is little.
    memory = max(PROCESS_BYTES, gigabytes * 1_000_000_000 // 2 // count)
    # The new Python must not load modules from the current folder: that can be the scanned
    # repo, with a planted multiprocessing.py. This is the same as starting it with -P.
    os.environ["PYTHONSAFEPATH"] = "1"
    todo = deque(names)
    answers: dict[str, tuple[list[Finding], list[str]]] = {}
    busy: dict[Connection, str] = {}  # our end of each process's pipe, and what it works on
    workers = []
    watches: dict[Connection, Callable[[], None]] = {}
    problem = "the checks ended too early"

    def start_process() -> None:
        ours, theirs = _PROCESSES.Pipe()
        worker = _PROCESSES.Process(target=_work, args=(theirs, memory), daemon=True)
        with _without_ctrl_c():
            worker.start()
        workers.append(worker)
        watches[ours] = end_with_us(worker.pid)
        theirs.close()  # the process has its own copy; now we notice when it dies
        # Not an argument of the process: if BREAK stops while it sends, _work just ends, where
        # Python's own start of a process would print a traceback.
        with suppress(OSError):  # it has died; we notice when we read its answer
            ours.send(repo)
        busy[ours] = _give(ours, todo)

    end_children_with_us()  # they must not stay behind if BREAK is killed
    try:
        for _ in range(min(count, len(names))):
            start_process()
        deadline = time.monotonic() + limit
        while busy:
            ready = wait(list(busy), max(deadline - time.monotonic(), 0))
            if not ready:
                problem = f"stopped after {limit} seconds"
                break
            for ours in ready:
                name = busy.pop(ours)
                try:
                    found, notes, error = ours.recv()
                except (EOFError, OSError):  # it died: only this check is lost
                    # Starting a process frees the numbers of the dead ones, so before that:
                    watches.pop(ours)()
                    # After Ctrl+C, Python ends the processes while this thread still runs.
                    if todo and threading.main_thread().is_alive():
                        start_process()
                    continue
                if error:
                    notes = [f"NOT CHECKED: {_short(name)} crashed ({error})"]
                answers[name] = (found, notes)
                if todo and error == "MemoryError":
                    watches.pop(ours)()  # that one ends itself: see _work
                    start_process()
                elif todo:
                    busy[ours] = _give(ours, todo)
    finally:
        for call_off in watches.values():  # before the join, after which a number can be used again
            call_off()
        for worker in workers:
            worker.kill()
            worker.join()
    findings: list[Finding] = []
    warnings: list[str] = []
    for name in names:  # always in the same order, whichever was ready first
        found, notes = answers.get(name, ([], [f"NOT CHECKED: {_short(name)}: {problem}"]))
        findings += found
        warnings += notes
    return findings, warnings


@contextmanager
def _without_ctrl_c() -> Iterator[None]:
    """macOS and Linux: a process that starts in here never gets Ctrl+C, not even while its Python
    starts, because it takes over which signals this thread blocks. Ctrl+C for BREAK itself waits
    until the end. Windows has no such thing: there, see _work."""
    if sys.platform == "win32":
        yield
        return
    before = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def _give(connection: Connection, todo: deque[str]) -> str:
    name = todo.popleft()
    try:
        connection.send(name)
    except OSError:
        pass  # it has died; we notice when we read its answer
    return name


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _work(connection: Connection, memory: int) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C is for BREAK, which then ends us
    try:
        repo: Repo = connection.recv()
    except (EOFError, OSError):
        return
    limit_memory(memory)
    # Python's search for unused memory takes a third of the time here, and this process ends soon.
    gc.disable()
    while True:
        try:
            name = connection.recv()
        except (EOFError, OSError):
            return
        try:
            module = import_module(name)
            found = module.check(repo)
            # A check can also say which parts of the app it could not judge.
            notes = module.not_checked(repo) if hasattr(module, "not_checked") else []
            answer = (found, notes, "")
        except Exception as error:  # a hostile file must not be able to stop the scan
            answer = ([], [], type(error).__name__)  # not its text, which can quote the repo
        try:
            connection.send(answer)
        except OSError:
            return  # BREAK is gone, so there is nobody to tell, and nothing to print
        if answer[2] == "MemoryError":
            return  # what is remembered may fill the memory, and then every check would fail
