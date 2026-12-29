"""Run the Python checks in a second process, so that a hostile file can't keep BREAK busy.

Semgrep has its own time limit. A slow regular expression in Python can't be interrupted,
except by ending the process that it runs in. So the checks run in a process of their own,
which sends its findings back one check at a time.
"""

from __future__ import annotations

import gc
import multiprocessing
import os
import time
from importlib import import_module
from multiprocessing.connection import Connection

from breaksec.models import Finding, Repo

CHECKS_TIMEOUT_SECONDS = 120  # for all checks together...
SECONDS_PER_MEGABYTE = 10  # ...and more for a large repo

# "spawn" starts a fresh Python on every system.
_PROCESSES = multiprocessing.get_context("spawn")


def run_checks(repo: Repo, names: list[str]) -> tuple[list[Finding], list[str]]:
    """The findings of these check modules, and a warning for each one that didn't finish."""
    if not names:
        return [], []
    findings: list[Finding] = []
    warnings: list[str] = []
    receiver, sender = _PROCESSES.Pipe(duplex=False)
    worker = _PROCESSES.Process(target=_work, args=(repo, names, sender), daemon=True)
    # The new Python must not load modules from the current folder: that can be the scanned
    # repo, with a planted multiprocessing.py. This is the same as starting it with -P.
    os.environ["PYTHONSAFEPATH"] = "1"
    worker.start()
    sender.close()  # the worker has its own copy; now we notice when it dies
    megabytes = sum(map(len, repo.files.values())) // 1_000_000
    limit = CHECKS_TIMEOUT_SECONDS + megabytes * SECONDS_PER_MEGABYTE
    deadline = time.monotonic() + limit
    problem = ""
    try:
        for name in names:
            short = name.rsplit(".", 1)[-1]
            if not problem:
                try:
                    if receiver.poll(max(deadline - time.monotonic(), 0)):
                        found, notes, error = receiver.recv()
                        findings += found
                        warnings += notes
                        if error:
                            warnings.append(f"NOT CHECKED: {short} crashed ({error})")
                        continue
                    problem = f"stopped after {limit} seconds"
                except (EOFError, OSError):
                    problem = "the checks ended too early"
            warnings.append(f"NOT CHECKED: {short}: {problem}")
    finally:
        worker.kill()
        worker.join()
        receiver.close()
    return findings, warnings


def _work(repo: Repo, names: list[str], sender: Connection) -> None:
    # Python's search for unused memory takes a third of the time here, and this process ends soon.
    gc.disable()
    for name in names:
        try:
            module = import_module(name)
            found = module.check(repo)
            # A check can also say which parts of the app it could not judge.
            notes = module.not_checked(repo) if hasattr(module, "not_checked") else []
            answer = (found, notes, "")
        except Exception as error:  # a hostile file must not be able to stop the scan
            answer = ([], [], type(error).__name__)  # not its text, which can quote the repo
        sender.send(answer)
