"""Small faults that we put into BREAK on purpose, to see that each rule can fail."""

from __future__ import annotations

import os
import socket
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from fz_job import SECRET, Job

from breaksec import engine, prompt, report
from breaksec.models import Fix, ScanResult


def apply(name: str | None, job: Job):
    """Put the fault in. Gives a function that takes it out again."""
    changes: list[tuple[object, str, object]] = []

    def change(owner: object, attribute: str, value: object) -> None:
        changes.append((owner, attribute, getattr(owner, attribute)))
        setattr(owner, attribute, value)

    def undo() -> None:
        for owner, attribute, value in reversed(changes):
            setattr(owner, attribute, value)

    real_scan, real_json, real_fix = engine.scan, report.as_json, engine.propose
    if name == "crash":
        change(engine, "scan", lambda repo, tell=None: {}["planted"])
    elif name == "hang":
        change(engine, "scan", lambda repo, tell=None: time.sleep(1000))
    elif name == "memory":
        change(engine, "scan", lambda repo, tell=None: (bytearray(700_000_000), real_scan(repo))[1])
    elif name == "slow":

        def slow(repo, tell=None):
            until = time.process_time() + 0.2 * (sum(map(len, repo.files.values())) / 90_000) ** 5
            while time.process_time() < until:
                pass
            return real_scan(repo)

        change(engine, "scan", slow)
    elif name == "died":
        change(engine, "scan", lambda repo, tell=None: os._exit(3))
    elif name == "silence":
        change(engine, "scan", lambda repo, tell=None: ScanResult([], []))
    elif name == "output":
        change(report, "as_json", lambda result: real_json(result) + "\x1b[31m")
    elif name == "secret":
        change(prompt, "as_prompt", lambda findings: SECRET)
    elif name == "determinism":
        change(
            engine,
            "scan",
            lambda repo, tell=None: ScanResult([], [str(time.perf_counter_ns())]),
        )
    elif name == "network":
        change(engine, "scan", lambda repo, tell=None: socket.getaddrinfo("example.com", 80))
    elif name == "outside":
        target = Path(tempfile.gettempdir()).anchor + "fz-planted.txt"
        change(engine, "scan", lambda repo, tell=None: Path(target).write_text("x"))
    elif name == "hides":
        from breaksec import cli

        real_visible, calls = cli.visible, []

        def hides(repo, result, state):
            calls.append(1)
            shown = real_visible(repo, result, state)
            # Not in the two scans that set up the saved data, then in every later one.
            return shown if len(calls) <= 2 else replace(shown, findings=[])

        change(cli, "visible", hides)
    elif name == "scan-raises":

        def broken(*args, **kwargs):
            raise RuntimeError("planted")

        change(engine, "scan", broken)
        change(engine, "run_semgrep", broken)
    elif name == "finds-nothing":
        change(engine, "run_semgrep", lambda repo, tell=None, tests=None: ScanResult([], []))
        change(engine, "_one_per_mistake", lambda findings: [])
    elif name == "missed":
        change(engine, "_one_per_mistake", lambda findings: [])
    elif name in {"fix-syntax", "fix-nothing", "fix-crlf", "fix-finding"}:

        def propose(repo, finding):
            fix = real_fix(repo, finding)
            if fix is None:
                return None
            old = repo.files[fix.path]
            new = {
                "fix-syntax": fix.new_text + "\n)))(((",
                "fix-nothing": old + "\n// changed\n",
                "fix-crlf": fix.new_text.replace("\n", "\r\n"),
                "fix-finding": fix.new_text + "\nel.innerHTML = user.name;\n",
            }[name]
            return Fix(fix.path, new, fix.summary)

        change(engine, "propose", propose)
    return undo
