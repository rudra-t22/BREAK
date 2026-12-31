"""Run one job in a child and give every failure, also those that only the parent can see."""

from __future__ import annotations

import re

from fz_limits import Worker

MEMORY_BOUND = 500_000_000  # bytes, for inputs of up to about 200 kB
GROWTH_SECONDS, GROWTH_RATIO = 1.0, 3.0  # twice the input may not need more than 3 times as long
# Seconds that one job of each kind may take. See docs/FUZZING.md for the measurements.
LIMITS = {"scan": 45, "cli": 30, "growth": 40, "real": 120, "fix": 600, "disguise": 600}


def judge(worker: Worker, job: dict) -> tuple[list[dict], dict]:
    answer = worker.ask(job, job.get("limit", LIMITS[job["kind"]]))
    if answer["status"] == "hang":
        # Only a hang that comes again counts. Windows' virus scanner can hold a new file.
        answer = worker.ask(job, job.get("limit", LIMITS[job["kind"]]))
    status = answer["status"]
    if status == "harness":
        raise RuntimeError("a mistake in the fuzz test itself:\n" + answer["error"])
    if status == "hang":
        cause = f"no answer in time, busy in {_frame(answer['stack'])}"
        return [{"oracle": "hang", "cause": cause, "detail": answer["stack"][-600:]}], answer
    if status == "died":
        oracle = "memory" if "MemoryError" in answer["stderr"] else "crash"
        cause = f"the process ended with code {answer['code']}"
        return [{"oracle": oracle, "cause": cause, "detail": answer["stderr"][-600:]}], answer
    failures = answer["failures"]
    # The peak counts everything since the process started, so measure again in a fresh one.
    if answer["peak"] > MEMORY_BOUND and job["kind"] in {"scan", "cli", "growth"}:
        worker.stop()
        again = worker.ask(job, job.get("limit", LIMITS[job["kind"]]))
        if again["status"] != "ok" or again["peak"] > MEMORY_BOUND:
            peak = again.get("peak", answer["peak"]) // 1_000_000
            failures.append(
                {"oracle": "memory", "cause": "more than 500 MB", "detail": f"{peak} MB"}
            )
        worker.stop()
    if job["kind"] == "growth" and answer.get("times"):
        first, second = answer["times"]
        if _grows(first, second):
            # Near a limit, other programs' load can decide it: measure again, take the faster.
            again = worker.ask(job, job.get("limit", LIMITS["growth"]))
            if again.get("times"):
                first, second = map(min, answer["times"], again["times"])
        if _grows(first, second):
            cause = f"twice the input takes much more than twice as long: {job['path']}"
            detail = f"unit {job['unit']!r}: {first:.2f} s, then {second:.2f} s"
            failures.append({"oracle": "growth", "cause": cause, "detail": detail})
    return failures, answer


def _grows(first: float, second: float) -> bool:
    return second > GROWTH_SECONDS and second > GROWTH_RATIO * max(first, 0.1)


def _frame(stack: str) -> str:
    for path, function in re.findall(r'File "([^"]+)", line \d+ in (\S+)', stack):
        path = path.replace("\\", "/")
        if "/breaksec/" in path and function not in {"results", "_start_checks"}:
            return f"{path.split('/breaksec/')[-1]}:{function}"
    return "unknown code"
