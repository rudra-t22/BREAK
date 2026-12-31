"""The child process: runs BREAK on one input and judges what happened.

It reads jobs from standard input and answers each one with a line of JSON.
"""

from __future__ import annotations

import faulthandler
import json
import os
import sys
import time
import traceback


def main() -> None:
    # Keep the real output for our answers. What BREAK prints must not mix with them.
    answers = os.fdopen(os.dup(1), "w", encoding="utf-8")
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, 1)
    import fz_oracles

    for line in sys.stdin:
        job = json.loads(line)
        with open(job["stacks"], "w", encoding="utf-8") as stacks:
            # If we are still busy just before the parent ends us, say where we are.
            faulthandler.dump_traceback_later(max(job["seconds"] - 1, 0.5), file=stacks)
            started = time.monotonic()
            try:
                answer = fz_oracles.run(job)
                answer["status"] = "ok"
            except Exception:  # noqa: BLE001 - a mistake in the fuzz test itself
                answer = {"status": "harness", "error": traceback.format_exc()[-1500:]}
            faulthandler.cancel_dump_traceback_later()
        answer["seconds"] = time.monotonic() - started
        answer["peak"] = fz_oracles.peak_memory()
        answers.write(json.dumps(answer) + "\n")
        answers.flush()


if __name__ == "__main__":
    sys.path.append(os.path.dirname(os.path.abspath(__file__)))
    main()
