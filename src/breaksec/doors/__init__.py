"""`breaksec doors`: every way into the app, and who can open it.

`scan` looks for known mistakes, and only knows the usual words for a staff page. The owner knows
which page is meant for whom, whatever its name is. So this shows them all doors.

Each module in this package has a check(repo) that returns doors. They run in a process with a time
limit, like the other checks (check_runner.py).
"""

from __future__ import annotations

import pkgutil

from breaksec.check_runner import run_checks
from breaksec.coverage import not_covered
from breaksec.doors._door import Does, Door, Opens, Reason, Why
from breaksec.models import Repo

__all__ = ["Does", "Door", "Opens", "Reason", "Why", "find_doors"]

_ORDER = {who: number for number, who in enumerate(Opens)}


def find_doors(repo: Repo) -> tuple[list[Door], list[str]]:
    """All doors, those to look at first, and warnings about what could not be read."""
    names = [m.name for m in pkgutil.iter_modules(__path__, f"{__name__}.")]
    names = [name for name in names if not name.rpartition(".")[2].startswith("_")]
    names.append("breaksec.checks.python.unreadable")  # finds no doors, but names such files
    found, problems = run_checks(repo, names)
    # Only doors that are the same in every way count once. Two with one address on one line can
    # differ in who gets through, and then the open one must stay.
    doors = sorted(
        dict.fromkeys(found), key=lambda d: (_ORDER[d.opens], not d.look, d.name, d.path, d.line)
    )
    if not doors:  # an empty list must not look like "nothing is open"
        problems.append("BREAK found no doors. It may not know how this app is built")
    return doors, [*not_covered(repo), *repo.warnings, *problems]
