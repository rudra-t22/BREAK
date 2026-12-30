"""Remember answers about a repo, so that the checks don't work them out again and again."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps


def once_per_repo(function: Callable) -> Callable:
    """Remember the answers of function(repo, ...) for the repo that was asked about last.

    A repo's files never change: with_file() makes a new dict of them. So a repo with a fix
    that is being tried gets new answers.
    """
    last = [(None, {})]  # (the files of a repo, the answers about it)

    @wraps(function)
    def remembered(repo, *question):
        files, answers = last[0]
        if files is not repo.files:
            files, answers = last[0] = repo.files, {}
        if question not in answers:
            answers[question] = function(repo, *question)
        return answers[question]

    return remembered
