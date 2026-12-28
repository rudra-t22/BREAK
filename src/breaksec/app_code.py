"""Which files are only tests, so that visitors never run them?

A folder called `tests` or `seed` usually holds test code. But a school app can have real code in
`server/tests/`. The difference: real code is imported by other code of the app.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from posixpath import dirname, join, normpath

from breaksec.checks.auth._t01_code import imported_file
from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES, PAGE_SUFFIXES, is_test_code

# from "./tests", import("./tests") and require("./tests")
_IMPORT = re.compile(
    r"(?:\bfrom|\bimport|\brequire)\s{0,9}\(?\s{0,9}[\"']([^\"'\n]{1,300})[\"']"
)
# Python: from school.tests import views, import school.tests, and Django's include("school.tests")
_PYTHON_IMPORT = re.compile(
    r"^[ \t]{0,40}from[ \t]{1,9}([\w.]{1,200})[ \t]{1,9}import\b[ \t(]{0,9}([\w, \t]{0,300})"
    r"|^[ \t]{0,40}import[ \t]{1,9}([\w.]{1,200})|\binclude\(\s{0,9}[\"']([\w.]{1,200})[\"']",
    re.MULTILINE,
)
_COMMENT = ("//", "/*", "*", "#")
# Tools for developers, which may use test code: a config file, a script, prisma/seed.ts
_TOOL = re.compile(
    r"(?:^|/)(?:scripts|bin|tools|\.storybook)/|\.(?:config|setup)\.\w{1,9}$"
    r"|(?:^|/)(?:conftest|(?:seed|setup)[\w.-]{0,60})\.\w{1,9}$"
)
# Finding a file means trying many names. This limit only matters in hostile repos.
MAX_LOOKUPS = 20_000


def test_files(repo: Repo) -> frozenset[str]:
    """The files that hold test code and that the app itself doesn't use."""
    tests = {path for path in repo.files if is_test_code(path)}
    # login.test.ts and __mocks__/ always mean test code. Only a folder's name can mislead.
    unsure = {
        path
        for path in tests
        if not is_test_code(PurePosixPath(path).name) and not re.search(r"__\w+__/", path)
    }
    if not unsure:
        return frozenset(tests)
    todo = [path for path in repo.files if path not in tests and not _TOOL.search(path)]
    seen: set[tuple[str, str]] = set()
    for path in todo:  # the list grows: real code can import more real code
        for name in _imports(path, repo.files[path]):
            # Code outside a test folder can only reach it by its name.
            if not is_test_code(path) and not is_test_code(name.lstrip("./@~") + "/"):
                continue
            if (dirname(path), name) in seen:
                continue
            seen.add((dirname(path), name))
            if len(seen) > MAX_LOOKUPS:
                return frozenset(tests - unsure)  # rather too many findings than too few
            for file in _files(repo, path, name):
                if file in unsure:
                    unsure.remove(file)
                    tests.remove(file)
                    todo.append(file)
    return frozenset(tests)


def _imports(path: str, text: str) -> Iterator[str]:
    """What a file imports, as a path: "./tests/a" or "school/tests"."""
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in CODE_SUFFIXES | PAGE_SUFFIXES:
        for match in _IMPORT.finditer(text):
            before = text[max(match.start() - 200, 0) : match.start()].rpartition("\n")[2]
            if not before.lstrip().startswith(_COMMENT):
                yield match[1]
    elif suffix == ".py":
        for match in _PYTHON_IMPORT.finditer(text):
            module = match[1] or match[3] or match[4]
            dots = len(module) - len(module.lstrip("."))  # one dot is this folder, two its parent
            module = "../" * (dots - 1) + "./" * (dots > 0) + module.lstrip(".").replace(".", "/")
            yield module
            for name in re.findall(r"\w+", match[2] or ""):
                yield f"{module.rstrip('/')}/{name}"


def _files(repo: Repo, path: str, name: str) -> list[str]:
    folder = dirname(path)
    if not path.endswith(".py"):
        code = imported_file(repo, path, name)
        return [code] if code else [normpath(join(folder, name))]  # "./tests/Page.vue"
    bases = [normpath(join(folder, name))]
    if not name.startswith("."):  # from the project's folder, somewhere above this file
        bases = [(parent / name).as_posix() for parent in PurePosixPath(path).parents[:20]]
    return [base + ending for base in bases for ending in (".py", "/__init__.py")]
