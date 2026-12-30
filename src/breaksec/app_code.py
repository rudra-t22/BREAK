"""Which files are only tests, so that visitors never run them?

A file called `login.test.ts` or a folder called `tests` usually holds test code. But an app can
also run such a file: a framework serves it as a page, package.json starts it, or other code of the
app loads it. Then it is app code. When in doubt it is app code too: a finding too many is
better than a hidden mistake.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from posixpath import dirname, join, normpath

from breaksec.checks.auth._app_kind import packages_in
from breaksec.checks.auth._t01_code import imported_file
from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES, PAGE_SUFFIXES, is_test_code

# Every text in quotes can load a file: import "./tests", new Worker("./tests/a.js"), <script src>.
# The end is not used up, because it can also be the start of the next text.
_TEXT = re.compile(r"[\"'`]([^\"'`\n]{1,300})(?=[\"'`])|\bsrc=([^\s\"'`>]{1,300})")
# Without one of these words, a file can't name test code. This saves a lot of time.
_TEST_WORD = re.compile(r"tests?\b|__tests__|__mocks__|fixtures|seeds?\b|e2e|playwright|cypress"
                        r"|\.(?:spec|stories|cy)\b")  # fmt: skip
# Python: from school.tests import views, import school.tests, and texts such as "school.tests:app"
_PYTHON_IMPORT = re.compile(
    r"(?:^|[;:])[ \t]{0,40}from[ \t]{1,9}([\w.]{1,200})[ \t]{1,9}import\b[ \t]{0,9}"
    r"(?:\(([^()]{0,1000})|([\w, \t]{0,300}))"
    r"|(?:^|[;:])[ \t]{0,40}import[ \t]{1,9}([\w., \t]{1,300})"
    r"|[\"'](\w[\w.]{0,200})(?::\w{1,60})?[\"']",
    re.MULTILINE,
)
# Tools for developers, which may use test code: a config file, a script, prisma/seed.ts
_TOOL = re.compile(
    r"(?:^|/)(?:scripts|tools|\.storybook)/|\.(?:conf|config|setup|workspace)\.\w{1,9}$"
    r"|(?:^|/)(?:conftest|(?:seed|setup)[\w.-]{0,60})\.\w{1,9}$"
)

# Folders in which a framework serves every file, whatever its name is.
_SERVED = (
    ({"next", "gatsby", "astro", "nuxt", "vike"}, re.compile(r"^(.*/)?pages/")),
    ({"nuxt", "nitropack"}, re.compile(r"^(.*/)?server/(?:api|routes|middleware|plugins)/")),
    (
        {"@tanstack/react-start", "@tanstack/start", "@tanstack/react-router"}
        | {"@remix-run/react", "@react-router/dev", "@solidjs/start"},
        re.compile(r"^(.*/)?routes/"),
    ),
)
# Next.js and SvelteKit give these names a meaning: app/__tests__/page.tsx, +server.ts
_PAGE_NAME = re.compile(
    r"(?:^|/)app/(?:.*/)?(?:page|route|layout|template|default)\.\w{1,9}$|(?:^|/)\+[\w.@-]{1,60}$"
)

# Scripts in package.json that don't run the app itself
_TOOL_SCRIPT = re.compile(
    r"(?i)^(?!start|serve|dev)"
    r".*(?:test|spec|e2e|seed|cypress|playwright|lint|format|types?|storybook|coverage|db|reset)"
)
_TEST_RUNNER = re.compile(
    r"\s*+(?:(?:npx|bunx|pnpm|yarn|exec|dlx|cross-env|\w+=\S*)\s++)*+"
    r"(?:vitest|jest|mocha|playwright|cypress|ava|tap|eslint|prettier|tsc|node\s+--test|bun\s+test)\b"
)
_ENDINGS = ("", ".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts")
# Finding a file means trying many names. This limit only matters in hostile repos.
MAX_LOOKUPS = 5_000


def test_files(repo: Repo) -> frozenset[str]:
    """The files that hold test code and that the app itself doesn't use."""
    tests = {path for path in repo.files if is_test_code(path)}
    if not tests:
        return frozenset()
    started = _started(repo)
    used = {path for path in tests if path in started} | _served(repo, tests)
    tests -= used
    todo = [p for p in repo.files if p not in tests and (p in started or not _TOOL.search(p))]
    seen: set[tuple[str, str]] = set()
    for path in todo:  # the list grows: real code can import more real code
        text = repo.files[path]
        in_tests = is_test_code(path)
        if not in_tests and not _TEST_WORD.search(text):
            continue
        for name in _names(path, text):
            # Code outside a test folder can only reach it by its name.
            if not in_tests and not _names_a_test(name):
                continue
            if (dirname(path), name) in seen:
                continue
            seen.add((dirname(path), name))
            if len(seen) > MAX_LOOKUPS:
                return frozenset()  # rather too many findings than too few
            for file in _files(repo, path, name):
                if file in tests:
                    tests.remove(file)
                    todo.append(file)
    return frozenset(tests)


def _names_a_test(name: str) -> bool:
    name = name.lstrip("./@~#")
    return any(is_test_code(name + ending) for ending in ("", "/", ".ts"))


def _served(repo: Repo, tests: set[str]) -> set[str]:
    """The files that a framework serves because of their place."""
    manifests = [path for path in repo.files if PurePosixPath(path).name == "package.json"]
    packages = {name for path in manifests for name in packages_in(repo.files[path])}
    patterns = [
        pattern for names, pattern in _SERVED if not packages or not names.isdisjoint(packages)
    ]
    # Vercel serves each file in api/. With its own package.json it is a separate server.
    projects = {dirname(path) for path in manifests} | {""}
    apis = {join(folder, "api") for folder in projects} - projects
    served = set()
    for path in tests:
        if PurePosixPath(path).suffix.lower() not in CODE_SUFFIXES | PAGE_SUFFIXES:
            continue
        # e2e/pages/ is not the app's own folder
        places = [match[1] or "" for pattern in patterns if (match := pattern.match(path))]
        # Its few parent folders are looked up: an app can have thousands of api/ folders.
        in_api = not apis.isdisjoint(str(folder) for folder in PurePosixPath(path).parents)
        if in_api or _PAGE_NAME.search(path) or any(not is_test_code(p) for p in places):
            served.add(path)
    return served


def _started(repo: Repo) -> set[str]:
    """The files that a package.json names as the app: "main", "bin", "exports" and "scripts"."""
    found = set()
    for path, text in repo.files.items():
        if PurePosixPath(path).name != "package.json" or is_test_code(path):
            continue
        try:
            data = json.loads(text)
            names = [name for key in ("main", "module", "bin", "exports") for name in
                     _texts(data.get(key))]  # fmt: skip
        except (ValueError, RecursionError, AttributeError):
            continue
        scripts = data.get("scripts")
        for title, script in scripts.items() if isinstance(scripts, dict) else ():
            if isinstance(script, str) and not _TOOL_SCRIPT.match(title):
                for command in re.split(r"[;&|\n]+", script):
                    if not _TEST_RUNNER.match(command):
                        names += re.findall(r"[^\s\"'`=]{1,300}", command)
        for name in names:
            name = normpath(join(dirname(path), name))
            # dist/tests/server.js is made from tests/server.ts or src/tests/server.ts
            source = re.sub(r"(^|/)(?:dist|build|out)/", r"\1", name)
            bases = {name, source, re.sub(r"(^|/)(?:dist|build|out)/", r"\1src/", name)}
            bases |= {base.removesuffix(".js") for base in bases}
            found |= {base + ending for base in bases for ending in _ENDINGS} & repo.files.keys()
    return found


def _texts(value: object) -> list[str]:
    """Every text in this piece of JSON."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    return [text for part in value for text in _texts(part)] if isinstance(value, list) else []


def _names(path: str, text: str) -> Iterator[str]:
    """The files that this file can load, as paths: "./tests/a" or "school/tests"."""
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in CODE_SUFFIXES | PAGE_SUFFIXES:
        for match in _TEXT.finditer(text):
            name = match[1] or match[2]
            if (name[0] in ".@~#" or _names_a_test(name)) and not _in_comment(text, match.start()):
                yield name
    elif suffix == ".py":
        for match in _PYTHON_IMPORT.finditer(text):
            if match[1]:
                module = _python_path(match[1])
                yield module
                for name in re.findall(r"\w+", match[2] or match[3] or ""):
                    yield f"{module.rstrip('/')}/{name}"
            elif match[4]:
                yield from (_python_path(part.split()[0]) for part in match[4].split(",") if
                            part.strip())  # fmt: skip
            else:
                yield _python_path(match[5])


def _python_path(module: str) -> str:
    dots = len(module) - len(module.lstrip("."))  # one dot is this folder, two its parent
    return "../" * (dots - 1) + "./" * (dots > 0) + module.lstrip(".").replace(".", "/")


def _in_comment(text: str, position: int) -> bool:
    """Is this line a comment? Code after a comment, as in `/* a */ import "./b"`, is not."""
    line = text[max(position - 200, 0) : position].rpartition("\n")[2]
    line = line.rpartition("*/")[2].lstrip()
    return line.startswith(("//", "/*", "* "))


def _files(repo: Repo, path: str, name: str) -> list[str]:
    folder, parents = dirname(path), PurePosixPath(path).parents[:20]
    if path.endswith(".py"):
        bases = [normpath(join(folder, name))]
        if not name.startswith("."):  # from the project's folder, somewhere above this file
            bases = [(parent / name).as_posix() for parent in parents]
        return [base + ending for base in bases for ending in (".py", "/__init__.py")]
    name = re.split(r"(?<=.)[?#]", name)[0]  # "./tests/a.js?v=2"
    if code := imported_file(repo, path, name):
        return [code]
    bases = [normpath(join(folder, name))]
    if not name.startswith("."):  # "/tests/main.ts" in a page, or "tests/server.js"
        bases = [(parent / name.lstrip("/")).as_posix() for parent in parents]
    return [base + ending for base in bases for ending in _ENDINGS]
