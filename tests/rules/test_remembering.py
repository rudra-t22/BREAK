"""The checks ask the same questions thousands of times. Each answer is worked out once."""

import time
from collections import Counter
from pathlib import Path

from breaksec import app_code
from breaksec.checks.auth import _policies
from breaksec.checks.auth._app_kind import Kind, app_of
from breaksec.checks.auth._t01_code import imported_file, parse
from breaksec.models import Repo


def repo(files: dict[str, str]) -> Repo:
    return Repo(Path(), files, frozenset(), (), Counter(), frozenset(), ())


def test_the_sql_files_are_grouped_once(monkeypatch):
    real, asked = _policies._projects, []
    monkeypatch.setattr(_policies, "_projects", lambda paths: asked.append(1) or real(paths))
    app = repo({"supabase/migrations/1_a.sql": "create table public.a (id int);"})
    assert len({id(_policies.rules_for(app, folder)) for folder in ("", "web/", "web/", "")}) == 1
    assert len(asked) == 1


def test_a_changed_repo_gets_new_answers():
    old = repo({"web/package.json": '{"dependencies": {"vite": "7"}}', "web/a.ts": ""})
    assert app_of(old, "web/a.ts") == ("web/", Kind.BROWSER)
    assert imported_file(old, "web/a.ts", "./b") is None
    new = old.with_file("web/b.ts", "").with_file("web/package.json", "{}")
    assert app_of(new, "web/a.ts") == ("web/", Kind.OTHER)
    assert imported_file(new, "web/a.ts", "./b") == "web/b.ts"
    assert app_of(old, "web/a.ts") == ("web/", Kind.BROWSER)


def test_many_test_files_and_many_package_files():
    files = {f"p{i}/package.json": "{}" for i in range(8_000)}
    files |= {f"p{i}/src/a.test.ts": "" for i in range(8_000)}
    started = time.perf_counter()
    assert len(app_code.test_files(repo(files))) == 8_000
    assert time.perf_counter() - started < 5  # comparing each with each took 11 seconds


def test_a_file_in_an_api_folder_is_served():
    files = {"package.json": "{}", "api/x.test.ts": "", "web/package.json": "{}",
             "web/api/y.test.ts": "", "lib/api/z.test.ts": ""}  # fmt: skip
    assert app_code.test_files(repo(files)) == {"lib/api/z.test.ts"}


def test_a_large_app_is_read_once():
    texts = [f"const number{i} = {i}" for i in range(6_000)]
    first = [parse(text) for text in texts]
    assert all(parse(text) is source for text, source in zip(texts, first, strict=True))
