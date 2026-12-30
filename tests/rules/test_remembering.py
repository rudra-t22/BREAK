"""The checks ask the same questions thousands of times. Each answer is worked out once."""

from collections import Counter
from pathlib import Path

from breaksec.checks.auth import _policies
from breaksec.models import Repo


def repo(files: dict[str, str]) -> Repo:
    return Repo(Path(), files, frozenset(), (), Counter(), frozenset(), ())


def test_the_sql_files_are_grouped_once(monkeypatch):
    real, asked = _policies._projects, []
    monkeypatch.setattr(_policies, "_projects", lambda paths: asked.append(1) or real(paths))
    app = repo({"supabase/migrations/1_a.sql": "create table public.a (id int);"})
    assert len({id(_policies.rules_for(app, folder)) for folder in ("", "web/", "web/", "")}) == 1
    assert len(asked) == 1
