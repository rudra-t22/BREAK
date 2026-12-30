"""Doors of Python apps: Flask, FastAPI, Django and Streamlit."""

from __future__ import annotations

from breaksec.doors._door import Door
from breaksec.doors._python_app import PythonApp
from breaksec.doors._python_checks import Checks
from breaksec.doors._python_django import Django
from breaksec.doors._python_reader import Reader
from breaksec.doors._python_routes import Routes
from breaksec.doors._python_streamlit import Streamlit
from breaksec.models import Repo

_last: dict[str, object] = {}  # check() and not_checked() are asked about the same repo


def _read(repo: Repo) -> tuple[list[Door], list[str]]:
    if _last.get("repo") is not repo:
        app = PythonApp(repo)
        if not app.trees:
            return [], []
        reader = Reader(app)
        checks = Checks(reader)
        doors = [
            *Routes(reader, checks).doors(),
            *Django(reader, checks).doors(),
            *Streamlit(reader).doors(),
        ]
        notes = list(dict.fromkeys(reader.notes))
        _last.update(repo=repo, doors=list(dict.fromkeys(doors)), notes=notes)
    return _last["doors"], _last["notes"]


def check(repo: Repo) -> list[Door]:
    return _read(repo)[0]


def not_checked(repo: Repo) -> list[str]:
    return _read(repo)[1]
