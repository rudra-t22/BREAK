"""A Next.js app in a sub-folder whose `next` stands only in the root package.json."""

import json
from pathlib import Path

from breaksec.doors import javascript
from breaksec.models import Repo

PAGE = "export default function Page() { return null }\n"


def names(sub, root=("next",)):
    files = {
        "package.json": json.dumps({"dependencies": {name: "1" for name in root}}),
        "apps/web/package.json": json.dumps({"dependencies": {name: "1" for name in sub}}),
        "apps/web/app/reports/page.tsx": PAGE,
    }
    return [door.name for door in javascript.check(Repo(Path(), files))]


def test_a_react_app_below_one_that_names_next():
    assert names(["react", "react-dom"]) != []


def test_an_app_without_react_is_not_a_next_app():
    assert names(["express"]) == []


def test_react_alone_is_not_a_next_app():
    assert names(["react"], root=()) == []
