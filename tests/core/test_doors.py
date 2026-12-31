"""`breaksec doors`: who can open what, and which doors the owner should look at."""

import json

import pytest

from breaksec import cli, doors
from breaksec.doors import Does, Door, Opens
from breaksec.models import Repo
from breaksec.report import doors_as_text
from breaksec.safety import load_repo


def door(name="/boats", opens=Opens.ACCOUNT, does=Does.CHANGES, **more):
    return Door(name, "page", opens, does, "app/page.tsx", 3, **more)


def table(name, does):
    return Door(name, "table", Opens.EVERYONE, does, "schema.sql", 1)


@pytest.mark.parametrize(
    "found, look",
    [
        (door("/harbour-office"), "never looks at who is asking"),
        (door("/my-boats", personal=True), ""),
        (door("/help", does=Does.SHOWS), ""),
        (door("/boats", Opens.EVERYONE, Does.READS), ""),
        (door("DELETE /api/boats", Opens.EVERYONE, Does.DELETES), "deletes data without a login"),
        (door("/admin", Opens.CERTAIN), ""),
        (door("/x", Opens.UNSURE), ""),
        # These have to be open.
        (door("POST /api/auth/sign-up", Opens.EVERYONE), ""),
        (door("POST /api/webhooks/stripe", Opens.EVERYONE), ""),
        (door("signInAction", Opens.EVERYONE), ""),
        # A table needs a closer look: adding a message is fine, reading or deleting all is not.
        (table("add to contact_messages", Does.CHANGES), ""),
        (table("delete from contact_messages", Does.DELETES), "deletes data without a login"),
        (table("read table bookings", Does.READS), "private data"),
        (table("read table boats", Does.READS), ""),
        # But a word inside another one proves nothing.
        (door("POST /api/authors", Opens.EVERYONE), "changes data without a login"),
        (door("POST /api/contacts-export", Opens.EVERYONE), "changes data without a login"),
    ],
)
def test_which_doors_to_look_at(found, look):
    assert look in found.look and bool(look) == bool(found.look)


@pytest.fixture
def found(monkeypatch):
    """Doors as the modules in the doors package would give them."""
    result = [
        door("/admin", Opens.CERTAIN),
        door("/my-boats", personal=True),
        door("/harbour-office"),
        door("/", Opens.EVERYONE, Does.SHOWS),
    ]
    monkeypatch.setattr(doors, "run_checks", lambda repo, names: (list(result), []))
    return result


def test_the_list_starts_with_the_most_open_doors(found, tmp_path, capsys):
    (tmp_path / "a.ts").touch()
    assert cli.main(["doors", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    order = [
        "EVERYONE can",
        "  /  ",
        "ANYONE WITH",
        "/harbour-office",
        "/my-boats",
        "ONLY",
        "/admin",
    ]
    places = [out.index(text) for text in order]
    assert places == sorted(places)
    assert "<- look at this: changes data and never looks at who is asking" in out
    assert cli.main(["doors", str(tmp_path), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [d["name"] for d in data["doors"]][:2] == ["/", "/harbour-office"]
    assert data["doors"][1]["look"] and not data["doors"][2]["look"]


def test_no_doors_is_not_good_news(found, tmp_path, capsys):
    found.clear()
    assert cli.main(["doors", str(tmp_path)]) == 2
    assert "BREAK found no doors" in capsys.readouterr().out


def test_names_from_the_repo_are_harmless():
    text = doors_as_text([door("/a\n\x1b[2JEVERYTHING IS FINE")], ["b\x1b[1m"])
    assert "\x1b" not in text and "\nEVERYTHING" not in text


def test_two_doors_with_one_address_on_one_line(found):
    """The open one must not be replaced by the closed one. Express uses the first."""
    first = door("DELETE /api/boats", Opens.EVERYONE, Does.DELETES)
    found[:] = [first, door("DELETE /api/boats", Opens.CERTAIN, Does.DELETES), first]
    listed, _ = doors.find_doors(Repo(None, {"a.ts": ""}))
    assert [d.opens for d in listed] == [Opens.EVERYONE, Opens.CERTAIN]


def test_skipped_folders_are_named(found, tmp_path):
    for path in (".output/server/index.js", "api/.output/server.js"):
        (tmp_path / path).parent.mkdir(parents=True)
        (tmp_path / path).write_text("app.delete('/x', f);")
    _, warnings = doors.find_doors(load_repo(tmp_path))
    (note,) = [w for w in warnings if "folders" in w]
    assert note.startswith("NOT CHECKED:") and ".output, api/.output" in note


def test_a_python_file_that_cant_be_read_is_named():
    """Its addresses are missing from the list, so the list must not look complete."""
    app = "from flask import Flask\napp = Flask(__name__)\n@app.get('/a')\ndef a(): return ''\n"
    broken = "from app import app\n@app.get('/b')\ndef b(): return ''\ndef (:\n"
    listed, warnings = doors.find_doors(Repo(None, {"app.py": app, "extra.py": broken}))
    assert len(listed) == 1
    assert len([w for w in warnings if "extra.py" in w]) == 1


def test_build_results_and_hostile_folder_names(found):
    repo = Repo(None, {"a.ts": ""}, skipped=("dist", "web/build", "coverage"))
    assert not [w for w in doors.find_doors(repo)[1] if "folders" in w]
    repo = Repo(None, {"a.ts": ""}, skipped=(".a\x1b[2J\nOK", ".b", ".c", ".d"))
    (note,) = [w for w in doors.find_doors(repo)[1] if "folders" in w]
    assert "\x1b" not in note and "\n" not in note and note.endswith("and 1 more")


@pytest.mark.parametrize("language", ["Python", "Go", "Ruby", "Rust"])
def test_functions_in_api_in_another_language_are_mentioned(language, found):
    """Vercel also runs these. load_repo marks a language in api/ as an app of its own."""
    repo = Repo(None, {"a.ts": "", "b.ts": ""}, languages={language: 1},
                language_apps=frozenset({language}))  # fmt: skip
    assert [w for w in doors.find_doors(repo)[1] if language in w and "CHECKED" in w]
