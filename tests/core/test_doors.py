"""`breaksec doors`: who can open what, and which doors the owner should look at."""

import json

import pytest

from breaksec import cli, doors
from breaksec.doors import Does, Door, Opens
from breaksec.report import doors_as_text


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
