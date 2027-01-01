"""Dismissed while BREAK only asked ("please check"). If it is sure later, the finding comes back.

Example: an admin page calls a check in another file, and later that check is emptied. The page
itself has not changed, so its finding has the same ID.
"""

import json
from dataclasses import replace

import pytest

from breaksec import cli, local_state
from breaksec.models import Finding, Label, Repo, ScanResult

QUESTION = Finding(
    "breaksec.t01.admin-without-check", "a.js", 1, "m", "g", Label.MANUAL_CHECK, "CWE-1", "A1"
)
SURE = replace(QUESTION, label=Label.DETECT_ONLY)


@pytest.fixture
def app(tmp_path, monkeypatch, capsys):
    """A function: run a command, while the scan gives this finding. -> (exit code, output)"""
    root = tmp_path / "app"
    root.mkdir()
    monkeypatch.setattr(local_state, "folder", lambda: tmp_path / "private")
    monkeypatch.setattr(cli, "load_repo", lambda _: Repo(root, {"a.js": "page()\n"}))

    def run(finding, *command, reason="ok"):
        monkeypatch.setattr(cli, "scan", lambda *args: ScanResult([finding]))
        capsys.readouterr()
        more = ["--reason", reason] if command[0] == "dismiss" else []
        code = cli.main([*command, str(root), *more])
        return code, capsys.readouterr().out

    run.root = root
    return run


def shown(app, finding, *more):
    """(the IDs that the scan shows, how many are dismissed)"""
    data = json.loads(app(finding, "scan", "--format", "json", *more)[1])
    return [f["id"] for f in data["findings"]], data["dismissed"]


def test_a_dismissed_question_comes_back_when_it_is_sure(app):
    [code], _ = shown(app, QUESTION)
    assert app(QUESTION, "dismiss", code, reason="asks is_admin")[0] == 0
    assert shown(app, QUESTION) == ([], 1)
    assert shown(app, SURE) == ([code], 0)
    assert "asks is_admin" in app(SURE, "dismissed")[1]
    # Dismissed again, now that it is sure: then it stays hidden, whatever BREAK says later.
    assert app(SURE, "dismiss", code, reason="really fine")[0] == 0
    assert shown(app, SURE) == shown(app, QUESTION) == ([], 1)
    assert app(SURE, "restore", code)[0] == 0
    assert shown(app, QUESTION) == ([code], 0)


def test_the_same_with_changed(app):
    [code], _ = shown(app, QUESTION)
    app(QUESTION, "dismiss", code)
    assert shown(app, QUESTION, "--changed") == ([], 1)
    assert shown(app, SURE, "--changed") == ([code], 0)
    assert shown(app, SURE, "--changed") == ([], 0)  # now it was there in the last scan
    assert shown(app, QUESTION, "--changed") == ([], 1)


def test_a_question_that_was_never_dismissed_is_new_when_it_is_sure(app):
    [code], _ = shown(app, QUESTION)
    assert shown(app, QUESTION, "--changed") == ([], 0)
    assert shown(app, SURE, "--changed") == ([code], 0)
    assert shown(app, QUESTION, "--changed") == ([], 0)


def test_data_of_older_versions(app):
    """They saved only the reason, and only one ID per finding. Both keep working as before."""
    shown(app, QUESTION)
    state = local_state.load(app.root)
    [full] = cli.fingerprints(Repo(app.root, {"a.js": "page()\n"}), [QUESTION], state.key)
    state.records[full] = "fine"
    state.save(app.root)
    assert shown(app, QUESTION) == shown(app, SURE) == ([], 1)
    assert "fine" in app(QUESTION, "dismissed")[1]
    app(QUESTION, "restore", full[:8])
    state = local_state.load(app.root)
    local_state.save_scans(state, app.root, [local_state.SavedScan(1, frozenset([full]))])
    assert shown(app, QUESTION, "--changed") == ([], 0)


def test_a_dismissed_question_moves_with_the_project(app, tmp_path):
    [code], _ = shown(app, QUESTION)
    app(QUESTION, "dismiss", code)
    new = tmp_path / "new"
    new.mkdir()
    records = dict(local_state.load(app.root).records)
    assert cli.main(["move-project", str(app.root), str(new)]) == 0
    assert local_state.load(new).records == records and records


@pytest.mark.parametrize(
    "record",
    [
        {},
        {"question": 1},
        {"other": "x"},
        {"question": "x", "y": "z"},
        ["x"],
        {"question": "x" * 241},
    ],
)
def test_damaged_records_are_refused(app, record):
    state = local_state.load(app.root)
    state.records["a" * 64] = record
    state.save(app.root)
    with pytest.raises(ValueError):
        local_state.load(app.root)
