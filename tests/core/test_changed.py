"""`breaksec scan --changed` shows what is new, and never hides that older problems remain."""

import json
from dataclasses import replace

import pytest

from breaksec import cli, local_state
from breaksec.models import Finding, Label, Repo, ScanResult

RULE = "breaksec.t09.math-random-code"


class App:
    """A repo whose scan finds every line that contains `bad`."""

    def __init__(self, root):
        self.root, self.warnings, self.name = root, [], "a.js"
        self.write("bad(1)")

    def write(self, *lines):
        self.lines = lines

    def repo(self, root):
        return Repo(root, {self.name: "\n".join(self.lines) + "\n"})

    def scan(self, repo, tell=None):
        found = [
            Finding(RULE, self.name, n, "Issue", "Advice", Label.DETECT_ONLY, "CWE-1", "A1")
            for n, line in enumerate(self.lines, 1)
            if "bad" in line
        ]
        return ScanResult(found, list(self.warnings))


@pytest.fixture
def app(tmp_path, monkeypatch):
    root = tmp_path / "app"
    root.mkdir()
    app = App(root)
    monkeypatch.setattr(local_state, "folder", lambda: tmp_path / "private")
    monkeypatch.setattr(cli, "load_repo", app.repo)
    monkeypatch.setattr(cli, "scan", app.scan)
    return app


@pytest.fixture
def run(app, capsys):
    def run(*args, command="scan", root=None):
        capsys.readouterr()  # drop what an earlier command printed
        code = cli.main([command, *args, str(root or app.root)])
        return code, capsys.readouterr().out

    return run


@pytest.fixture
def changed(run):
    def changed(**options):
        """(exit code, lines of the new findings, older, dismissed)"""
        code, out = run("--changed", "--format", "json", **options)
        data = json.loads(out)
        lines = [f["line"] for f in data["findings"]]
        return code, lines, data["older"], data["dismissed"]

    return changed


def test_only_new_problems_are_shown(app, run, changed):
    assert run()[0] == 1
    assert changed() == (0, [], 1, 0)
    app.write("// moved", "bad(1)", "bad(2)")
    assert changed() == (1, [3], 1, 0)
    assert changed() == (0, [], 2, 0)  # the last complete scan was the one above
    app.write("bad(changed)", "bad(2)")
    assert changed() == (1, [1], 1, 0)


def test_the_text_says_that_older_problems_remain(app, run):
    run()
    code, out = run("--changed")
    assert code == 0
    assert "Compared with the scan of 20" in out and "1 older problem(s) still there" in out
    assert "0 new finding(s)" in out and "a.js" not in out
    assert "older" not in run()[1]


def test_without_an_earlier_scan_everything_is_shown(app, run, changed):
    assert "No earlier scan" in run("--changed")[1]
    code, out = run("--changed", "--format", "json")
    assert json.loads(out)["compared_with"].startswith("20")
    assert "compared_with" not in json.loads(run("--format", "json")[1])


def test_a_clean_scan_is_also_one_to_compare_with(app, run, changed):
    app.write("fine")
    assert run()[0] == 0
    app.write("fine", "bad(1)")
    assert changed() == (1, [2], 0, 0)


def test_an_incomplete_scan_does_not_replace_a_good_one(app, run, changed):
    run()
    app.write("bad(1)", "bad(2)")
    app.warnings = ["b.js was not read"]
    assert changed() == (2, [2], 1, 0)
    run()
    app.warnings = []
    assert changed() == (1, [2], 1, 0)  # still compared with the complete scan
    app.warnings = ["b.js was not read"]
    assert changed() == (2, [], 2, 0)


def test_an_app_that_is_never_checked_completely(app, run, changed):
    """For example Python apps: compare with a scan that had the same unchecked parts."""
    app.warnings = ["ONLY PARTLY CHECKED: Python"]
    assert changed() == (2, [1], 0, 0)
    app.write("bad(1)", "bad(2)")
    code, out = run("--changed")
    assert code == 2 and "1 new finding(s)" in out and "1 older problem(s)" in out
    assert "a new problem there would not show up here" in out
    # Now more is checked than before. What was missed then may be old, so show everything.
    app.warnings = []
    assert changed() == (1, [1, 2], 0, 0)


def test_only_a_few_scans_are_kept_but_always_the_complete_one(app, run, changed):
    run()
    app.write("bad(1)", "bad(2)")
    for number in range(8):
        app.warnings = [f"{number} file(s) not read"]
        run()
    state = local_state.load(app.root)
    assert len(local_state.load_scans(state, app.root)) <= local_state.MAX_SCANS
    app.warnings = []
    assert changed() == (1, [2], 1, 0)


def test_dismissed_is_counted_apart_from_older(app, run, changed):
    app.write("bad(1)", "bad(2)")
    code = json.loads(run("--format", "json")[1])["findings"][0]["id"]
    cli.main(["dismiss", code, str(app.root)])
    run(command="prompt")
    assert changed() == (0, [], 1, 1)
    cli.main(["restore", code, str(app.root)])
    assert changed() == (0, [], 2, 0)


def test_only_dismissed_problems_left(app, run, changed):
    code = json.loads(run("--format", "json")[1])["findings"][0]["id"]
    cli.main(["dismiss", code, str(app.root)])
    assert changed() == (0, [], 0, 1)
    assert run()[0] == 1  # plain scan keeps its exit code


def test_prompt_and_fix_do_not_change_what_we_compare_with(app, run, changed, monkeypatch):
    run()
    app.write("bad(1)", "bad(2)")
    monkeypatch.setattr(cli, "propose", lambda *_: None)
    run(command="prompt")
    run("--plain", command="fix")
    assert changed() == (1, [2], 1, 0)


def test_one_more_identical_problem_is_never_hidden(app, run, changed):
    app.write("x", "bad(1)", "y")
    run()
    app.write("x", "bad(1)", "y", "bad(1)")
    code, lines, older, _ = changed()
    assert code == 1 and 4 in lines and len(lines) + older == 2


def saved_scan():
    (file,) = local_state.folder().glob("scan-*.dat")
    return file


@pytest.mark.parametrize("content", [b"", b"x", b"x" * (local_state.LIMIT + 1)])
def test_a_damaged_scan_shows_everything(app, run, changed, content):
    run()
    saved_scan().write_bytes(content)
    assert changed() == (1, [1], 0, 0)
    assert changed() == (0, [], 1, 0)  # and it is replaced by a good one


def test_the_scan_of_another_project_is_refused(app, run, changed, tmp_path):
    run()
    other = tmp_path / "other"
    other.mkdir()
    first = saved_scan()
    run(root=other)
    (second,) = set(local_state.folder().glob("scan-*.dat")) - {first}
    second.write_bytes(first.read_bytes())
    assert changed(root=other) == (1, [1], 0, 0)


def test_nothing_from_the_repo_is_saved(app, run):
    app.name = "a\n\x1b[2Jfake.js"
    app.write("bad('hiddenSecret123')")
    run()
    app.write("bad('hiddenSecret123')", "bad(2)")
    _, out = run("--changed")
    assert "\x1b" not in out and app.name not in out
    data = saved_scan().read_bytes()
    assert b"hiddenSecret123" not in data and b"fake" not in data
    assert not list(app.root.iterdir())


def test_a_failed_save_is_said_and_changes_no_exit_code(app, monkeypatch, capsys):
    def full(*_):
        raise OSError("disk full")

    monkeypatch.setattr(local_state, "save_scans", full)
    assert cli.main(["scan", str(app.root)]) == 1
    assert "Could not save this scan" in capsys.readouterr().err


def test_moving_a_project_takes_its_scan_along(app, run, changed, tmp_path):
    run()
    new = tmp_path / "new"
    new.mkdir()
    assert cli.main(["move-project", str(app.root), str(new)]) == 0
    assert changed(root=new) == (0, [], 1, 0)
    assert cli.main(["move-project", str(app.root), str(new)]) == 2


def test_a_problem_that_break_cannot_recognise_counts_as_new(app, run, changed, monkeypatch):
    lost = replace(app.scan(None).findings[0], path="gone.js")
    monkeypatch.setattr(cli, "scan", lambda *_: ScanResult([lost]))
    run()
    assert changed() == (1, [1], 0, 0)
