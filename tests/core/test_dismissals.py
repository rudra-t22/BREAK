"""Local dismissals must fail open and must never touch the scanned repo."""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from breaksec import cli, local_state
from breaksec.dismissals import fingerprints, read_state, short_ids, visible
from breaksec.models import Finding, Label, Repo, ScanResult

RULE = "breaksec.t09.math-random-code"


def finding(line=1, **changes):
    f = Finding(RULE, "a.js", line, "Issue", "Advice", Label.DETECT_ONLY, "CWE-1", "A1")
    return replace(f, **changes)


@pytest.fixture
def app(tmp_path, monkeypatch):
    root = tmp_path / "app"
    root.mkdir()
    monkeypatch.setattr(local_state, "folder", lambda: tmp_path / "private")
    repo = Repo(root, {"a.js": "hiddenSecret123\n"})
    monkeypatch.setattr(cli, "load_repo", lambda _: repo)
    monkeypatch.setattr(cli, "scan", lambda *args: ScanResult([finding()]))
    return repo


def test_dismiss_list_prompt_restore_and_move(app, capsys, monkeypatch):
    root = str(app.root)
    assert cli.main(["scan", root, "--format", "json"]) == 1
    first = json.loads(capsys.readouterr().out)
    assert first["dismissed"] == 0
    code = first["findings"][0]["id"]
    assert len(code) == 8
    assert cli.main(["scan", root, "--plain"]) == 1
    assert f"[{code}]" in capsys.readouterr().out
    assert cli.main(["dismiss", code, root, "--reason", "Checked\n\x1b[2J"]) == 0
    assert cli.main(["dismissed", root]) == 0
    listing = capsys.readouterr().out
    assert code in listing and "Checked" in listing and "\x1b" not in listing
    assert cli.main(["scan", root, "--format", "json"]) == 1  # plain scan exit unchanged
    after = json.loads(capsys.readouterr().out)
    assert after["findings"] == [] and after["dismissed"] == 1
    assert cli.main(["prompt", root]) == 1  # as scan: dismissed problems are still problems
    prompt = capsys.readouterr()
    assert "1 dismissed" in prompt.err
    assert "a.js" not in prompt.out and "Checked" not in prompt.out
    monkeypatch.setattr(cli, "propose", lambda *_: pytest.fail("dismissed fix offered"))
    assert cli.main(["fix", root, "--plain"]) == 1
    assert "1 dismissed" in capsys.readouterr().out
    assert not list(app.root.iterdir())
    saved = (local_state.folder() / "dismissals.dat").read_bytes()
    assert b"hiddenSecret123" not in saved and b"a.js" not in saved
    target = app.root.with_name("new")
    target.mkdir()
    assert not local_state.load(target).records
    assert cli.main(["move-project", root, str(target)]) == 0
    assert not local_state.load(app.root).records
    assert cli.main(["restore", code, str(target)]) == 0
    assert not local_state.load(target).records


def test_line_and_span_edits(app):
    state = local_state.load(app.root)
    for f in (finding(), finding(start=0, end=15)):
        identity = fingerprints(app, [f], state.key)[0]
        assert identity
        state.records[identity] = ""
        moved = app.with_file("a.js", "// hi\n" + app.files["a.js"])
        later = replace(f, line=2, start=6, end=21) if f.end else replace(f, line=2)
        assert visible(moved, ScanResult([later]), state).dismissed == 1
        changed = app.with_file("a.js", "hiddenSecret124\n")
        assert visible(changed, ScanResult([f]), state).dismissed == 0


def test_whole_file_and_unreadable(app):
    f = finding(rule_id="breaksec.t13.env-file-tracked")
    state = local_state.load(app.root)
    state.records[fingerprints(app, [f], state.key)[0]] = ""
    assert visible(app, ScanResult([f]), state).dismissed == 1
    changed = app.with_file("a.js", app.files["a.js"] + "new\n")
    assert visible(changed, ScanResult([f]), state).dismissed == 0
    assert visible(replace(app, files={}), ScanResult([f]), state).dismissed == 0


def test_duplicates_do_not_inherit_each_others_dismissals(app):
    state = local_state.load(app.root)
    repo = app.with_file("a.js", "first\nbad()\nsecond\nbad()\n")
    result = ScanResult([finding(2), finding(4)])
    ids = fingerprints(repo, result.findings, state.key)
    assert ids[0] != ids[1]
    state.records[ids[0]] = ""
    assert [f.line for f in visible(repo, result, state).findings] == [4]
    assert visible(repo, ScanResult([finding(4)]), state).dismissed == 0
    changed = repo.with_file("a.js", "second\nbad()\nfirst\nbad()\n")
    assert visible(changed, result, state).dismissed == 0


def test_ambiguous_prefix_and_stale_id(app):
    codes = ["12345678a", "12345678b"]
    assert list(sorted(short_ids(codes).values())) == codes
    assert cli.main(["dismiss", "stale", str(app.root)]) == 2
    assert not local_state.load(app.root).records


@pytest.mark.parametrize("damage", ["key", "dismissals.dat", "missing", "large"])
def test_corruption_warns_and_shows_all(app, damage):
    state = local_state.load(app.root)
    state.records[fingerprints(app, [finding()], state.key)[0]] = ""
    state.save(app.root)
    home = local_state.folder()
    if damage == "missing":
        (home / "key").unlink()
    elif damage == "large":
        (home / "dismissals.dat").write_bytes(b"x" * (local_state.LIMIT + 1))
    else:
        (home / damage).write_bytes(b"x" * 32)
    shown = visible(app, ScanResult([finding()]), read_state(app))
    assert shown.findings == [finding()] and shown.warnings and not shown.dismissed


def test_no_links_or_state_inside_project(app, monkeypatch):
    home = local_state.folder()
    state = local_state.load(app.root)
    victim = home.parent / "victim"
    victim.write_bytes(b"unchanged")
    os.link(victim, home / "dismissals.dat")
    assert read_state(app) is None
    with pytest.raises(ValueError):
        state.save(app.root)
    assert victim.read_bytes() == b"unchanged"
    monkeypatch.setattr(local_state, "folder", lambda: app.root / "private")
    assert read_state(app) is None
    assert not list(app.root.iterdir())


def test_directory_link(app):
    try:
        local_state.folder().symlink_to(app.root, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create directory symlinks here")
    assert read_state(app) is None
    assert not list(app.root.iterdir())


def test_stale_update_cannot_erase_other_changes(app):
    first = local_state.load(app.root)
    second = local_state.load(app.root)
    first.records["a" * 64] = "saved"
    first.save(app.root)
    with pytest.raises(ValueError):
        second.save(app.root)
    assert local_state.load(app.root).records == first.records


def test_hostile_file_name_never_reaches_state_or_listing(app, monkeypatch, capsys):
    name = "a\n\x1b[2Jfake.js"
    repo = replace(app, files={name: "bad()"})
    monkeypatch.setattr(cli, "load_repo", lambda _: repo)
    monkeypatch.setattr(cli, "scan", lambda *_: ScanResult([finding(path=name)]))
    root = str(app.root)
    assert cli.main(["scan", root, "--format", "json"]) == 1
    code = json.loads(capsys.readouterr().out)["findings"][0]["id"]
    assert cli.main(["dismiss", code, root]) == 0
    assert cli.main(["dismissed", root]) == 0
    listing = capsys.readouterr().out
    assert "fake.js" in listing and name not in listing and "\x1b" not in listing
    assert b"fake.js" not in (local_state.folder() / "dismissals.dat").read_bytes()


def test_warning_reaches_cli_on_unreadable_state(app, monkeypatch, capsys):
    def denied(*args):
        raise PermissionError

    monkeypatch.setattr(local_state, "_read", denied)
    assert cli.main(["scan", str(app.root), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["warnings"] and data["dismissed"] == 0
    assert len(data["findings"]) == 1


def test_failed_replace_preserves_saved_state(app, monkeypatch):
    state = local_state.load(app.root)
    state.records["a" * 64] = "original"
    state.save(app.root)
    state.records.clear()

    def interrupted(*args):
        raise OSError

    monkeypatch.setattr(Path, "replace", interrupted)
    with pytest.raises(OSError):
        state.save(app.root)
    assert local_state.load(app.root).records == {"a" * 64: "original"}
    assert {f.name for f in local_state.folder().iterdir()} == {"key", "dismissals.dat"}


def test_refuse_junction_even_if_link_creation_is_unavailable(app, monkeypatch):
    home = local_state.folder()
    home.mkdir(mode=0o700)
    monkeypatch.setattr(Path, "is_junction", lambda path: path == home)
    assert read_state(app) is None
    assert not list(home.iterdir())


def test_a_changed_body_brings_the_finding_back(app):
    """Many checks report only the first line of a function."""
    code = "import x\n\ndef admin():\n    show()\n\n    done()\n\ndef other():\n    a()\n"
    repo = app.with_file("a.js", code)
    f = finding(3)
    state = local_state.load(app.root)
    state.records[fingerprints(repo, [f], state.key)[0]] = ""

    def dismissed(old, new):
        return visible(repo.with_file("a.js", code.replace(old, new)), ScanResult([f]), state)

    assert dismissed("    a()", "    b()").dismissed == 1  # another function
    assert dismissed("done()", "delete_everyone()").dismissed == 0


@pytest.mark.parametrize("line", ["    show()", "    " + "x" * 5_000])
def test_a_change_at_the_end_of_a_long_body_brings_the_finding_back(app, line):
    code = "def admin():\n" + f"{line}\n" * 3_000 + "    done()\n"
    repo, f = app.with_file("a.js", code), finding(1)
    state = local_state.load(app.root)
    state.records[fingerprints(repo, [f], state.key)[0]] = ""
    assert visible(repo, ScanResult([f]), state).dismissed == 1
    changed = repo.with_file("a.js", code.replace("done()", "delete_everyone()"))
    assert visible(changed, ScanResult([f]), state).dismissed == 0


def test_many_findings_in_a_hostile_file_stay_fast(app):
    """Empty lines don't end a block, so each finding could read the whole file."""
    text = "\n".join(" " * n + "a()" for n in range(700)) + "\n" * 700_000
    findings = [finding(n + 1) for n in range(700)]
    started = time.process_time()
    assert all(fingerprints(app.with_file("a.js", text), findings, b"k" * 32))
    assert time.process_time() - started < 5


def test_an_interrupted_save_does_not_block_forever(app):
    state = local_state.load(app.root)
    state.records["a" * 64] = ""
    lock = local_state.folder() / "editing"
    lock.touch()
    with pytest.raises(OSError):  # somebody else may be saving right now
        state.save(app.root)
    os.utime(lock, (1, 1))
    state.save(app.root)
    assert not lock.exists() and local_state.load(app.root).records


def test_damaged_data_does_not_spoil_a_clean_scan(app):
    assert not visible(app, ScanResult([]), None).warnings


def test_fix_with_everything_dismissed_gives_1_as_scan_does(app, capsys):
    root = str(app.root)
    assert cli.main(["scan", root, "--format", "json"]) == 1
    code = json.loads(capsys.readouterr().out)["findings"][0]["id"]
    assert cli.main(["dismiss", code, root]) == 0
    assert cli.main(["fix", root]) == 1


def test_a_key_left_empty_by_a_killed_run_is_made_again(app):
    home = local_state.folder()
    home.mkdir(mode=0o700, parents=True)  # private, as BREAK makes it
    (home / "key").write_bytes(b"")
    state = local_state.load(app.root)
    assert len(state.key) == 32
    assert local_state.load(app.root).key == state.key


def test_first_runs_at_the_same_time_share_one_key(app):
    local_state.load(app.root)  # makes the folder
    (local_state.folder() / "key").unlink()
    with ThreadPoolExecutor(8) as pool:
        for _ in range(20):
            (local_state.folder() / "key").unlink(missing_ok=True)
            keys = list(pool.map(lambda _: local_state.load(app.root).key, range(8)))
            assert len(set(keys)) == 1
