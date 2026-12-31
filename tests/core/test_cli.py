"""The command line itself: exit codes, messages and what happens when a run is cut short."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from breaksec import cli


def test_ctrl_c_gives_one_line_and_its_own_exit_code(tmp_path, monkeypatch, capsys):
    def stopped(path):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "load_repo", stopped)
    assert cli.main(["scan", str(tmp_path)]) == 130
    assert capsys.readouterr().err == "breaksec: stopped.\n"


@pytest.mark.parametrize("target", ["there.patch", "no-such-folder/a.patch"])
def test_a_patch_name_that_cant_work_is_refused_before_scanning(
    tmp_path, monkeypatch, capsys, target
):
    (tmp_path / "there.patch").write_text("keep")
    monkeypatch.setattr(cli, "load_repo", lambda path: pytest.fail("scanned for nothing"))
    assert cli.main(["fix", str(tmp_path), "--patch-out", str(tmp_path / target)]) == 2
    assert "patch" in capsys.readouterr().err
    assert (tmp_path / "there.patch").read_text() == "keep"


def test_output_that_is_closed_early_is_a_failure_and_not_a_crash(tmp_path):
    """As with `breaksec scan | head`: the reader goes away before BREAK has written everything."""
    (tmp_path / "a.js").write_text("export const a = 1;\n")
    env = os.environ | {"PYTHONPATH": str(Path(__file__).parents[2] / "src")}
    command = [sys.executable, "-P", "-m", "breaksec", "scan", str(tmp_path), "--format", "json"]
    run = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    run.stdout.close()
    errors = run.stderr.read()
    assert run.wait(timeout=60) == 2
    assert b"Exception ignored" not in errors
    assert b"Traceback" not in errors


def test_no_fix_would_replace_a_file_that_break_could_not_read(tmp_path, monkeypatch, capsys):
    # What `echo .env > .gitignore` makes in Windows PowerShell: UTF-16.
    (tmp_path / ".gitignore").write_bytes("node_modules\n".encode("utf-16"))
    (tmp_path / ".env").write_text("STRIPE_SECRET_KEY=sk_live_51Hx9aQbC3dEfGhIjKlMn\n")
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("a fix was offered"))
    assert cli.main(["fix", str(tmp_path), "--plain"]) == 1
    out = capsys.readouterr().out
    assert "could not read it" in out
    assert "Not written" not in out


def test_help_names_no_old_list_of_commands(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "`breaksec scan`, `breaksec prompt` and `breaksec fix`" not in text
    assert "finds common security mistakes" in text


@pytest.mark.parametrize("command", [["dismiss", "abc", "gone"], ["move-project", "old", "gone"]])
def test_a_folder_that_is_not_there_is_named(tmp_path, monkeypatch, capsys, command):
    monkeypatch.chdir(tmp_path)
    assert cli.main(command) == 2
    error = capsys.readouterr().err
    assert "not a folder" in error
    assert "gone" in error


def test_a_wrong_argument_is_shown_without_hidden_signs(capsys):
    with pytest.raises(SystemExit) as end:
        cli.main(["doors", "app", "\u202egone\x1b[2J"])
    assert end.value.code == 2
    error = capsys.readouterr().err
    assert "\\x202egone\\x1b[2J" in error
    assert "\u202e" not in error and "\x1b" not in error
