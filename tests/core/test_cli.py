"""The command line itself: exit codes, messages and what happens when a run is cut short."""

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
