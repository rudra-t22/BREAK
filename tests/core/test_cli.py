"""The command line itself: exit codes, messages and what happens when a run is cut short."""

from breaksec import cli


def test_ctrl_c_gives_one_line_and_its_own_exit_code(tmp_path, monkeypatch, capsys):
    def stopped(path):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "load_repo", stopped)
    assert cli.main(["scan", str(tmp_path)]) == 130
    assert capsys.readouterr().err == "breaksec: stopped.\n"
