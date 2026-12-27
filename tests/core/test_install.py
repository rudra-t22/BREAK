"""The installer: it must keep the user's PATH, and never touch a folder that isn't ours."""

import importlib.util
import re
import sys
import tomllib
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("the installer is for Windows", allow_module_level=True)

import winreg

ROOT = Path(__file__).parents[2]
spec = importlib.util.spec_from_file_location("install", ROOT / "installer" / "install.py")
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)

OURS = Path(r"C:\Users\me\AppData\Local\breaksec\bin")


@pytest.mark.parametrize("old", ["", r"C:\a;%USERPROFILE%\b", rf"C:\a;{str(OURS).upper()}\;C:\b"])
def test_path_keeps_everything_else(old):
    new = install.new_path(old, OURS, add=True)
    others = [part for part in old.split(";") if part and "breaksec" not in part.lower()]
    assert new.split(";") == [*others, str(OURS)]
    assert install.new_path(new, OURS, add=True) == new
    assert install.new_path(new, OURS, add=False) == ";".join(others)


def test_the_registry_value_keeps_its_type(monkeypatch):
    key_name = r"Software\breaksec-test"  # our own key, not the real PATH
    monkeypatch.setattr(install, "ENVIRONMENT", key_name)
    old = r"%USERPROFILE%\bin;C:\tools"
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_name) as key:
            winreg.SetValueEx(key, "Path", 0, winreg.REG_EXPAND_SZ, old)
            install.change_path(OURS, add=True)
            assert winreg.QueryValueEx(key, "Path") == (f"{old};{OURS}", winreg.REG_EXPAND_SZ)
            install.change_path(OURS, add=False)
            assert winreg.QueryValueEx(key, "Path") == (old, winreg.REG_EXPAND_SZ)
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_name)


def test_somebody_elses_folder_is_left_alone(tmp_path):
    (tmp_path / "photo.jpg").write_text("x")
    for action in (install.install, install.uninstall):
        with pytest.raises(SystemExit):
            action(tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["photo.jpg"]


def test_uninstall_asks_first(tmp_path, monkeypatch):
    (tmp_path / install.MARKER).write_text("x")
    monkeypatch.setattr("builtins.input", lambda _: "")
    install.uninstall(tmp_path)
    assert (tmp_path / install.MARKER).exists()


def test_the_command_does_not_load_files_from_the_scanned_folder():
    assert " -P -m breaksec " in install.COMMAND
    assert " -P -m breaksec " in install.HERE_COMMAND


@pytest.mark.parametrize(("line", "works"), [("breaksec.t09.x", True), ("NOT CHECKED", False)])
def test_the_installer_notices_if_break_does_not_work(tmp_path, line, works):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "breaksec.cmd").write_text(f"@echo {line}\n")
    if works:
        install.try_it(tmp_path)
    else:
        with pytest.raises(SystemExit):
            install.try_it(tmp_path)


def test_the_package_asks_for_the_versions_that_we_tested():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    tested = re.findall(r"^[a-z].*==.*$", (ROOT / "requirements.in").read_text("utf-8"), re.M)
    assert sorted(project["project"]["dependencies"]) == sorted(tested)
    build = (ROOT / "requirements-build.in").read_text("utf-8")
    assert project["build-system"]["requires"][0] in build.splitlines()
