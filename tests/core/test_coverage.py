"""A scan of an app that BREAK can't read must never look like a clean result."""

import json
import time
import tracemalloc
from pathlib import Path

import pytest

from breaksec import cli, coverage
from breaksec.check_runner import run_checks
from breaksec.checks.python import _tree, unreadable
from breaksec.coverage import not_covered
from breaksec.models import Repo
from breaksec.safety import load_repo


@pytest.fixture
def app(tmp_path):
    def make(**files):
        for name, text in files.items():
            path = tmp_path / name.replace("__", "/").replace("_dot_", ".")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, "utf-8")
        return tmp_path

    return make


def package(**dependencies):
    return json.dumps({"dependencies": dependencies})


CODE = "export const a = 1;\n"


def test_a_python_app_is_not_clean(app, capsys):
    folder = app(app_dot_py="import flask", requirements_dot_txt="flask")
    assert cli.main(["scan", str(folder)]) == 2
    out = capsys.readouterr().out
    assert "ONLY PARTLY CHECKED: Python" in out and "INCOMPLETE" in out


def test_a_language_that_break_cannot_read_is_not_clean(app, capsys):
    folder = app(main_dot_go="package main", go_dot_mod="module x")
    assert cli.main(["scan", str(folder)]) == 2
    assert "NOT CHECKED: 1 Go file(s)" in capsys.readouterr().out


def test_a_firebase_app_is_not_clean(app, capsys):
    folder = app(src__a_dot_ts=CODE, package_dot_json=package(firebase="1"))
    assert cli.main(["scan", str(folder)]) == 2
    assert "ONLY PARTLY CHECKED: Firebase" in capsys.readouterr().out


def test_an_empty_or_wrong_folder_is_not_clean(app, capsys):
    assert cli.main(["scan", str(app(notes_dot_txt="hi"))]) == 2
    assert "Is this the right folder?" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["koa", "convex", "mongoose"])
def test_other_servers_and_databases_are_named(app, name):
    folder = app(a_dot_ts=CODE, package_dot_json=package(**{name: "1"}))
    assert any("ONLY PARTLY CHECKED" in w for w in not_covered(load_repo(folder)))


def test_supported_apps_have_no_warning(app):
    dependencies = package(next="16", react="19", stripe="1", vite="8", express="5")
    folder = app(package_dot_json=dependencies, **{f"src__{n}_dot_tsx": CODE for n in range(20)})
    (folder / "helper.py").write_text("print(1)")  # one script is not an app
    assert not_covered(load_repo(folder)) == []
    (folder / "requirements.txt").write_text("fastapi")  # but this is a second app
    assert len(not_covered(load_repo(folder))) == 1


@pytest.mark.parametrize("text", ["[]", "{", '{"dependencies": 3}', "[" * 100_000])
def test_a_broken_package_file_does_not_stop_the_scan(app, text):
    assert not_covered(load_repo(app(a_dot_ts=CODE, package_dot_json=text))) == []


def test_python_files_are_only_parsed_in_the_process_with_a_time_limit():
    files = {f"{n}.py": f"a = {n}\n" * 50_000 for n in range(20)}
    started = time.perf_counter()
    coverage.not_covered(Repo(Path(), files))
    assert time.perf_counter() - started < 0.5


def test_python_that_cannot_be_read_is_named():
    repo = Repo(Path(), {"good.py": "a = 1\n", "bad.py": "a = = 1\n"})
    found, warnings = run_checks(repo, [unreadable.__name__])
    assert found == [] and len(warnings) == 1 and warnings[0].endswith(": bad.py")


def test_parsed_python_files_stay_small_in_memory():
    dense = "a=1\n" * 195_000  # needs 244 MB when parsed
    texts = [f"def f():\n  b={n}\n" + "  a=1\n" * 40_000 for n in range(6)]
    tracemalloc.start()
    try:
        assert _tree.parse(dense) is None  # so the scan is incomplete, and says so
        for text in texts:
            for function in _tree.functions(_tree.parse(text)):
                _tree.assignments(function)
        assert tracemalloc.get_traced_memory()[0] < 300_000_000
    finally:
        tracemalloc.stop()


def test_several_checks_read_a_file_only_once():
    assert _tree.parse("a = 1\n") is _tree.parse("a = 1\n")


def test_a_package_json_with_a_byte_order_mark_is_still_read(app, capsys):
    # Windows PowerShell and some editors put this invisible mark at the start of a file.
    folder = app(a_dot_js=CODE, package_dot_json="\ufeff" + package(koa="1", mongoose="1"))
    assert cli.main(["scan", str(folder)]) == 2
    out = capsys.readouterr().out
    assert "Koa" in out
    assert "MongoDB" in out


def test_a_code_file_keeps_its_byte_order_mark(app):
    # A fix is compared with the file on disk, byte for byte.
    folder = app(a_dot_js="\ufeff" + CODE)
    assert load_repo(folder).files["a.js"].startswith("\ufeff")
