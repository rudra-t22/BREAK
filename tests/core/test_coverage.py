"""A scan of an app that BREAK can't read must never look like a clean result."""

import json

import pytest

from breaksec import cli
from breaksec.coverage import not_covered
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
