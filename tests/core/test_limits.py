"""A hostile file must not keep BREAK busy, or make it use all of the computer's memory."""

import ast
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from breaksec import check_runner
from breaksec.checks.python import _tree as t
from breaksec.checks.python import unreadable
from breaksec.doors import _python_words as w
from breaksec.doors import python
from breaksec.doors._python_app import PythonApp
from breaksec.doors._python_reader import Reader
from breaksec.models import Repo
from breaksec.rule_words import may_have_ai

SRC = Path(check_runner.__file__).parents[1]


def test_one_long_word_is_read_quickly():
    start = time.monotonic()
    assert not may_have_ai("get" * 20_000)  # this took 14 seconds
    assert time.monotonic() - start < 5
    # and nothing is left out, however long the name is
    assert may_have_ai("const a = get" + "x" * 5_000 + "Claude(1)")
    assert may_have_ai("x" * 5_000 + "askget" + "_" * 5_000 + "AIx")
    assert not may_have_ai("get\nClaude")  # two words


def app(text: str) -> Repo:
    top = "from flask import Flask, abort\nfrom flask_login import current_user\n"
    return Repo(Path(), {"app.py": top + "app = Flask(__name__)\n" + text})


def doors(repo: Repo) -> list[tuple[str, str]]:
    return [(door.opens.value, door.does.value) for door in python.check(repo)]


def test_functions_that_call_each_other_pass_on_each_act_once():
    """This copied every act at every call: 15 calls in 4 functions gave 50,625 acts."""
    text = ""
    for level in range(4):
        line = f"    f{level + 1}(x)\n" if level < 3 else "    db.session.delete(x)\n"
        text += f"def f{level}(x):\n" + line * 15
    repo = app(text + "@app.route('/x')\ndef page():\n    f0(1)\n    return 'x'\n")
    reader = Reader(PythonApp(repo))
    functions = {f.name: f for f in t.functions(reader.app.trees["app.py"])}
    assert len(reader.read("app.py", functions["f0"]).acts) == 1
    assert doors(repo) == [("everyone", "deletes")]
    assert python.not_checked(repo) == []


def test_too_many_different_acts_make_the_door_unsure_and_say_so():
    check = "    if not current_user.is_admin:\n        abort(403)\n    db.session.delete(x)\n"
    repo = app("@app.route('/x')\ndef page(x=1):\n" + check * 400 + "    return 'x'\n")
    assert [opens for opens, _ in doors(repo)] == ["unsure"]
    assert python.not_checked(repo) == [
        "NOT CHECKED: some Python code is too much to follow to the end"
    ]


def test_a_long_function_is_not_read_again_at_every_call(monkeypatch):
    """100 calls of a function of 100 lines: its pieces were copied 100 times."""
    lines = "    if x:\n        return x\n" * 100
    calls = "    helper(1)\n" * 100 + "    return helper(1)\n"
    repo = app(f"def helper(x):\n{lines}@app.route('/x')\ndef page():\n{calls}")
    sizes, named = [], []
    refuses, names = w.refuses, t.names

    def count_nodes(nodes, only_403=False):
        sizes.append(len(nodes))
        return refuses(nodes, only_403)

    def count_names(node):
        named.append(node.name) if isinstance(node, ast.FunctionDef) else None
        return names(node)

    monkeypatch.setattr(w, "refuses", count_nodes)
    monkeypatch.setattr(t, "names", count_names)
    assert doors(repo) == [("everyone", "shows")]
    assert max(sizes) < 3_000
    assert named.count("helper") < 5


def test_code_that_is_nested_too_deeply_is_named_as_unreadable():
    repo = Repo(Path(), {"deep.py": "x = " + "-" * 100_000 + "1\n"})  # a MemoryError in Python
    assert t.parse(repo.files["deep.py"]) is None
    assert unreadable.not_checked(repo) == [
        "not fully analysed (this Python can't read it): deep.py"
    ]


# Takes memory until there is almost none left, and then reads a file that needs more.
FULL = """
from breaksec.checks.python import _tree as t
from breaksec.processes import limit_memory

limit_memory(600_000_000)
taken = []
try:
    while True:
        taken.append(bytearray(10_000_000))
except MemoryError:
    del taken[-2:]
try:
    print(t.parse("x = 1\\n" * 80_000))
except MemoryError:
    taken.clear()
    print("MemoryError")
"""


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS applies no memory limit")
def test_a_file_is_not_left_out_in_silence_when_memory_is_short(tmp_path):
    env = os.environ | {"PYTHONPATH": str(SRC)}
    done = subprocess.run(
        [sys.executable, "-c", FULL], cwd=tmp_path, env=env, capture_output=True, timeout=60
    )
    assert (done.stdout.strip(), done.returncode) == (b"MemoryError", 0), done.stderr


# Checks for the runner. Each asks for much more memory than the test allows, or less.
KEEPS = """import time
kept = []
def check(repo):
    for _ in range({megabytes} // 10):
        kept.append(b"x" * 10_000_000)  # written, not only reserved
    time.sleep(1)  # on macOS the limit is looked at from time to time
    return []
"""


def run(tmp_path, monkeypatch, checks: dict[str, str], **settings):
    for name, text in checks.items():
        (tmp_path / f"{name}.py").write_text(text)
    monkeypatch.syspath_prepend(str(tmp_path))
    for name, value in settings.items():
        monkeypatch.setattr(check_runner, name, value, raising=False)
    return check_runner.run_checks(Repo(Path(), {"a.js": "x" * 100}), list(checks))


def test_a_check_without_memory_is_named_and_the_others_still_run(tmp_path, monkeypatch):
    checks = {
        "limit_big": KEEPS.format(megabytes=1_000),
        # This only fits if the first one's memory is gone: it needs a new process.
        "limit_after": KEEPS.format(megabytes=200)
        + "def not_checked(repo):\n    return ['after']\n",
    }
    _, warnings = run(
        tmp_path,
        monkeypatch,
        checks,
        PROCESS_BYTES=400_000_000,
        computer_memory=lambda: 0,  # so that PROCESS_BYTES counts
    )
    # macOS doesn't apply a limit, so there the whole process ends.
    how = ": the checks ended too early" if sys.platform == "darwin" else " crashed (MemoryError)"
    assert warnings == [f"NOT CHECKED: limit_big{how}", "after"]


def test_a_computer_with_little_memory_gets_fewer_processes(tmp_path, monkeypatch):
    text = (
        "import os, time\ndef check(repo):\n    time.sleep(0.5)\n    return []\n"
        "def not_checked(repo):\n    return [str(os.getpid())]\n"
    )
    monkeypatch.setattr(check_runner.os, "cpu_count", lambda: 8)
    _, processes = run(
        tmp_path,
        monkeypatch,
        {f"limit_pid{i}": text for i in range(3)},
        BYTES_PER_PROCESS=1,
        computer_memory=lambda: 4,
    )
    assert len(set(processes)) == 1
