"""Cases for the XSS fixer that need no Semgrep run: when to refuse, and hostile files."""

import time
from pathlib import Path

import pytest

from breaksec.fixers.input.xss import fix
from breaksec.models import Finding, Label, Repo

REACT = "breaksec.t11.react-dangerous-html"
DOM = "breaksec.t11.dom-inner-html"
JSX = "<p dangerouslySetInnerHTML={{ __html: username }} />"


def run(rule, before, code, after=""):
    text = before + code + after
    place = (len(before), len(before) + len(code))
    finding = Finding(rule, "a.tsx", 1, "", "", Label.AUTO_FIX, "", "", *place)
    result = fix(Repo(Path(), {"a.tsx": text}), finding)
    return result and result.new_text


def run_jsx(before, jsx=JSX):
    start, end = jsx.index("{ __html"), jsx.index("}") + 1
    return run(REACT, before + jsx[:start], jsx[start:end], jsx[end:])


def test_fixes_clear_text():
    assert run_jsx("let username: string;\n") == "let username: string;\n<p>{username}</p>"
    assert run(DOM, "", "el.innerHTML = user.name") == "el.textContent = user.name"


@pytest.mark.parametrize(
    "before",
    [
        "const username = marked(text);\n",
        'const user = { username: "<b>Ann</b>" };\n',
        "const [username, setUsername] = useState(marked(text));\n",
    ],
)
def test_refuses_a_name_that_holds_something_else(before):
    assert run_jsx(before) is None


@pytest.mark.parametrize("tag", ["script", "style", "template", "textarea"])
def test_refuses_when_the_file_creates_a_special_element(tag):
    before = f'const text = document.createElement("{tag}");\n'
    assert run(DOM, before, "text.innerHTML = username") is None


SIZE = 160_000
SPACES = " " * SIZE
HOSTILE = {
    "spaces after a name": lambda: run_jsx(f"username ={SPACES}x\n"),
    "spaces after a type": lambda: run_jsx(f"username: string{SPACES}x\n"),
    "names on one line": lambda: run_jsx("username:" * (SIZE // 9)),
    "types on one line": lambda: run_jsx("username: string | null " * (SIZE // 24)),
    "many tags": lambda: run_jsx("<a " * (SIZE // 3)),
    "spaces in the object": lambda: run(REACT, "<p ", "{ __html: username" + SPACES + "x }"),
    "long path": lambda: run(REACT, "<p ", "{ __html: " + "a." * (SIZE // 2) + "b }"),
    "attributes before": lambda: run_jsx("", JSX.replace("<p", "<p " + "a={} " * (SIZE // 5))),
    "attributes after": lambda: run_jsx("", JSX.replace("/>", "a={b} " * (SIZE // 6))),
    "open braces": lambda: run_jsx("", JSX.replace("/>", "a={" + "{a}" * (SIZE // 3))),
    "spaces after": lambda: run_jsx("", JSX.replace("/>", SPACES + "x")),
    "long target": lambda: run(DOM, "", ".innerHTML " * (SIZE // 11) + "= x"),
    "spaces in an assignment": lambda: run(DOM, "", f"el.innerHTML{SPACES}={SPACES}x"),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_files_are_not_slow(name):
    start = time.perf_counter()
    HOSTILE[name]()
    assert time.perf_counter() - start < 2


def test_refuses_large_files():
    assert run_jsx("//" + "x" * 200_000 + "\n") is None
