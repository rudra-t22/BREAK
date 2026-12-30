"""Test the scan and fix loop with a small rule of its own, not a Builder's rule."""

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from breaksec import check_runner, cli, engine, semgrep_runner
from breaksec.diff import unified_diff
from breaksec.models import Finding, Fix, Label, Repo
from breaksec.safety import load_repo

RULE = """
rules:
  - id: breaksec.t99.test-rule
    languages: [javascript, typescript]
    severity: ERROR
    message: found it
    metadata: {label: auto-fix, cwe: CWE-1, owasp: none, guidance: change it}
    pattern: bad()
"""
ID = "breaksec.t99.test-rule"


@pytest.fixture
def fixer(tmp_path, monkeypatch):
    """Install the test rule and return its fixer, so a test can replace `fix`."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yaml").write_text(RULE)
    shutil.copy(semgrep_runner.RULES_DIR / "parse-every-file.yaml", rules)
    monkeypatch.setattr(semgrep_runner, "RULES_DIR", rules)

    def fix(repo, f):
        text = repo.files[f.path]
        return Fix(f.path, text[: f.start] + "good()" + text[f.end :], "Use good().")

    module = SimpleNamespace(RULES=(ID,), fix=fix)
    monkeypatch.setattr(engine, "_modules", lambda p: [module] if p is engine.fixers else [])
    return module


@pytest.fixture
def app(tmp_path):
    path = tmp_path / "app"
    path.mkdir()
    return path


def test_scan_finds_code_whatever_the_repo_does_to_hide_it(fixer, app, capsys):
    (app / ".semgrepignore").write_text("*\n")
    (app / ".gitignore").write_text("*\n")
    (app / "build").mkdir()
    # é😀 checks that byte positions are converted to character positions.
    (app / "build" / "a.tsx").write_text('const é = "é😀"; bad(); // nosem\n', "utf-8")
    (app / "-odd [name].js").write_text("\nbad();\n")
    assert cli.main(["scan", str(app), "--format", "json"]) == 1
    found = json.loads(capsys.readouterr().out)["findings"]
    assert [(f["path"], f["line"]) for f in found] == [("-odd [name].js", 2), ("build/a.tsx", 1)]
    text = (app / "build" / "a.tsx").read_text("utf-8")
    assert text[found[1]["start"] : found[1]["end"]] == "bad()"


def test_fix_writes_only_what_was_approved(fixer, app, monkeypatch, capsys):
    (app / "a.js").write_text("bad();\n")
    (app / "b.js").write_text("bad();\n")
    answers = iter(["y", "n"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert cli.main(["fix", str(app)]) == 1
    assert (app / "a.js").read_text() == "good();\n"
    assert (app / "b.js").read_text() == "bad();\n"
    assert "-bad();\n+good();" in capsys.readouterr().out


def test_prompt_prints_only_the_prompt(fixer, app, capsys):
    for name in "abc":
        (app / f"{name}.js").write_text("bad();\n")
    assert cli.main(["prompt", str(app)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("A security scanner (BREAK) found 3 possible problem(s)")
    assert "a.js" in out and "bad()" not in out  # never the code itself
    assert (app / "a.js").read_text() == "bad();\n"


def test_test_files_are_searched_for_keys_only(fixer, app, capsys):
    for name in ("a.test.js", "e2e/login.js", "tests/b.js", "app/test/page.js"):
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_text("bad();\n")
    assert cli.main(["scan", str(app)]) == 1
    out = capsys.readouterr().out
    assert "app/test/page.js:1" in out  # a real page of the app
    assert "3 test file(s) were searched for secret keys only" in out and "1 finding(s)." in out


def test_the_number_of_fixes_has_a_limit(fixer, app, monkeypatch, capsys):
    (app / "a.js").write_text("bad();\nbad();\nbad();\n")
    monkeypatch.setattr(cli, "MAX_FIXES", 2)
    monkeypatch.setattr("builtins.input", lambda _: "y")
    assert cli.main(["fix", str(app)]) == 1  # something is left
    assert (app / "a.js").read_text() == "good();\ngood();\nbad();\n"
    assert "Stopped: BREAK checks at most 2 fixes" in capsys.readouterr().out
    assert cli.main(["fix", str(app)]) == 0  # exactly at the limit there is no message
    assert "Stopped" not in capsys.readouterr().out


def test_no_answer_means_no(fixer, app, monkeypatch):
    def closed(_):
        raise EOFError

    (app / "a.js").write_text("bad();\n")
    monkeypatch.setattr("builtins.input", closed)
    cli.main(["fix", str(app)])
    assert (app / "a.js").read_text() == "bad();\n"


@pytest.mark.parametrize(
    ("replacement", "reason"),
    [
        ("bad( )", "still there"),
        ("bad(), bad()", "still there"),
        ("good((", "does not fully parse"),
    ],
)
def test_a_fix_that_fails_verification_is_not_offered(
    fixer, app, monkeypatch, capsys, replacement, reason
):
    (app / "a.js").write_text("bad();\n")
    fixer.fix = lambda repo, f: Fix(f.path, replacement + ";\n", "")
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("the fix was offered"))
    cli.main(["fix", str(app)])
    assert reason in capsys.readouterr().out
    assert (app / "a.js").read_text() == "bad();\n"


def test_patch_out_changes_nothing_and_git_can_apply_it(fixer, app, tmp_path):
    (app / "a.js").write_text("bad();\nbad();")
    patch = tmp_path / "fixes.patch"
    assert cli.main(["fix", str(app), "--patch-out", str(patch)]) == 1
    assert (app / "a.js").read_text() == "bad();\nbad();"
    assert cli.main(["fix", str(app), "--patch-out", str(patch)]) == 2  # never overwrites
    subprocess.run(["git", "apply", str(patch)], cwd=app, check=True)  # noqa: S607
    assert (app / "a.js").read_text() == "good();\ngood();"


def test_a_semgrep_failure_is_an_error_not_a_clean_result(fixer, app, tmp_path, capsys):
    (app / "a.js").write_text("bad();\n")
    (tmp_path / "rules" / "r.yaml").write_text("rules: [{id: broken}]")
    assert cli.main(["scan", str(app)]) == 2
    out = capsys.readouterr().out
    assert "NOT CHECKED: the code rules did not finish" in out
    assert "INCOMPLETE" in out


def test_one_slow_part_does_not_lose_the_others(fixer, app, monkeypatch, capsys):
    monkeypatch.setattr(semgrep_runner, "PART_BYTES", 0)  # every file is its own part
    for name in "abc":
        (app / f"{name}.js").write_text(f"bad(); // {name}\n")  # copies are scanned only once
    run = semgrep_runner._run

    def slow_for_b(work, part, deadline):
        if part.paths == ["b.js"]:
            raise semgrep_runner.SemgrepError("stopped after 300 seconds")
        return run(work, part, deadline)

    monkeypatch.setattr(semgrep_runner, "_run", slow_for_b)
    assert cli.main(["scan", str(app)]) == 1
    out = capsys.readouterr().out
    assert "a.js:1" in out and "c.js:1" in out
    assert "NOT CHECKED: the code rules did not finish for 1 file(s), such as b.js" in out
    assert "INCOMPLETE" in out


def test_a_block_by_windows_is_explained(fixer, app, monkeypatch, capsys):
    (app / "a.js").write_text("bad();\n")
    monkeypatch.setattr(semgrep_runner, "run_program", lambda *_: (0xC0E90002, b"", b""))
    assert cli.main(["scan", str(app)]) == 2
    assert "Smart App Control blocked" in capsys.readouterr().out


def test_a_fake_helper_on_path_does_not_run(fixer, app, tmp_path, monkeypatch, capsys):
    """Semgrep starts `pysemgrep` by name. A fake one answered "nothing found" for it."""
    (app / "a.js").write_text("bad();\n")
    fake = tmp_path / "fake"
    fake.mkdir()
    if sys.platform == "win32":  # any other program will do: it gives no findings
        shutil.copy(Path(os.environ["SYSTEMROOT"]) / "System32/whoami.exe", fake / "pysemgrep.exe")
    else:
        empty = '{"results": [], "errors": []}'
        (fake / "pysemgrep").write_text(f"#!/bin/sh\necho '{empty}'\n")
        (fake / "pysemgrep").chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    assert cli.main(["scan", str(app)]) == 1
    assert "a.js:1" in capsys.readouterr().out


def test_python_settings_do_not_reach_semgrep(fixer, app, tmp_path, monkeypatch, capsys):
    (app / "a.js").write_text("bad();\n")
    marker = tmp_path / "ran"
    (tmp_path / "sitecustomize.py").write_text(f"open({str(marker)!r}, 'w').close()")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    result = semgrep_runner.run_semgrep(load_repo(app))
    assert [f.line for f in result.findings] == [1]
    assert not marker.exists()


@pytest.mark.parametrize(
    "answer, message",
    [
        (OSError(193, "not a valid program"), "Semgrep could not start"),
        ((0, b"not json", b""), "Semgrep's answer could not be read"),
    ],
)
def test_a_broken_semgrep_is_explained(fixer, app, monkeypatch, capsys, answer, message):
    (app / "a.js").write_text("bad();\n")

    def broken(*_):
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(semgrep_runner, "run_program", broken)
    assert cli.main(["scan", str(app)]) == 2
    out = capsys.readouterr().out
    assert message in out and "INCOMPLETE" in out


def test_a_timeout_is_an_error_not_a_clean_result(fixer, app, monkeypatch, capsys):
    (app / "a.js").write_text("bad();\n")
    monkeypatch.setattr(semgrep_runner, "SCAN_TIMEOUT_SECONDS", 0.001)  # it is quick
    assert cli.main(["scan", str(app)]) == 2
    assert "stopped after" in capsys.readouterr().out


@pytest.fixture
def install_check(tmp_path, monkeypatch):
    """Add a check with this code. It is a real file, because checks run in a new process."""

    def install(code):
        (tmp_path / "extra_check.py").write_text(f"def check(repo):\n    {code}\n")
        monkeypatch.syspath_prepend(str(tmp_path))
        extra = SimpleNamespace(__name__="extra_check")
        monkeypatch.setattr(engine, "_modules", lambda p: [extra] if p is engine.checks else [])

    return install


def test_a_crashing_check_does_not_hide_other_findings(fixer, app, install_check, capsys):
    install_check("raise ValueError('text from the scanned repo')")
    (app / "a.js").write_text("good();\n")
    assert cli.main(["scan", str(app)]) == 2
    (app / "a.js").write_text("bad();\n")
    assert cli.main(["scan", str(app)]) == 1
    out = capsys.readouterr().out
    assert out.count("NOT CHECKED: extra_check crashed (ValueError)") == 2
    assert "breaksec.t99.test-rule" in out
    assert "text from the scanned repo" not in out


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        ("while True: pass", "stopped after 3 seconds"),
        ("import os; os._exit(0)", "the checks ended too early"),
    ],
)
def test_a_check_that_never_answers(fixer, app, install_check, monkeypatch, capsys, code, reason):
    monkeypatch.setattr(check_runner, "CHECKS_TIMEOUT_SECONDS", 3)
    install_check(code)
    (app / "a.js").write_text("bad();\n")
    start = time.monotonic()
    assert cli.main(["scan", str(app)]) == 1
    assert time.monotonic() - start < 30
    out = capsys.readouterr().out
    assert f"NOT CHECKED: extra_check: {reason}" in out
    assert "breaksec.t99.test-rule" in out


def test_an_order_marked_as_paid_is_one_problem():
    def found(rule, line=3):
        return Finding(rule, "app/api/pay/route.ts", line, "", "", Label.DETECT_ONLY, "", "")

    paid, owner = found(engine.PAID), found(engine.OWNER)
    webhook = found("breaksec.t06.webhook-not-verified", 1)
    assert engine._one_per_mistake([paid, owner]) == [paid]  # not also "whose order is it?"
    assert engine._one_per_mistake([webhook, paid]) == [webhook, paid]  # two routes, two problems


def test_unparsable_code_gives_a_warning(fixer, app, capsys):
    (app / "a.js").write_text("const x = = ((;\n")
    assert cli.main(["scan", str(app)]) == 2
    assert "not fully analysed" in capsys.readouterr().out


@pytest.mark.parametrize("extra", [[], ["--patch-out", "p.patch"]])
def test_fix_says_so_when_a_file_was_not_checked(fixer, app, tmp_path, monkeypatch, capsys, extra):
    monkeypatch.chdir(tmp_path)
    (app / "a.js").write_bytes(b"bad(); // \xff\n")
    assert cli.main(["fix", str(app), *extra]) == 2
    assert "INCOMPLETE" in capsys.readouterr().out


def test_a_refused_fix_is_not_offered_again(fixer, app, monkeypatch):
    """Each approved fix adds a line at the top, so every line number changes."""
    (app / "a.js").write_text("bad(1);\nbad(2);\nbad(3);\nbad(4);\n")

    def fix(repo, f):
        text = repo.files[f.path]
        call = text[f.start : f.end]
        new = text[: f.start] + call.replace("bad", "good") + text[f.end :]
        return Fix(f.path, 'import "x";\n' + new, call)

    rule = semgrep_runner.RULES_DIR / "r.yaml"
    rule.write_text(rule.read_text().replace("bad()", "bad(...)"))
    fixer.fix = fix
    asked = []

    def answer(question):
        asked.append(question.split()[0])
        return "n" if len(asked) in (1, 3) else "y"

    monkeypatch.setattr("builtins.input", answer)
    assert cli.main(["fix", str(app)]) == 1
    assert asked == ["bad(1)", "bad(2)", "bad(3)", "bad(4)"]
    assert (app / "a.js").read_text().endswith("bad(1);\ngood(2);\nbad(3);\ngood(4);\n")


def test_diff_can_create_a_file(tmp_path):
    diff = unified_diff(Repo(tmp_path, {}), ".gitignore", ".env\n")
    assert diff == "--- /dev/null\n+++ b/.gitignore\n@@ -0,0 +1 @@\n+.env\n"


def test_deeply_nested_code_does_not_stop_the_scan(fixer, app, capsys):
    (app / "a.js").write_text("[" * 90_000 + "]" * 90_000)
    (app / "b.js").write_text("bad();\n")
    assert cli.main(["scan", str(app)]) == 1
    out = capsys.readouterr().out
    assert "b.js:1" in out
    assert "not fully analysed (syntax error or limit): a.js" in out


def test_an_internal_error_is_not_mistaken_for_findings(app, monkeypatch, capsys):
    monkeypatch.setattr(cli, "scan", lambda _: 1 / 0)
    assert cli.main(["scan", str(app)]) == 2
    assert "internal error" in capsys.readouterr().err


def test_a_fake_webhook_is_reported_once(app):
    """Only the path shows that this is a webhook, so two rules see the same mistake."""
    route = app / "app" / "api" / "webhooks" / "payments" / "route.ts"
    route.parent.mkdir(parents=True)
    route.write_text(
        "export async function POST(request: Request) {\n"
        "  const event = await request.json();\n"
        '  await db.order.update({ where: { id: event.orderId }, data: { status: "paid" } });\n'
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    found = [f.rule_id for f in engine.scan(load_repo(app)).findings if ".t06." in f.rule_id]
    assert len(found) == 1
    assert found[0].startswith("breaksec.t06.webhook-")


def test_fix_keeps_what_the_first_scan_could_not_check(fixer, app, monkeypatch):
    (app / "a.js").write_text("bad();\n")
    (app / "b.js").write_text("other();\n")
    missed = "NOT CHECKED: the code rules did not finish for 1 file(s), such as b.js: too slow"
    real = engine.run_semgrep

    def one_part_fails(repo, *args, **kwargs):
        result = real(repo, *args, **kwargs)
        if len(repo.files) > 1:  # the first scan; a fix is checked with its one file
            return replace(result, warnings=[*result.warnings, missed])
        return result

    monkeypatch.setattr(engine, "run_semgrep", one_part_fails)
    _, result = cli.fix_repo(load_repo(app), approve=lambda _: True, write=False)
    assert result.findings == []
    assert missed in result.warnings


def test_semgrep_never_loads_its_python_program(app, monkeypatch):
    # Without this option, Semgrep imports the packages mcp and wcmatch, which have published
    # security problems. docs/HOW-IT-WORKS.md says that BREAK doesn't use the affected parts.
    commands = []

    def run_program(cmd, *args):
        commands.append(cmd)
        return 0, b'{"results": [], "errors": []}', b""

    monkeypatch.setattr(semgrep_runner, "run_program", run_program)
    (app / "a.js").write_text("a();\n")
    semgrep_runner.run_semgrep(load_repo(app))
    assert commands
    assert all(cmd[1] == "scan" and "--experimental" in cmd for cmd in commands)
