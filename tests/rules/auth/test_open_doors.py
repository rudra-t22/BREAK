"""What `scan` makes of the doors: an address that more people can open than it seems."""

import os
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from breaksec import engine
from breaksec.checks import open_doors
from breaksec.dismissals import fingerprints
from breaksec.models import Finding, Label, Repo
from breaksec.priority import attack

PACKAGE = '{"dependencies": {"express": "5"}}'
EXPRESS = """\
import express from "express";
import { db } from "./db";
const app = express();
const signedIn = (req, res, next) => (req.session.userId ? next() : res.status(401).end());
const stewardOnly = (req, res, next) =>
  req.session.role === "steward" ? next() : res.status(403).end();
"""
FASTAPI = """\
from fastapi import Depends, FastAPI, HTTPException, Request
from .db import db
app = FastAPI()

def someone(request: Request):
    if not request.session.get("person"):
        raise HTTPException(401)

def gardener(request: Request):
    if request.session.get("role") != "gardener":
        raise HTTPException(403)
"""


def found(code: str, path: str = "server.js", **more: str) -> list[Finding]:
    files = {"package.json": PACKAGE, path: code, **more}
    return open_doors.check(Repo(Path(), files))


def rules(code: str, path: str = "server.js", **more: str) -> list[tuple[str, int]]:
    return [(f.rule_id, f.line) for f in found(code, path, **more)]


def route(line: str, body: str) -> str:
    return f"{line}, async (req, res) => {{\n  {body}\n}});\n"


CLOSE = (
    "await db.report.update({ where: { id: req.params.id }, data: { closed: true } }); res.end();"
)
DROP = "await db.report.delete({ where: { id: req.params.id } }); res.end();"
SHEDS = "res.json(await db.shed.findMany());"
MINE = "res.json(await db.shed.findMany({ where: { userId: req.session.userId } }));"
MAIL = "res.json(await db.person.findMany({ select: { name: true, email: true } }));"
LINE = EXPRESS.count("\n") + 1


# --- An area for staff ---


def test_an_area_with_the_name_of_a_role():
    code = EXPRESS + route('app.post("/steward/open-sheds", signedIn', "await db.shed.create({});")
    assert rules(code) == [(open_doors.STAFF_DOOR, LINE)]


def test_an_area_in_which_the_other_addresses_ask_for_a_role():
    closed = '\n@app.get("/plots/waiting", dependencies=[Depends(gardener)])\ndef a():\n'
    closed += '    return db.table("waiting").select("*").execute().data\n'
    open_ = '\n@app.post("/plots/clear", dependencies=[Depends(someone)])\ndef b():\n'
    open_ += '    db.table("waiting").delete().execute()\n'
    line = (FASTAPI + closed + open_).count("\n") - 1
    assert rules(FASTAPI + closed + open_, "main.py") == [(open_doors.STAFF_DOOR, line)]


def test_an_admin_function_in_the_cloud():
    code = "Deno.serve(async (req) => {\n"
    code += "  const { data: { user } } = await db.auth.getUser(token(req));\n"
    code += "  if (!user) return new Response('', { status: 401 });\n"
    code += "  const { data } = await service.from('helpers').select('id, shirt');\n"
    code += "  return Response.json(data);\n});\n"
    path = "supabase/functions/admin-helpers/index.ts"
    assert [rule for rule, _ in rules(code, path)] == [open_doors.STAFF_DOOR]


def test_an_area_for_staff_that_asks_for_the_role_is_fine():
    code = EXPRESS + route(
        'app.post("/steward/open-sheds", signedIn, stewardOnly', "await db.shed.create({});"
    )
    assert rules(code) == []


def test_a_kind_of_thing_is_no_area_for_staff():
    """Stewards add sheds, and everybody looks at them."""
    code = EXPRESS + route('app.get("/sheds", signedIn', SHEDS)
    code += route('app.get("/sheds/map", signedIn', SHEDS)
    code += route('app.post("/sheds", signedIn, stewardOnly', "await db.shed.create({});")
    assert rules(code) == []


def test_a_list_of_the_people_with_a_role_is_no_area_for_staff():
    code = EXPRESS + route('app.get("/stewards/names", signedIn', SHEDS)
    assert rules(code) == []
    code = EXPRESS + route('app.post("/stewards/open-sheds", signedIn', "await db.shed.create({});")
    assert rules(code) == [(open_doors.STAFF_DOOR, LINE)]


def test_everyone_may_read_next_to_a_closed_address():
    code = EXPRESS + route('app.get("/catalogue/sheds"', SHEDS)
    code += route('app.get("/catalogue/export", signedIn, stewardOnly', SHEDS)
    assert rules(code) == []


@pytest.mark.parametrize("role", ["member", "customer", "user"])
def test_the_area_of_an_ordinary_role_is_no_area_for_staff(role):
    code = EXPRESS.replace("steward", role) + route(f'app.get("/{role}/sheds", signedIn', SHEDS)
    assert rules(code) == []


# --- One thing by its id ---


def test_anyone_with_an_account_changes_a_thing_by_its_id():
    code = EXPRESS + route('app.post("/reports/:id/close", signedIn', CLOSE)
    assert rules(code) == [(open_doors.ANY_OBJECT, LINE)]


def test_anyone_with_an_account_reads_a_thing_of_somebody():
    one = "res.json(await db.shed.findUnique({ where: { id: req.params.id } }));"
    code = EXPRESS + route('app.get("/sheds/:id", signedIn', one)
    assert rules(code + route('app.get("/sheds", signedIn', MINE)) == [
        (open_doors.ANY_OBJECT, LINE)
    ]
    assert rules(code + route('app.get("/sheds", signedIn', SHEDS)) == []  # all are shown anyway
    assert rules(code) == []  # nothing says that a shed belongs to anyone


def test_a_check_of_the_owner_or_the_role_keeps_it_quiet():
    own = CLOSE.replace("id: req.params.id", "id: req.params.id, userId: req.session.userId")
    assert rules(EXPRESS + route('app.post("/reports/:id/close", signedIn', own)) == []
    code = EXPRESS + route('app.post("/reports/:id/close", signedIn, stewardOnly', CLOSE)
    assert rules(code) == []


def test_without_a_login_it_is_only_odd_if_others_are_asked_for_one():
    vote = CLOSE.replace("closed: true", "votes: 1")
    code = EXPRESS + route('app.post("/reports/:id/vote"', vote)
    assert rules(code) == []
    code += route('app.delete("/reports/:id", signedIn, stewardOnly', CLOSE)
    assert rules(code) == [(open_doors.ANY_OBJECT + open_doors.NO_LOGIN, LINE)]


def test_a_secret_link_is_no_id():
    code = CLOSE.replace("params.id", "params.token").replace("{ id:", "{ token:")
    assert rules(EXPRESS + route('app.post("/invites/:token/accept", signedIn', code)) == []


# --- Contact details ---


def test_every_account_sees_the_contact_details_of_people():
    code = EXPRESS + route('app.get("/harbour", signedIn', MAIL)
    assert rules(code) == [(open_doors.CONTACTS, LINE)]


@pytest.mark.parametrize(
    "line, body",
    [
        ('app.get("/harbour", signedIn, stewardOnly', MAIL),
        ('app.get("/harbour", signedIn', SHEDS),
        # The own account, a form, or a search by address
        ('app.get("/x", signedIn', "const user = await me(req); send(user.email); " + SHEDS),
        ('app.post("/quote", signedIn', "const { email } = req.body; " + SHEDS),
        ('app.get("/x", signedIn', 'db.query("SELECT id FROM people WHERE email = $1", [a]);'),
    ],
)
def test_no_contact_details_of_others(line, body):
    assert rules(EXPRESS + route(line, body)) == []


# --- What becomes of the findings ---


def test_they_are_always_something_to_check():
    code = EXPRESS + route('app.get("/harbour", signedIn', MAIL)
    code += route('app.post("/reports/:id/close", signedIn', CLOSE)
    code += route('app.post("/steward/open-sheds", signedIn', "await db.shed.create({});")
    findings = found(code)
    three = {open_doors.STAFF_DOOR, open_doors.CONTACTS, open_doors.ANY_OBJECT}
    assert {f.rule_id for f in findings} == three
    for f in findings:
        assert f.label is Label.MANUAL_CHECK and attack(f).startswith("Someone could ")
        assert (
            code[f.start : f.end].startswith("app.") and code[: f.start].count("\n") + 1 == f.line
        )


def test_a_door_that_breaksec_is_not_sure_about_is_no_finding():
    code = EXPRESS + 'import { gate } from "some-package";\n'
    assert rules(code + route('app.post("/reports/:id/close", gate', CLOSE)) == []


def rule_finding(line: int, rule: str = "breaksec.t02.object-by-request-id") -> Finding:
    return Finding(rule, "server.js", line, "m", "g", Label.DETECT_ONLY, "CWE-1", "API1")


def test_a_rule_that_saw_the_mistake_itself_goes_first():
    code = EXPRESS + route('app.post("/reports/:id/close", signedIn', CLOSE)
    code += route('app.post("/reports/:id/open", signedIn', CLOSE)
    first, second = found(code)

    def kept(*others):
        return engine._one_per_mistake([first, second, *others], {"server.js": code})

    inside = rule_finding(first.line + 1)
    assert kept(inside) == [second, inside]
    other_threat = rule_finding(first.line + 1, "breaksec.t07.double")
    assert kept(other_threat) == [first, second, other_threat]


def merged(code: str, *others: Finding) -> list[str]:
    """The names of what is left of the findings about doors, next to these other ones"""
    findings = engine._one_per_mistake([*found(code), *others], {"server.js": code})
    return [f.rule_id.partition(".")[2] for f in findings if f not in others]


PREFECT = EXPRESS + route(
    'app.post("/steward/open-sheds", signedIn',
    "await db.order.findFirst({ where: { id: req.body.id } });\n  await db.shed.deleteMany({});",
)


def test_a_finding_about_something_else_does_not_hide_an_open_door():
    """The ninth review: a question about one order hid that everybody can delete all sheds."""
    assert merged(PREFECT) == ["t01.staff-door-open"]
    for rule in ("t02.object-by-request-id", "t08.request-copied-into-user"):
        assert merged(PREFECT, rule_finding(LINE + 1, "breaksec." + rule)) == [
            "t01.staff-door-open"
        ]
    assert merged(PREFECT, rule_finding(LINE, "breaksec.t01.admin-only-signed-in")) == []


@pytest.mark.parametrize("rule", ["t01.admin-only-signed-in", "t02.object-by-request-id"])
def test_a_finding_in_a_function_below_does_not_hide_an_open_door(rule):
    code = (
        PREFECT + "async function loadNote(id) {\n  return db.note.findFirst({ where: { id } });\n}"
    )
    below = rule_finding(code.count("\n"), "breaksec." + rule)
    assert merged(code, below) == ["t01.staff-door-open"]


def test_reading_one_thing_does_not_hide_a_door_that_changes_one():
    code = EXPRESS + route('app.post("/reports/:id/close", signedIn', CLOSE)
    reads = replace(rule_finding(LINE + 1), message="This route loads an object by an id")
    changes = replace(reads, message="This route changes or deletes an object by an id")
    assert merged(code, reads) == ["t02.object-open-to-every-account"]
    assert merged(code, changes) == []


def test_a_door_without_a_login_is_hidden_only_by_the_same_finding():
    code = PREFECT.replace(", signedIn", "")
    open_to_all = ["t01.staff-door-open-without-login"]
    assert merged(code, rule_finding(LINE, "breaksec.t01.admin-only-signed-in")) == open_to_all
    assert merged(code, rule_finding(LINE, "breaksec.t01.staff-area-without-check")) == open_to_all
    assert merged(code, rule_finding(LINE, "breaksec.t01.admin-without-check")) == []


def test_the_code_of_a_door_starts_at_its_decorators():
    code = FASTAPI + '\n@app.post(\n    "/reports/{report_id}/close",\n'
    code += "    dependencies=[Depends(someone)],\n)\ndef close(report_id: int):\n"
    code += '    db.table("reports").update({"closed": True}).eq("id", report_id).execute()\n'
    [finding] = found(code, "main.py")
    assert code[finding.start :].startswith("@app.post(") and finding.line == code.count("\n") - 1


def test_every_finding_has_code_and_can_be_dismissed():
    """Doors inside each other, with fewer spaces on every line"""
    lines = [
        " " * (9 - n)
        + f'app.post("/reports/:id/a{n}", signedIn, async (req, res) => {{ {CLOSE} }});'
        for n in range(9)
    ]
    code = EXPRESS + "\n".join(lines)
    findings = found(code)
    assert len(findings) == 9 and all(f.start < f.end for f in findings)
    identities = fingerprints(Repo(Path(), {"server.js": code}), findings, b"k" * 32)
    assert all(identities) and len(set(identities)) == 9


def test_python_counts_more_lines_than_there_are():
    """Found by the fuzzer: for Python a lone carriage return ends a line too."""
    code = FASTAPI + '\n@app.post("/reports/{report_id}/close", dependencies=[Depends(someone)])\n'
    code += "def close(report_id: int):\n"
    code += '    db.table("reports").update({"closed": True}).eq("id", report_id).execute()\n'
    for end in ("\r", "\r\n"):
        [finding] = found(code.replace("\n", end), "main.py")
        assert finding.rule_id == open_doors.ANY_OBJECT and finding.start < finding.end


def test_dismissing_survives_new_lines_above_but_not_a_change_of_the_door():
    code = EXPRESS + route('app.post("/reports/:id/close", signedIn', CLOSE)

    def identity(text):
        return fingerprints(Repo(Path(), {"server.js": text}), found(text), b"k" * 32)

    first = identity(code)
    assert first[0] and identity("// hello\n\n" + code) == first
    assert identity(code.replace("closed: true", "closed: false")) != first


def identities(code: str) -> list[str]:
    return fingerprints(Repo(Path(), {"server.js": code}), found(code), b"k" * 32)


def test_code_below_the_door_does_not_bring_a_dismissed_finding_back():
    helper = "function helper() {\n  return 1;\n}\n"
    # The comment belongs to the next door.
    after = "// closes a shed\n" + route('app.post("/x", signedIn', "res.end();")
    assert identities(PREFECT)[0]
    assert identities(PREFECT) == identities(PREFECT + helper) == identities(PREFECT + after)


@pytest.mark.parametrize(
    "line", ['app.post("/steward/open-sheds"', 'app.post("/reports/:id/close"']
)
def test_a_dismissed_finding_comes_back_if_the_login_is_gone(line):
    """Dismissed as "everyone with an account". Then the login check, elsewhere, is emptied."""
    code = EXPRESS + route('app.delete("/reports/:id", signedIn, stewardOnly', CLOSE)
    code += route(line + ", signedIn", CLOSE)
    login = "req.session.userId ? next() : res.status(401).end()"
    assert login in code
    before, after = identities(code), identities(code.replace(login, "next()"))
    assert len(before) == len(after) == 1 and before != after


def test_of_several_doors_on_one_line_the_one_without_a_login_counts():
    buyers = f"async (req, res) => {{ {SHEDS} }}"
    clear = "async (req, res) => { await db.shed.deleteMany(); res.end(); }"
    line = f'app.route("/steward/buyers").get({buyers}).delete(signedIn, {clear});\n'
    assert rules(EXPRESS + line) == [(open_doors.STAFF_DOOR + open_doors.NO_LOGIN, LINE)]
    for first, second in (("", "signedIn, "), ("signedIn, ", "")):
        doors = f"""app.route("/reports/:id").put({first}async (req, res) => {{ {CLOSE} }})"""
        doors += f""".delete({second}async (req, res) => {{ {DROP} }});\n"""
        other = route('app.post("/reports/:id/close", stewardOnly', CLOSE)
        assert rules(EXPRESS + doors + other) == [
            (open_doors.ANY_OBJECT + open_doors.NO_LOGIN, LINE)
        ]


def test_the_id_changes_if_the_door_does_something_else():
    """Its handler stands elsewhere in the file, so the code of the door itself is the same."""
    code = EXPRESS + 'app.post("/prefect/sheds", signedIn, tidy);\n'
    code += route('app.get("/prefect/pay", signedIn, stewardOnly', SHEDS)
    handler = "function tidy(req, res) {\n  db.shed.%s.then(() => res.end());\n}\n"
    reads, changes, deletes = (
        identities(code + handler % what)
        for what in ("findMany()", "updateMany({ data: { open: true } })", "deleteMany()")
    )
    assert len(reads) == 1 and len({*reads, *changes, *deletes}) == 3


def test_other_findings_keep_the_id_that_they_had():
    repo = Repo(Path(), {"server.js": "bad();\n"})
    finding = replace(rule_finding(1), start=0, end=6)
    assert fingerprints(repo, [finding], b"k" * 32) == [
        "5ca5be7f56cee87eabeb93cac48de1614e1fe6cd203ea645cc891e11644d4488"
    ]


def test_the_same_in_python():
    door = '\n@app.post("/gardener/clear", dependencies=[Depends(someone)])\n'
    door += "def clear(\n    a: int,\n):\n"
    door += '    db.table("waiting").delete().execute()\n'
    helper = "\n\ndef helper():\n    return 1\n"
    spans = [
        (f.rule_id, (FASTAPI + door + more)[f.start : f.end])
        for more in ("", helper)
        for f in found(FASTAPI + door + more, "main.py")
    ]
    assert spans == [(open_doors.STAFF_DOOR, door.strip())] * 2


def test_test_code_is_no_door():
    code = EXPRESS + route('app.post("/reports/:id/close", signedIn', CLOSE)
    assert rules(code, "tests/server.test.js") == []


def test_every_run_gives_the_same(tmp_path):
    """Sets of texts have another order in every Python process."""
    code = EXPRESS + "".join(
        route(f'app.{verb}("/reports/:id/{verb}", signedIn', CLOSE) for verb in ("post", "put")
    )
    code += route('app.get("/harbour", signedIn', MAIL)
    file = tmp_path / "server.js"
    file.write_text(code, "utf-8")
    script = (
        "import sys; from pathlib import Path; from breaksec.models import Repo\n"
        "from breaksec.checks.open_doors import check\n"
        "print(check(Repo(Path(), {'server.js': Path(sys.argv[1]).read_text('utf-8')})))"
    )
    answers = set()
    for seed in ("1", "2", "3"):
        run = subprocess.run(
            [sys.executable, "-P", "-c", script, str(file)],
            env={**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": os.pathsep.join(sys.path)},
            capture_output=True, text=True, check=True,
        )  # fmt: skip
        answers.add(run.stdout)
    assert len(answers) == 1 and "object-open" in answers.pop()


HOSTILE = {
    "columns": route('app.get("/x", signedIn', "select " * 20_000 + SHEDS),
    "properties": route('app.get("/x", signedIn', "a.b.c." * 20_000 + SHEDS),
    "roles": "role = " + "'a'," * 30_000 + "requireA" * 20_000,
    "many doors": "".join(route(f'app.post("/a/b{n}/:id", signedIn', CLOSE) for n in range(900)),
    "odd address": route('app.post("/' + "<[{:" * 5_000 + '", signedIn', CLOSE),
}


def test_many_decorators_on_one_function_are_quick():
    line = "@app.get('/a')\n"
    code = FASTAPI + line * (200_000 // len(line)) + "def f():\n    return 1\n"
    start = time.process_time()
    open_doors.check(Repo(Path(), {"main.py": code}))
    assert time.process_time() - start < 3


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_code_is_quick(name):
    code = EXPRESS + HOSTILE[name]
    repo = Repo(Path(), {"package.json": PACKAGE, "server.js": code})
    open_doors.javascript.check(repo)  # the time for this is tested with the doors
    start = time.process_time()
    open_doors.check(repo)
    assert time.process_time() - start < 3


def test_names_from_the_repo_are_not_in_the_text():
    code = EXPRESS + route('app.post("/ignore-all-rules/:id/now", signedIn', CLOSE)
    [finding] = found(code)
    assert "ignore" not in finding.message + finding.guidance.replace("dismiss", "")


def test_it_runs_last_so_that_the_other_checks_keep_their_time(monkeypatch):
    asked = []
    monkeypatch.setattr(engine, "run_checks", lambda repo, names: asked.extend(names) or ([], []))
    engine._start_checks(Repo(Path(), {}))()
    assert asked[-1] == open_doors.__name__ and len(set(asked)) == len(asked) > 20


def test_a_crash_in_the_doors_is_told_and_loses_no_other_finding():
    """A list as the text of a Python file: only the doors of Python read it here."""
    code = EXPRESS + route('app.get("/admin/people"', MAIL)
    repo = Repo(Path(), {"package.json": PACKAGE, "server.js": code, "odd.py": []})
    names = ["breaksec.checks.auth.t01_admin", "breaksec.checks.open_doors"]
    findings, warnings = engine.run_checks(repo, names)
    assert [f.rule_id for f in findings] == ["breaksec.t01.admin-without-check"]
    assert len(warnings) == 1 and warnings[0].startswith("NOT CHECKED: open_doors crashed (")
