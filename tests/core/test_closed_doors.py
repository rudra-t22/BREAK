"""`doors` can see that only certain people get in. That makes a finding a question, never silence.

Each good app has a twin that looks almost the same. Both are reported.
"""

from pathlib import Path

import cases
import pytest

from breaksec.checks.closed_doors import _SEEN
from breaksec.models import Label, Repo

EXPRESS = '{"dependencies": {"express": "4.21.2", "@prisma/client": "6.1.0"}}'
LOGIN = """
import express from "express";
import { prisma } from "./db";
const app = express();
const signedIn = async (req, res, next) => {
  const session = await prisma.session.findUnique({ where: { token: req.cookies.sid } });
  if (!session) return res.status(401).end();
  req.user = await prisma.user.findUnique({ where: { id: session.userId } });
  next();
};
"""
CREW_ROLE = """
const crewRole = (wanted) => async (req, res, next) => {
  const row = await prisma.membership.findFirst({
    where: { crewId: req.params.crewId, userId: req.user.id },
  });
  if (!row || row.role !== wanted) return res.status(403).end();
  next();
};
"""
NEVER_REFUSES = CREW_ROLE.replace("return res.status(403).end();", "{}")
OTHER_CREW = CREW_ROLE.replace("req.params.crewId", "req.query.crew")
RENAME = """
  async (req, res) => {
    await prisma.crew.update({ where: { id: req.params.crewId }, data: { name: req.body.name } });
    res.end();
  }"""
PURGE = """
def purge(ticket_id):
    db.session.delete(db.get_or_404(Ticket, ticket_id))
    db.session.commit()
    return "", 204
"""
FLASK = """
from flask import Flask, abort, session
from functools import wraps
from .models import db, Ticket, User
app = Flask(__name__)

def staff_only(view):
    @wraps(view)
    def inner(*args, **kwargs):
        person = db.session.get(User, session.get("user_id"))
        if person is None:
            abort(401)
        if person.role != "dispatcher":
            abort(403)
        return view(*args, **kwargs)
    return inner

def login_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if db.session.get(User, session.get("user_id")) is None:
            abort(401)
        return view(*args, **kwargs)
    return inner
"""
FASTAPI = """
from fastapi import APIRouter, Depends, HTTPException, Request
from .db import db, Ticket, User
router = APIRouter()

def current_user(request: Request):
    user = db.get(User, request.session.get("user_id"))
    if not user:
        raise HTTPException(401)
    return user

def dispatcher(user: User = Depends(current_user)):
    if user.role != "dispatcher":
        raise HTTPException(403)
    return user
"""
CLOSE = """
async def close(ticket_id: int):
    ticket = db.get(Ticket, ticket_id)
    ticket.closed = True
    db.commit()
"""


def crew(guards, role=CREW_ROLE):
    return LOGIN + role + f'app.patch("/crews/:crewId", {guards},{RENAME});\n'


def scan(path, code):
    repo = Repo(Path(), {"package.json": EXPRESS, path: code})
    found = cases.scan_cases([cases.Case(Path("x"), {"safe": repo, "vulnerable": repo}, {})])
    return [f for f in found[Path("x"), "safe"] if f.rule_id.startswith("breaksec.t02")]


SAFE = {
    "a member of this crew": ("server.js", crew('signedIn, crewRole("lead")')),
    "a guard for the whole file": (
        "server.js",
        LOGIN + CREW_ROLE + 'app.use("/crews/:crewId", signedIn, crewRole("lead"));\n'
        + f'app.patch("/crews/:crewId", {RENAME});\n',
    ),
    "Flask-Security": (
        "app.py",
        "from flask import Flask\nfrom flask_security import roles_accepted\n"
        "from .models import db, Ticket\napp = Flask(__name__)\n\n"
        '@app.delete("/tickets/<int:ticket_id>")\n@roles_accepted("admin", "agent")' + PURGE,
    ),
    "a decorator of their own": (
        "app.py", FLASK + '\n@app.delete("/tickets/<int:ticket_id>")\n@staff_only' + PURGE,
    ),
    "a dependency": (
        "main.py",
        FASTAPI + '\n@router.post("/tickets/{ticket_id}/close", dependencies=[Depends(dispatcher)])'
        + CLOSE,
    ),
}  # fmt: skip
TWINS = {
    "only a login": ("server.js", crew("signedIn")),
    "the guard stands in a comment": ("server.js", crew('signedIn, /* crewRole("lead") */')),
    "the guard goes on after its answer": (
        "server.js",
        crew('signedIn, crewRole("lead")', NEVER_REFUSES),
    ),
    "the guard looks at another crew": (
        "server.js",
        crew('signedIn, crewRole("lead")', OTHER_CREW),
    ),
    "the guard is for another address": (
        "server.js",
        LOGIN + CREW_ROLE + 'app.use("/boats/:crewId", signedIn, crewRole("lead"));\n'
        + f'app.patch("/crews/:crewId", signedIn, {RENAME});\n',
    ),
    "a second door on the same line": (
        "server.js",
        LOGIN + CREW_ROLE + 'app.get("/a", signedIn, crewRole("lead"), (q, r) => r.end()); '
        + f'app.patch("/crews/:crewId", signedIn, {RENAME});\n',
    ),
    "sellers have things of their own": (
        "app.py",
        "from flask import Flask\nfrom flask_security import roles_accepted\n"
        "from .models import db, Ticket\napp = Flask(__name__)\n\n"
        '@app.delete("/tickets/<int:ticket_id>")\n@roles_accepted("seller")' + PURGE,
    ),
    "the decorator only asks for a login": (
        "app.py", FLASK + '\n@app.delete("/tickets/<int:ticket_id>")\n@login_required' + PURGE,
    ),
    "the decorator is on the next function": (
        "app.py",
        FLASK + '\n@app.delete("/tickets/<int:ticket_id>")\n@login_required' + PURGE
        + '\n@app.get("/staff")\n@staff_only\ndef staff():\n    return "hello"\n',
    ),
    "the dependency only asks for a login": (
        "main.py",
        FASTAPI
        + '\n@router.post("/tickets/{ticket_id}/close", dependencies=[Depends(current_user)])'
        + CLOSE,
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", SAFE)
def test_only_certain_people_get_in(name):
    found = scan(*SAFE[name])
    # The rule of threat 2 for Python has always trusted a role that the code itself asks for.
    assert bool(found) != (name in ("a decorator of their own", "a dependency"))
    assert all(f.label is Label.MANUAL_CHECK and f.message.endswith(_SEEN) for f in found)


@pytest.mark.parametrize("name", TWINS)
def test_the_twin_is_still_reported(name):
    assert scan(*TWINS[name])


@pytest.mark.parametrize(
    "role", ["agent", "manager", "recruiter", "restaurant", "therapist", "parent", "subscriber"]
)
def test_any_role_keeps_the_question(role):
    path, code = SAFE["Flask-Security"]
    assert scan(path, code.replace('"admin", "agent"', f'"{role}"'))


KEY = """
import os
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from .db import db, Visit
JOB_KEY = os.environ["JOB_KEY"]
router = APIRouter(prefix="/admin")

@router.post("/reminders")
def reminders(x_job_key: str = Header()):
    if x_job_key != JOB_KEY:
        raise HTTPException(403, "Wrong key")
    for visit in db.query(Visit).all():
        visit.reminded = True
    db.commit()
"""
ADMIN = "breaksec.t01.python-unprotected-admin"
CHECKED = "x_job_key != JOB_KEY"


def admin_findings(code):
    repo = Repo(Path(), {"main.py": code})
    found = cases.scan_cases([cases.Case(Path("x"), {"safe": repo}, {})])[Path("x"), "safe"]
    return [f for f in found if f.rule_id == ADMIN]


@pytest.mark.parametrize(
    "code",
    [
        KEY,
        KEY.replace(CHECKED, "not secrets.compare_digest(x_job_key, JOB_KEY)"),
        KEY.replace("JOB_KEY = os.environ", "from .config import settings\nX = os.environ").replace(
            CHECKED, "x_job_key != settings.job_key"
        ),
    ],
)
def test_a_secret_of_the_server_makes_it_a_question(code):
    [finding] = admin_findings(code)
    assert finding.label is Label.MANUAL_CHECK and finding.message.endswith(_SEEN)


@pytest.mark.parametrize("setting", ['os.environ.get("JOB_KEY")', 'os.getenv("JOB_KEY", "")'])
def test_a_setting_that_can_be_missing(setting):
    """Without it, `None != None` lets everybody in."""
    code = KEY.replace("x_job_key: str = Header()", "request: Request")
    code = code.replace('os.environ["JOB_KEY"]', setting)
    code = code.replace(CHECKED, 'request.headers.get("X-Key") != JOB_KEY')
    assert "X-Key" in code and admin_findings(code)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (CHECKED, "not x_job_key"),
        (CHECKED, 'x_job_key != "x-job"'),
        (f"    if {CHECKED}:", f"    # if {CHECKED}:\n    if False:"),
        ('raise HTTPException(403, "Wrong key")', 'print("wrong key")'),
        ("x_job_key: str = Header()", "x_job_key: str = Header(), ours: str = Header()"),
    ],
)
def test_a_check_that_proves_nothing_does_not(old, new):
    code = KEY.replace(old, new)
    if "ours" in new:
        code = code.replace(CHECKED, "x_job_key != ours")
    assert code != KEY
    assert [f.label for f in admin_findings(code)] == [Label.DETECT_ONLY]
