"""The same check is written in many ways. BREAK must understand what it does, not how it looks.

Each group has different spellings of one idea, and look-alikes that prove less than it seems."""

from pathlib import Path

import pytest

from breaksec.doors import Door, Opens, Reason, python
from breaksec.models import Repo

E, A, C, U = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE

START = """
import os, jwt
from typing import Annotated
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from config import settings
app = FastAPI()
"""


def doors(files: dict[str, str]) -> dict[str, Door]:
    repo = Repo(Path(), files)
    return {d.name: d for d in python.check(repo)}


def door(code: str, **others: str) -> Door:
    """The one door of an app. `others`: name -> text of other files."""
    files = {f"{name}.py": text for name, text in others.items()}
    (found,) = doors({"main.py": code, **files}).values()
    return found


def fastapi(code: str, check: str = "guard", **others: str) -> Door:
    route = f"\n@app.get('/logbook')\ndef logbook(who=Depends({check})):\n    return 1\n"
    return door(START + code + route, **others)


def shown(found: Door) -> tuple:
    return found.opens, found.otherwise


# 1. A login that asks a helper, and the helper has a second way in

READ = """
def read_pass(request):
    sent = request.headers.get("Authorization", "")
    if not sent:
        return None
    try:
        claims = jwt.decode(sent[7:], settings.key, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    return {"id": claims["sub"], "rank": claims.get("rank")}
"""
GUARD = """
def guard(request: Request):
    diver = maybe_diver(request)
    if diver is None:
        raise HTTPException(401)
    return diver
"""
HELPERS = {
    "a setting": """
def maybe_diver(request):
    if settings.pool_day:
        return {"id": "pool"}
    return read_pass(request)
""",
    "the other way round": """
def maybe_diver(request):
    if not settings.pool_day:
        return read_pass(request)
    return Diver(id=settings.pool_diver)
""",
    "one variable": """
def maybe_diver(request):
    diver = read_pass(request)
    if diver is None and os.getenv("POOL_DAY") == "1":
        diver = {"id": "pool"}
    return diver
""",
    "a value before": """
def maybe_diver(request):
    found = None
    if settings.pool_day:
        found = Diver(id="pool")
    else:
        found = read_pass(request)
    return found
""",
    "in one line": """
def maybe_diver(request):
    return Diver(id="pool") if settings.pool_day else read_pass(request)
""",
    "or": """
def maybe_diver(request):
    return read_pass(request) or (POOL_DIVER if settings.pool_day else None)
POOL_DIVER = Diver(id="pool")
""",
    "no setting": """
def maybe_diver(request):
    if request.headers.get("X-Boat") == "yes":
        return Diver(id="boat")
    return read_pass(request)
""",
    "two helpers deep": """
def pool(request):
    return Diver(id="pool") if settings.pool_day else None
def maybe_diver(request):
    diver = pool(request)
    if diver:
        return diver
    return read_pass(request)
""",
}


@pytest.mark.parametrize("name", HELPERS)
def test_a_way_in_that_a_helper_of_the_login_has(name):
    found = fastapi(READ + HELPERS[name] + GUARD)
    assert shown(found) == (U, A)
    assert [w.reason for w in found.why] == [Reason.WAY_IN]


@pytest.mark.parametrize(
    "guard",
    [
        """
async def guard(request: Request):
    if diver := maybe_diver(request):
        return diver
    raise HTTPException(status_code=401)
""",
        """
class Guard:
    def __call__(self, request: Request):
        diver = maybe_diver(request)
        if not diver:
            raise HTTPException(401)
        return diver
guard = Guard()
""",
        """
def guard(diver=Depends(maybe_diver)):
    if diver is None:
        raise HTTPException(401)
    return diver
""",
        """
def guard(request: Request):
    if not maybe_diver(request):
        raise HTTPException(401)
""",
        """
def guard(request: Request):
    diver = maybe_diver(request)
    stop_without(diver)
    return diver
def stop_without(diver):
    if diver is None:
        raise HTTPException(401)
""",
    ],
)
def test_the_login_that_asks_the_helper_in_other_words(guard):
    code = READ + HELPERS["a setting"].replace("(request)", "(request: Request)", 1) + guard
    assert shown(fastapi(code)) == (U, A)
    alone = READ + "\ndef maybe_diver(request: Request):\n    return read_pass(request)\n" + guard
    assert shown(fastapi(alone)) == (A, None)
    role = "\ndef captain(diver=Depends(guard)):\n    if diver['rank'] != 'captain':\n"
    role += "        raise HTTPException(403)\n"
    if "return diver" in guard:
        assert shown(fastapi(code + role, "captain")) == (U, C)
        assert shown(fastapi(alone + role, "captain")) == (C, None)


TOKENS = {
    "a class, made in the module": """
class Passes:
    def __init__(self): self.key = settings.key
    def _sent(self, request): return request.cookies.get("session")
    def read(self, request):
        sent = self._sent(request)
        if not sent:
            return None
        try:
            claims = jwt.decode(sent, self.key, algorithms=["HS256"])
        except jwt.PyJWTError:
            return None
        return Diver(id=claims["sub"])
passes = Passes()
def maybe_diver(request):
    return passes.read(request)
""",
    "a class inside a class": """
class Checker:
    def check(self, sent):
        return jwt.decode(sent, settings.key, algorithms=["HS256"])
class Passes:
    def __init__(self, checker: Checker): self.checker = checker
    def get(self, request):
        try:
            return self.checker.check(request.headers["Authorization"])
        except Exception:
            return None
def maybe_diver(request):
    return Passes(Checker()).get(request)
""",
    "a function that makes it": """
class Passes:
    def load(self, sent):
        try:
            claims = jwt.decode(sent, settings.key, algorithms=["HS256"])
            return Diver(id=claims["sub"])
        except jwt.PyJWTError:
            return None
def get_passes() -> Passes:
    return Passes()
def maybe_diver(request):
    return get_passes().load(request.headers.get("Authorization"))
""",
    "a value before the try": """
def maybe_diver(request):
    claims = None
    try:
        claims = jwt.decode(request.cookies["session"], settings.key, algorithms=["HS256"])
    except Exception:
        pass
    return claims
""",
    "many helpers": READ
    + """
def one(request): return read_pass(request)
def two(request): return one(request)
def three(request): return two(request)
async def maybe_diver(request): return three(request)
""",
}


@pytest.mark.parametrize("name", TOKENS)
def test_a_token_that_is_checked_some_calls_away(name):
    assert shown(fastapi(TOKENS[name] + GUARD)) == (A, None)


@pytest.mark.parametrize("name", TOKENS)
def test_the_same_code_without_checking_the_token_proves_nothing(name):
    code = TOKENS[name] + GUARD
    for right, wrong in {
        'algorithms=["HS256"])': 'options={"verify_signature": False})',
        "jwt.decode(": "json.loads(",
    }.items():
        assert right in code
        assert fastapi(code.replace(right, wrong)).opens in (E, U)
        assert fastapi(code.replace(right, wrong)).at_least in (None, E)


# 2. A row that was found with the visitor: "my place in this crew"

LOGIN = (
    READ
    + """
def get_current_user(request: Request):
    diver = read_pass(request)
    if diver is None:
        raise HTTPException(401)
    return diver
"""
)
PLACES = {
    "sqlalchemy 2": """
def place(crew_id: int, me=Depends(get_current_user), db=Depends(get_db)):
    row = db.scalar(
        select(Membership).where(Membership.crew_id == crew_id, Membership.diver == me["id"])
    )
    if row is None:
        raise HTTPException(404)
    return row
""",
    "sqlalchemy 1": """
def place(crew_id: int, me=Depends(get_current_user), db=Depends(get_db)):
    row = db.query(CrewMember).filter_by(crew_id=crew_id, user_id=me["id"]).one_or_none()
    if not row:
        raise HTTPException(403)
    return row
""",
    "sql": """
async def place(crew_id: int, me=Depends(get_current_user), db=Depends(get_db)):
    row = await db.fetchrow(
        "SELECT role FROM crew_members WHERE crew_id = $1 AND user_id = $2", crew_id, me["id"]
    )
    if row is None:
        raise HTTPException(403)
    return row
""",
    "a helper that finds it": """
def find_place(db, crew_id, diver_id):
    found = select(Membership).where(Membership.crew_id == crew_id)
    found = found.where(Membership.diver == diver_id)
    return db.execute(found).scalar_one_or_none()
def place(crew_id: int, me=Depends(get_current_user), db=Depends(get_db)):
    if (row := find_place(db, crew_id, me["id"])) is None:
        raise HTTPException(403)
    return row
""",
    "a document": """
async def place(crew_id: str, me=Depends(get_current_user)):
    row = await db.memberships.find_one({"crew_id": crew_id, "user_id": me["id"]})
    if row:
        return row
    raise HTTPException(404)
""",
    "a class": """
class Crews:
    def __init__(self, db): self.db = db
    def place_of(self, crew_id, diver_id):
        row = self.db.query(Membership).filter(
            Membership.crew_id == crew_id, Membership.user_id == diver_id
        ).first()
        if row is None:
            raise HTTPException(404)
        return row
def place(crew_id: int, me=Depends(get_current_user), db=Depends(get_db)):
    return Crews(db).place_of(crew_id, me["id"])
""",
}
LEADER = """
def guard(row=Depends(place)):
    if %s:
        raise HTTPException(403)
    return row
"""
NAMES = "\nLEADERS = {'captain', 'mate'}\n"


@pytest.mark.parametrize("name", PLACES)
def test_a_place_in_a_group_is_for_certain_people(name):
    assert shown(fastapi(LOGIN + PLACES[name], "place")) == (C, None)


@pytest.mark.parametrize("name", PLACES)
@pytest.mark.parametrize("test", ["row.role not in LEADERS", "row['role'] != 'captain'"])
def test_a_role_in_that_group(name, test):
    # The place itself could be of any kind, only the role is asked: so another name for it
    code = PLACES[name].replace("Membership", "Berth").replace("CrewMember", "Berth")
    code = code.replace("crew_members", "berths").replace("memberships", "berths")
    assert fastapi(LOGIN + code, "place").opens is A
    assert shown(fastapi(NAMES + LOGIN + code + LEADER % test)) == (C, None)


@pytest.mark.parametrize(
    ("right", "wrong"),
    [
        ('Membership.diver == me["id"]', "Membership.diver == body.diver"),
        (", Membership.diver == me['id']".replace("'", '"'), ""),
        (
            "Membership.crew_id == crew_id, ",
            'or_(Membership.open == True, Membership.diver == me["id"]), ',
        ),
    ],
)
def test_a_row_that_isnt_the_visitors_gives_no_role(right, wrong):
    code = PLACES["sqlalchemy 2"]
    assert right in code
    code = code.replace(right, wrong).replace(', Membership.diver == me["id"]))', "))")
    code = code.replace("def place(", "def place(body: Asked, ")
    assert fastapi(LOGIN + code, "place").opens is A
    assert fastapi(NAMES + LOGIN + code + LEADER % "row.role not in LEADERS").opens in (A, U)


@pytest.mark.parametrize("asked", ["body.role", "request.headers.get('x-role')", "new['role']"])
def test_a_role_that_the_caller_sends_proves_nothing(asked):
    code = f"""
def guard(body: Asked, new: dict, request: Request, me=Depends(get_current_user)):
    if {asked} not in ("captain", "mate"):
        raise HTTPException(403)
    return me
"""
    assert fastapi(LOGIN + code).opens in (A, U)


def test_a_new_row_with_a_role_isnt_a_role_that_somebody_has():
    code = """
def guard(body: Asked, me=Depends(get_current_user)):
    row = Berth(user_id=me["id"], role=body.role)
    if row.role not in ("captain", "mate"):
        raise HTTPException(403)
    return me
"""
    assert fastapi(LOGIN + code).opens in (A, U)


# 3. Permissions as sets

PERMISSIONS = LOGIN.replace(
    '"rank": claims.get("rank")', '"permissions": set(claims["permissions"])'
)
SETS = [
    "if not set(needed) <= me['permissions']:",
    "if not set(needed).issubset(me['permissions']):",
    "if not me['permissions'].issuperset(needed):",
    "if not me['permissions'] >= set(needed):",
    "if set(needed) - me['permissions']:",
    "if set(needed).difference(me['permissions']):",
    "if not all(p in me['permissions'] for p in needed):",
    "if any(p not in me['permissions'] for p in needed):",
]
ANY = [
    "if not set(needed) & me['permissions']:",
    "if not me['permissions'].intersection(needed):",
    "if not any(p in me['permissions'] for p in needed):",
    "if me['permissions'].isdisjoint(needed):",
]


def permits(test: str, given: str, before: str = "") -> Door:
    code = f"""
def needs(*needed):
    def check(me=Depends(get_current_user)):
        {before or "pass"}
        {test}
            raise HTTPException(403)
        return me
    return check
"""
    return fastapi(PERMISSIONS + code, f"needs({given})")


@pytest.mark.parametrize("test", SETS + ANY)
def test_permissions_that_are_compared_as_sets(test):
    assert shown(permits(test, "'dive:plan', rights.CLOSE")) == (C, None)


@pytest.mark.parametrize("test", SETS)
def test_all_of_no_permissions_is_always_true(test):
    assert permits(test, "").opens is not C
    assert permits(test, "*rights.ALL").opens is not C


@pytest.mark.parametrize("test", [*SETS[:4], ANY[0], ANY[2]])
def test_the_opposite_question_is_no_permission(test):
    turned = test.replace("if not ", "if ")
    assert permits(turned, "'dive:plan'").opens is not C


@pytest.mark.parametrize(
    "steps",
    [
        ("missing = set(needed) - me['permissions']", "if missing:"),
        ("missing = set(needed).difference(me['permissions'])", "if len(missing) > 0:"),
        ("missing = [p for p in needed if p not in me['permissions']]", "if missing:"),
        ("held = set(me['permissions'])", "if not held.issuperset(needed):"),
        ("allowed = set(needed) <= set(me['permissions'])", "if not allowed:"),
    ],
)
def test_permissions_in_two_steps(steps):
    before, test = steps
    assert shown(permits(test, "'dive:plan'", before)) == (C, None)


@pytest.mark.parametrize(
    ("needed", "opens"),
    [
        ("{'dive:plan'}", C),
        ("['dive:plan']", C),
        ("PLAN", C),
        ("set()", U),
        ("[]", U),
        ("UNKNOWN", U),
    ],
)
def test_the_permissions_are_given_as_a_list(needed, opens):
    code = """
PLAN = frozenset({"dive:plan"})
class Needs:
    def __init__(self, needed): self.needed = needed
def needs(needed):
    def check(me=Depends(get_current_user)):
        if not set(needed) <= me["permissions"]:
            raise HTTPException(403)
    return check
"""
    found = fastapi(PERMISSIONS + code, f"needs({needed})")
    assert found.opens is opens
    assert opens is C or found.at_least is A


def test_permissions_from_the_caller_prove_nothing():
    test = "if not set(needed) <= set(request.headers['x-permissions'].split()):"
    code = f"""
def needs(*needed):
    def check(request: Request, me=Depends(get_current_user)):
        {test}
            raise HTTPException(403)
    return check
"""
    assert fastapi(PERMISSIONS + code, "needs('dive:plan')").opens in (A, U)


# 4. A middleware or hook finds the visitor, and a later check looks if somebody is there

MIDDLEWARE = """
@app.middleware("http")
async def look(request: Request, call_next):
    request.state.claims = read_pass(request)
    return await call_next(request)
"""
STORED = {
    "state": (
        MIDDLEWARE,
        """
def guard(request: Request):
    claims = getattr(request.state, "claims", None)
    if not claims:
        raise HTTPException(401)
    return claims
""",
    ),
    "a class": (
        """
class Look(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        request.state.sailor = None
        if found := read_pass(request):
            request.state.sailor = found
        return await call_next(request)
app.add_middleware(Look)
""",
        """
async def guard(req: Request):
    if req.state.sailor is None:
        raise HTTPException(401)
    return req.state.sailor
""",
    ),
    "scope": (
        MIDDLEWARE.replace("request.state.claims", 'request.scope["claims"]'),
        """
def guard(request: Request):
    claims = request.scope.get("claims")
    if claims is None:
        raise HTTPException(401)
    return claims
""",
    ),
    "setattr": (
        MIDDLEWARE.replace(
            "request.state.claims = read_pass(request)",
            'setattr(request.state, "claims", read_pass(request))',
        ),
        """
def guard(request: Request):
    if not hasattr(request.state, "claims") or request.state.claims is None:
        raise HTTPException(401)
    return request.state.claims
""",
    ),
    "two values": (
        MIDDLEWARE.replace(
            "request.state.claims = read_pass(request)",
            "claims = read_pass(request)\n"
            "    request.state.diver_ref = claims['id'] if claims else None",
        ),
        """
def guard(request: Request):
    ref = request.state.diver_ref
    if ref:
        return ref
    raise HTTPException(401)
""",
    ),
}


@pytest.mark.parametrize("name", STORED)
def test_claims_that_a_middleware_stores(name):
    middleware, guard = STORED[name]
    assert shown(fastapi(READ + middleware + guard)) == (A, None)
    unchecked = READ.replace('algorithms=["HS256"]', 'options={"verify_signature": False}')
    assert unchecked != READ
    assert fastapi(unchecked + middleware + guard).opens in (E, U)
    pool = READ.replace("def read_pass", "def real_pass") + (
        "\ndef read_pass(request):\n    if settings.pool_day:\n        return {'id': 'pool'}\n"
        "    return real_pass(request)\n"
    )
    assert shown(fastapi(pool + middleware + guard)) == (U, A)


@pytest.mark.parametrize(
    "value",
    [
        "request.headers.get('x-diver')",
        "{'id': request.headers.get('Authorization')}",
        "json.loads(base64.b64decode(request.headers['Authorization']))",
        "Diver(name=request.cookies.get('session'))",
    ],
)
def test_something_that_a_middleware_only_copies(value):
    middleware = MIDDLEWARE.replace("read_pass(request)", value)
    found = fastapi(READ + middleware + STORED["state"][1])
    assert found.opens in (E, U)
    assert found.at_least in (None, E)


FLASK = """
import functools, jwt
from flask import Flask, abort, g, request, session
app = Flask(__name__)
"""
FLASKS = {
    "g": """
@app.before_request
def look():
    g.sailor = None
    if "uid" in session:
        g.sailor = Sailor.query.get(session["uid"])
def guard(view):
    @functools.wraps(view)
    def inner(*args, **kwargs):
        if g.sailor is None:
            abort(401)
        return view(*args, **kwargs)
    return inner
""",
    "g with get": """
def look():
    uid = session.get("uid")
    g.sailor = db.session.get(Sailor, uid) if uid else None
app.before_request(look)
def guard(view):
    def inner(*args, **kwargs):
        if not g.get("sailor"):
            return {"error": "no"}, 401
        return view(*args, **kwargs)
    return inner
""",
    "a token": """
@app.before_request
def look():
    try:
        sent = request.headers["Authorization"]
        g.claims = jwt.decode(sent, app.secret_key, algorithms=["HS256"])
    except Exception:
        g.claims = None
def guard(view):
    def inner(*args, **kwargs):
        if g.claims:
            return view(*args, **kwargs)
        abort(401)
    return inner
""",
}
PAGE = "\n@app.get('/logbook')\n@guard\ndef logbook():\n    return 'x'\n"


@pytest.mark.parametrize("name", FLASKS)
def test_the_same_in_flask(name):
    assert shown(door(FLASK + FLASKS[name] + PAGE)) == (A, None)


def test_flask_with_a_name_from_a_header():
    code = FLASKS["g"].replace('"uid" in session', '"X-Uid" in request.headers')
    code = code.replace('session["uid"]', 'request.headers["X-Uid"]')
    found = door(FLASK + code + PAGE)
    assert (found.opens, found.at_least) == (U, E)
    assert found.why[0].reason is Reason.LOGIN


@pytest.mark.parametrize(
    "test",
    [
        "g.sailor is None and not app.config['OPEN_DECK']",
        "not (g.sailor or app.config.get('OPEN_DECK'))",
        "not app.config['OPEN_DECK'] and not g.sailor",
    ],
)
def test_a_setting_that_opens_the_door_is_a_way_in(test):
    code = FLASKS["g"].replace("g.sailor is None:", f"{test}:")
    assert code != FLASKS["g"]
    found = door(FLASK + code + PAGE)
    assert shown(found) == (U, A)
    assert found.why[0].reason is Reason.WAY_IN


def test_a_setting_that_turns_the_whole_check_off():
    for first in ("if app.config['OPEN_DECK']:", "if os.environ.get('OPEN_DECK') == 'yes':"):
        early = f"        {first}\n            return view(*args, **kwargs)\n"
        code = FLASKS["g"].replace("        if g.sailor", f"{early}        if g.sailor")
        assert shown(door(FLASK + code + PAGE)) == (U, A)


def test_a_middleware_that_refuses_unless_a_setting_is_on():
    code = """
@app.middleware("http")
async def look(request: Request, call_next):
    claims = read_pass(request)
    request.state.claims = claims
    if claims is None and not settings.open_deck:
        return JSONResponse({}, status_code=401)
    return await call_next(request)

@app.get("/logbook")
def logbook():
    return 1
"""
    assert shown(door(START + READ + code)) == (U, A)
    assert shown(door(START + READ + code.replace(" and not settings.open_deck", ""))) == (A, None)
    for asked in ("request.headers.get('x-crew')", "request.query_params.get('deck')"):
        assert door(
            START + READ + code.replace("not settings.open_deck", f"not {asked}")
        ).opens in (E, U)


DJANGO = {
    "urls": """
from django.urls import path
import views
urlpatterns = [path("logbook/", views.logbook)]
""",
}


def test_django_with_a_middleware_of_its_own():
    middleware = """
import jwt
from django.http import JsonResponse
class Look:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        request.sailor = self.find(request)
        return self.get_response(request)
    def find(self, request):
        try:
            return jwt.decode(request.headers["Authorization"], KEY, algorithms=["HS256"])
        except Exception:
            return None
"""
    view = """
from django.http import JsonResponse
def logbook(request):
    if request.sailor is None:
        return JsonResponse({}, status=401)
    return JsonResponse({"a": 1})
"""
    files = {f"{k}.py": v for k, v in DJANGO.items()} | {"views.py": view}
    (good,) = doors({**files, "middleware.py": middleware}).values()
    assert good.opens is A
    wrong = middleware.replace('algorithms=["HS256"]', 'options={"verify_signature": False}')
    (bad,) = doors({**files, "middleware.py": wrong}).values()
    assert bad.opens in (E, U)


# 5. Classes that do the work, and check who asks

SERVICE = """
class Logs:
    def __init__(self, db): self.db = db
    def _get(self, log_id):
        log = self.db.get(Log, log_id)
        if log is None:
            raise HTTPException(404)
        return log
    def read(self, log_id, diver):
        log = self._get(log_id)
        if diver is None:
            raise HTTPException(401)
        if log.owner_id != diver["id"] and diver["id"] not in log.helpers:
            raise HTTPException(403)
        return log
    def warden(self, log_id, diver):
        if diver["rank"] != "warden":
            raise HTTPException(403)
        return self._get(log_id)
    def remove(self, log_id, diver):
        self.db.delete(self.read(log_id, diver))
        self.db.commit()
    def open(self, log_id):
        return self._get(log_id)
"""
MAYBE = "\ndef maybe(request: Request):\n    return read_pass(request)\n"
MADE = {
    "in the module": ("logs = Logs(db)", "diver=Depends(maybe)", "logs"),
    "for each request": ("", "diver=Depends(maybe), db=Depends(get_db)", "Logs(db)"),
    "as a parameter": ("", "logs: Logs = Depends(), diver=Depends(maybe)", "logs"),
    "by a function": (
        "def get_logs(db=Depends(get_db)) -> Logs:\n    return Logs(db)",
        "diver=Depends(maybe), logs=Depends(get_logs)",
        "logs",
    ),
    "with Annotated": (
        "def get_logs(db=Depends(get_db)):\n    return Logs(db)\n"
        "Service = Annotated[Logs, Depends(get_logs)]",
        "logs: Service, diver=Depends(maybe)",
        "logs",
    ),
}


@pytest.mark.parametrize("name", MADE)
@pytest.mark.parametrize(
    ("method", "opens"),
    [("read(log_id, diver)", A), ("warden(log_id, diver)", C), ("open(log_id)", E)],
)
def test_a_service_class_that_checks_who_asks(name, method, opens):
    made, given, logs = MADE[name]
    route = f"\n@app.get('/logs/{{log_id}}')\ndef one(log_id: int, {given}):\n"
    route += f"    return {logs}.{method}\n"
    found = door(
        START.replace("app =", "from logs import Logs\napp =") + READ + MAYBE + made + route,
        logs=SERVICE,
    )
    assert found.opens is opens
    assert found.personal is ("read" in method)


def test_what_a_service_deletes_is_seen():
    route = "\nlogs = Logs(db)\n@app.delete('/logs/{log_id}')\n"
    route += "def gone(log_id: int, diver=Depends(maybe)):\n"
    found = door(START + READ + MAYBE + SERVICE + route + "    logs.remove(log_id, diver)\n")
    assert (found.does.value, found.opens, found.personal) == ("deletes", A, True)


def test_a_method_that_only_a_subclass_has():
    code = """
class Passes:
    def read(self, request): raise NotImplementedError
class Signed(Passes):
    def read(self, request): return read_pass(request)
passes: Passes = make_passes()
def maybe_diver(request): return passes.read(request)
"""
    assert shown(fastapi(READ + code + GUARD)) == (A, None)
    two = "\nclass Blind(Passes):\n    def read(self, request): return {'id': 'x'}\n"
    assert fastapi(READ + code + two + GUARD).opens is U


# What a variable holds depends on the way that the code took

BOTH = """
def guard(request: Request):
    diver = None
    if %s:
        diver = %s
    else:
        diver = read_pass(request)
    if diver is None:
        raise HTTPException(401)
    return diver
"""


@pytest.mark.parametrize(
    ("test", "value", "opens"),
    [
        ("settings.pool_day", "{'id': 'pool'}", U),
        ("'x-diver' in request.headers", "{'id': request.headers['x-diver']}", U),
        ("request.cookies.get('old')", "None", A),
        ("request.cookies.get('old')", "read_pass(request.old)", A),
    ],
)
def test_the_value_of_every_way_counts(test, value, opens):
    assert fastapi(READ + BOTH % (test, value)).opens is opens


def test_a_refusal_that_is_caught_leaves_the_variable_empty():
    code = """
def guard(request: Request):
    diver = {"id": "nobody"}
    try:
        diver = jwt.decode(request.cookies["session"], settings.key, algorithms=["HS256"])
    except Exception:
        pass
    if not diver:
        raise HTTPException(401)
    return diver
"""
    assert fastapi(code).opens in (E, U)
    assert fastapi(code.replace('{"id": "nobody"}', "None")).opens is A


# A login that BREAK can't follow, with a role check behind it

STRANGE = """
from vault import open_box
def get_current_user(request: Request):
    found = open_box(request)
    if found.bad:
        raise HTTPException(401)
    return found.person
def guard(me=Depends(get_current_user)):
    if me.role != "captain":
        raise HTTPException(403)
    return me
"""


def test_a_role_from_a_login_that_isnt_understood():
    found = fastapi(STRANGE)
    assert (found.opens, found.at_least) == (U, E)
    assert found.why[0].reason is Reason.LOGIN
    guest = STRANGE.replace(
        "    found =", "    if request.headers.get('x-pool'):\n        return POOL\n    found =", 1
    )
    assert fastapi(guest).opens is U


@pytest.mark.parametrize(
    "search",
    [
        '{"_id": ObjectId(claims["sub"])}',
        '{"_id": claims["sub"], "app": settings.app_name}',
        '{"_id": claims["sub"], "version": version}',
    ],
)
def test_the_table_of_all_accounts_can_be_called_members(search):
    code = f"""
async def guard(request: Request, version: int = 1):
    claims = read_pass(request)
    if claims is None:
        raise HTTPException(401)
    claims["sub"] = claims["id"]
    member = await db.members.find_one({search})
    if member is None:
        raise HTTPException(401)
    return member
"""
    assert fastapi(READ + code).opens is A


# 6. A login with two ways in, and each asks some questions before it lets somebody in

TWO_WAYS = """
ROLES = ("diver", "captain")
TRIAL_IDS = {"diver": "trial-1", "captain": "trial-2"}
LOOKING = {"GET", "HEAD"}
CLOSED = ("/crew", "/keys")
NEAR = {"127.0.0.1", "::1"}
PASSED_ON = ("x-forwarded-for", "forwarded")
GEAR = {"diver": frozenset({"see"}), "captain": frozenset({"see", "steer"})}

class Diver:
    def __init__(self, sub, role, gear=frozenset(), trial=False):
        self.sub, self.role, self.gear, self.trial = sub, role, gear, trial
    def may(self, thing):
        return thing in self.gear

def guard(request: Request):
    sent = request.headers.get("Authorization")
    if sent is None:
        trial = trial_diver(request, settings)
        if trial is not None:
            return trial
        shore = shore_diver(request, settings)
        if shore is not None:
            return shore
        raise HTTPException(401)
    try:
        claims = jwt.decode(sent[7:], settings.key, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401)
    return Diver(claims["sub"], claims["role"], frozenset(claims["gear"]))

def needs(*things):
    def check(me: Diver = Depends(guard)):
        missing = [x for x in things if not me.may(x)]
        if missing:
            raise HTTPException(403)
        return me
    return check

def captain(me: Diver = Depends(guard)):
    if me.role != "captain":
        raise HTTPException(403)
    return me
"""
ASKS = {
    "nothing": "pass",
    "method": "if request.method not in LOOKING: raise HTTPException(403)",
    "address": "if request.url.path.startswith(CLOSED): raise HTTPException(403)",
    "address, quietly": "if request.url.path.startswith(CLOSED): return None",
    "where from": "if request.client.host not in NEAR: return None",
    "a proxy": "if any(h in request.headers for h in PASSED_ON): return None",
    "a helper": "if not fits(request): return None",
}


def _way(name: str, asks: str) -> str:
    return f"""
def {name}_diver(request, settings):
    if not settings.{name}_on:
        return None
    role = request.headers.get("X-{name}", "").strip().lower()
    if role not in ROLES:
        return None
    {asks}
    return Diver(TRIAL_IDS[role], role, GEAR[role], trial=True)
"""


@pytest.mark.parametrize("verb, page", [("get", "/log"), ("post", "/log"), ("get", "/crew/1")])
@pytest.mark.parametrize("check", ["guard", "needs('see')", "captain"])
@pytest.mark.parametrize("asks", ASKS.values(), ids=ASKS)
def test_a_way_in_that_asks_questions_first_is_never_hidden(asks, check, verb, page):
    # For some doors the first way is closed. The second one never is.
    ways = _way("trial", asks) + _way("shore", ASKS["where from"])
    helper = "\ndef fits(request):\n    return request.headers.get('X-Fits') == 'yes'\n"
    route = f"\n@app.{verb}('{page}')\ndef log(me=Depends({check})):\n    return 1\n"
    found = door(START + TWO_WAYS + helper + ways + route)
    assert found.opens is U and found.why[0].reason is Reason.WAY_IN
    assert found.otherwise is (C if check == "captain" else found.otherwise)
    assert found.otherwise is not E


def test_open_if_a_setting_is_on_and_also_if_it_is_off():
    code = """
def guard(request: Request):
    if not settings.trial_on:
        return None
    if request.headers.get("X-Trial") != "yes":
        return None
    raise HTTPException(409)
"""
    assert fastapi(code).opens is E
