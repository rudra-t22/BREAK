"""Python apps: every way in to a route, and checks that prove less than they seem to."""

from pathlib import Path

import pytest

from breaksec.checks.python import t01_access
from breaksec.doors import python
from breaksec.models import Repo


def repo(files: dict[str, str]) -> Repo:
    return Repo(Path(), files)


def opens(files: dict[str, str]) -> dict[str, str]:
    """name of the door -> who can open it"""
    return {d.name: str(d.opens) for d in python.check(repo(files))}


def admin_findings(files: dict[str, str]) -> list[int]:
    found = t01_access.check(repo(files))
    return [f.line for f in found if f.rule_id == "breaksec.t01.python-unprotected-admin"]


# One router, two ways in

FASTAPI = """
from fastapi import FastAPI, APIRouter, Depends
from auth import require_admin
app = FastAPI()
r = APIRouter()
@r.delete("/x")
def wipe(db=Depends(get_db)):
    db.query(User).delete(); db.commit()
"""
AUTH = """
from fastapi import HTTPException, Depends
def require_admin(user=Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(403)
"""
GUARDED = 'app.include_router(r, prefix="/admin", dependencies=[Depends(require_admin)])\n'
OPEN_WAY = 'app.include_router(r, prefix="/open")\n'


@pytest.mark.parametrize("mounts", [GUARDED + OPEN_WAY, OPEN_WAY + GUARDED])
def test_fastapi_router_included_twice_has_two_doors(mounts):
    files = {"main.py": FASTAPI + mounts, "auth.py": AUTH}
    assert opens(files) == {"DELETE /admin/x": "certain", "DELETE /open/x": "everyone"}
    assert admin_findings(files)


def test_fastapi_router_guarded_on_both_ways_is_quiet():
    again = GUARDED.replace("/admin", "/api/admin")
    files = {"main.py": FASTAPI + GUARDED + again, "auth.py": AUTH}
    assert opens(files) == {"DELETE /admin/x": "certain", "DELETE /api/admin/x": "certain"}
    assert not admin_findings(files)


FLASK = """
from flask import Flask, Blueprint, session, abort
app = Flask(__name__)
bp = Blueprint("a", __name__)
def need_admin():
    if session.get("role") != "admin":
        abort(403)
@bp.post("/w")
def w():
    db.session.query(User).delete(); db.session.commit()
    return "ok"
adm = Blueprint("b", __name__)
adm.before_request(need_admin)
adm.register_blueprint(bp, url_prefix="/x")
app.register_blueprint(adm, url_prefix="/admin")
"""


def test_flask_blueprint_registered_twice_has_two_doors():
    files = {"app.py": FLASK + 'app.register_blueprint(bp, url_prefix="/open", name="o")\n'}
    assert opens(files) == {"POST /admin/x/w": "certain", "POST /open/w": "everyone"}


def test_a_router_of_a_router_gets_every_way():
    main = (
        FASTAPI
        + "a = APIRouter()\n"
        + 'a.include_router(r, prefix="/a")\n'
        + 'app.include_router(a, prefix="/1", dependencies=[Depends(require_admin)])\n'
        + 'app.include_router(a, prefix="/2")\n'
    )
    files = {"main.py": main, "auth.py": AUTH}
    assert opens(files) == {"DELETE /1/a/x": "certain", "DELETE /2/a/x": "everyone"}


def test_too_many_ways_are_said_and_not_followed_for_ever():
    lines = ["from fastapi import FastAPI, APIRouter", "app = FastAPI()", "r0 = APIRouter()"]
    for i in range(1, 13):
        lines.append(f"r{i} = APIRouter()")
        lines += [f'r{i}.include_router(r{i - 1}, prefix="/{k}")' for k in "abc"]
    lines += ["app.include_router(r12)", '@r0.delete("/x")', "def x(): db.query(User).delete()"]
    files = {"main.py": "\n".join(lines)}
    assert 0 < len(python.check(repo(files))) <= 30
    assert any("NOT CHECKED" in note for note in python.not_checked(repo(files)))


def test_django_addresses_included_twice_are_both_there():
    files = {
        "proj/urls.py": (
            "from django.urls import path, include\n"
            'urlpatterns = [path("a/", include("shop.urls")), path("b/", include("shop.urls"))]\n'
        ),
        "shop/urls.py": (
            "from django.urls import path\nfrom shop import views\n"
            'urlpatterns = [path("x", views.x)]\n'
        ),
        "shop/views.py": "def x(request):\n    Boat.objects.all().delete()\n",
    }
    assert set(opens(files)) == {"/a/x", "/b/x"} or set(opens(files)) == {
        "POST /a/x",
        "POST /b/x",
    }


# A token whose signature nobody checks

HEAD = """
from fastapi import FastAPI, Depends, Header, HTTPException
import jwt
app = FastAPI()
"""
ADMIN_ROUTE = """
@app.delete("/admin/users")
def wipe(who=Depends(dep), db=Depends(get_db)):
    db.query(User).delete(); db.commit()
"""
ROLE_CHECK = """
def dep(authorization: str = Header()):
    p = DECODE
    if p["role"] != "admin":
        raise HTTPException(403)
    return p
"""
UNCHECKED = [
    'jwt.decode(authorization, options={"verify_signature": False})',
    'jwt.decode(authorization, KEY, algorithms=["HS256"], options={"verify_signature": False})',
    "jwt.decode(authorization, verify=False)",
    "jwt.decode(authorization, KEY, False)",
    "jwt.decode(authorization, options=dict(verify_signature=False))",
    "jwt.decode(authorization, options=NO_CHECK)",
    "jwt.decode(authorization, options=LATER)",
    'jwt.decode(authorization, options={**NO_CHECK, "verify_exp": True})',
]
OPTIONS = 'NO_CHECK = {"verify_signature": False}\nLATER = {}\nLATER["verify_signature"] = False\n'
CHECKED = [
    'jwt.decode(authorization, KEY, algorithms=["HS256"])',
    'jwt.decode(authorization, KEY, algorithms=["HS256"], options={"verify_exp": False})',
    'jwt.decode(authorization, KEY, algorithms=["HS256"], options={"verify_signature": True})',
    "jwt.decode(authorization, KEY, verify=True)",
]


def token_app(decode: str, more: str = "") -> dict[str, str]:
    return {"main.py": HEAD + OPTIONS + ROLE_CHECK.replace("DECODE", decode) + more + ADMIN_ROUTE}


@pytest.mark.parametrize("decode", UNCHECKED)
def test_a_token_without_signature_check_proves_nothing(decode):
    assert opens(token_app(decode))["DELETE /admin/users"] in ("unsure", "everyone")
    assert admin_findings(token_app(decode))


@pytest.mark.parametrize("decode", CHECKED)
def test_a_checked_token_still_counts(decode):
    assert opens(token_app(decode))["DELETE /admin/users"] == "certain"
    assert not admin_findings(token_app(decode))


def test_options_that_break_cannot_read_are_not_sure():
    files = token_app("jwt.decode(authorization, KEY, options=settings.JWT_OPTIONS)")
    assert opens(files)["DELETE /admin/users"] == "unsure"


def test_reading_the_header_first_and_then_checking_is_fine():
    decode = 'jwt.decode(authorization, keys[h["kid"]], algorithms=["RS256"])'
    files = token_app(decode)
    files["main.py"] = files["main.py"].replace(
        "    p = ", "    h = jwt.decode(authorization, verify=False)\n    p = "
    )
    assert opens(files)["DELETE /admin/users"] == "certain"
    assert not admin_findings(files)


USER_FROM_HEADER = """
def get_current_user(authorization: str = Header(), db=Depends(get_db)):
    payload = jwt.decode(authorization, options={"verify_signature": False})
    user = db.get(User, payload["sub"])
    if not user:
        raise HTTPException(401)
    return user

def dep(user=Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(403)
    return user
"""


def test_a_user_looked_up_from_an_unchecked_token_is_not_the_visitor():
    files = {"main.py": HEAD + USER_FROM_HEADER + ADMIN_ROUTE}
    assert opens(files)["DELETE /admin/users"] in ("unsure", "everyone")
    assert admin_findings(files)


def test_flask_unchecked_token_in_a_decorator_and_in_the_route():
    code = """
from flask import Flask, request, abort
from functools import wraps
import jwt
app = Flask(__name__)
def admin_required(f):
    @wraps(f)
    def inner(*a, **k):
        data = jwt.decode(request.headers["Authorization"], options={"verify_signature": False})
        if data["role"] != "admin":
            abort(403)
        return f(*a, **k)
    return inner
@app.post("/admin/a")
@admin_required
def a():
    db.session.query(User).delete(); db.session.commit()
@app.post("/admin/b")
def b():
    data = jwt.decode(request.headers["Authorization"], verify=False)
    if data["role"] != "admin":
        abort(403)
    db.session.query(User).delete(); db.session.commit()
"""
    found = opens({"app.py": code})
    assert found["POST /admin/a"] == "unsure"
    assert found["POST /admin/b"] == "everyone"
    assert len(admin_findings({"app.py": code})) == 2


@pytest.mark.parametrize("where", ["APIRouter(dependencies=[Depends(dep)])", "APIRouter()"])
def test_a_router_guard_that_reads_an_unchecked_token_is_none(where):
    router = f'r = {where}\n@r.delete("/admin/x")\ndef x(db=Depends(get_db)):\n'
    router += "    db.query(User).delete()\n"
    more = "" if "dep" in where else ", dependencies=[Depends(dep)]"
    code = HEAD.replace("FastAPI,", "FastAPI, APIRouter,")
    code += ROLE_CHECK.replace("DECODE", "jwt.decode(authorization, verify=False)")
    files = {"main.py": code + router + f"app.include_router(r{more})\n"}
    assert admin_findings(files)
    assert not admin_findings({"main.py": files["main.py"].replace("verify=False", "KEY")})


# Checks in the Python form of the reviewer's JavaScript findings


FLASK_CHECKS = """
from flask import Flask, request, session, abort, redirect
from contextlib import suppress
app = Flask(__name__)
def need_admin():
    if session.get("role") != "admin":
        abort(403)
@app.post("/x")
def x():
BODY
    db.session.query(User).delete(); db.session.commit()
"""


@pytest.mark.parametrize(
    "body",
    [
        "    if DEBUG:\n        need_admin()",
        "    request.args.get('strict') and need_admin()",
        "    need_admin() if DEBUG else None",
        "    with suppress(Exception):\n        need_admin()",
        "    try:\n        need_admin()\n    except Exception:\n        pass",
        "    if session.get('role') != 'admin':\n        redirect('/login')",
        "    user = User.query.get(request.json['user_id'])\n"
        "    if user.role != 'admin':\n        abort(403)",
        "    user = db.session.get(User, request.headers['X-User-Id'])\n"
        "    if not user.is_admin:\n        abort(403)",
        "    if request.json['role'] != 'admin':\n        abort(403)",
    ],
)
def test_a_check_that_does_not_cover_the_door_proves_nothing(body):
    found = opens({"app.py": FLASK_CHECKS.replace("BODY", body)})["POST /x"]
    assert found in ("everyone", "unsure")


@pytest.mark.parametrize(
    "body",
    [
        "    need_admin()",
        "    with db.session.begin():\n        need_admin()",
        "    try:\n        need_admin()\n    finally:\n        log.info('x')",
    ],
)
def test_a_check_that_always_runs_still_counts(body):
    assert opens({"app.py": FLASK_CHECKS.replace("BODY", body)})["POST /x"] == "certain"


@pytest.mark.parametrize(
    "line",
    [
        "from app.missing import admin_required",
        "from .missing import admin_required",
    ],
)
def test_a_local_guard_whose_code_is_not_there_is_not_sure(line):
    code = f"""
from flask import Flask
{line}
app = Flask(__name__)
@app.post("/x")
@admin_required
def x():
    db.session.query(User).delete(); db.session.commit()
"""
    assert opens({"app/__init__.py": "", "app/main.py": code})["POST /x"] == "unsure"


def test_a_guard_of_a_library_keeps_its_name():
    code = """
from django.urls import path
from django.contrib.admin.views.decorators import staff_member_required
@staff_member_required
def x(request):
    Boat.objects.all().delete()
urlpatterns = [path("x", x)]
"""
    assert list(opens({"app/urls.py": code}).values()) == ["certain"]


def test_a_local_dependency_whose_code_is_not_there_gives_no_visitor():
    code = """
from fastapi import FastAPI, Depends, HTTPException
from app.missing import get_current_user
app = FastAPI()
@app.delete("/x")
def x(user=Depends(get_current_user), db=Depends(get_db)):
    if user.role != "admin":
        raise HTTPException(403)
    db.query(User).delete(); db.commit()
"""
    assert opens({"app/__init__.py": "", "app/main.py": code})["DELETE /x"] != "certain"


@pytest.mark.parametrize(
    "view",
    [
        "class X(StaffRequiredMixin, View):\n    def post(self, request):\n",
        "class X(APIView):\n    permission_classes = [IsAdminUser]\n    def post(self, request):\n",
    ],
)
def test_a_local_mixin_or_permission_whose_code_is_not_there_is_not_sure(view):
    code = f"""
from django.urls import path
from django.views import View
from rest_framework.views import APIView
from app.missing import StaffRequiredMixin, IsAdminUser
{view}        Boat.objects.all().delete()
urlpatterns = [path("x", X.as_view())]
"""
    assert list(opens({"app/__init__.py": "", "app/urls.py": code}).values()) == ["unsure"]


# A token that is read without any check of who signed it

BY_HAND = """
def read(token):
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))
"""
UNSIGNED = [
    "p = jwt.get_unverified_claims(authorization)",
    "p = jose.jwt.get_unverified_claims(authorization)",
    "p = get_unverified_claims(authorization)",
    "p = jwt.get_unverified_header(authorization)",
    'p = json.loads(base64.b64decode(authorization.split(".")[1]))',
    'p = json.loads(base64.urlsafe_b64decode(authorization.split(".")[1] + "=="))',
    '_, body, _ = authorization.split(".")\n    p = json.loads(base64.b64decode(body))',
    "p = read(authorization)",
]


def read_app(lines: str, dependency: str = ROLE_CHECK) -> dict[str, str]:
    code = HEAD + "import base64, json\n" + BY_HAND
    code += dependency.replace("p = DECODE", lines) + ADMIN_ROUTE
    return {"main.py": code}


@pytest.mark.parametrize("lines", UNSIGNED)
def test_a_token_that_nobody_checked_proves_nothing(lines):
    assert opens(read_app(lines))["DELETE /admin/users"] in ("unsure", "everyone")
    assert admin_findings(read_app(lines))


@pytest.mark.parametrize("lines", UNSIGNED[:1] + UNSIGNED[4:])
def test_a_user_found_with_such_a_token_is_not_the_visitor(lines):
    dependency = USER_FROM_HEADER.replace(
        'payload = jwt.decode(authorization, options={"verify_signature": False})',
        lines.replace("p = ", "payload = "),
    )
    assert opens(read_app(lines, dependency))["DELETE /admin/users"] in ("unsure", "everyone")
    assert admin_findings(read_app(lines, dependency))


HEADER_FIRST = "h = jwt.get_unverified_header(authorization)\n    "
BY_PARTS = 'h = json.loads(base64.b64decode(authorization.split(".")[0]))\n    '
VERIFIED = [
    HEADER_FIRST + 'p = jwt.decode(authorization, keys[h["kid"]], algorithms=["RS256"])',
    BY_PARTS + 'p = jwt.decode(authorization, keys[h["kid"]], algorithms=["RS256"])',
    HEADER_FIRST + 'p = verify_with_key(authorization, keys[h["kid"]])',
    HEADER_FIRST + 'p = decode_access(authorization, keys[h["kid"]])',
    'head, body, sig = authorization.split(".")\n'
    "    if not hmac.compare_digest(sign(head, body), sig):\n"
    "        raise HTTPException(401)\n"
    "    p = json.loads(base64.b64decode(body))",
]
HELPER = """
def decode_access(token, key):
    return jwt.decode(token, key, algorithms=["RS256"])


def verify_with_key(token, key):
    return jwt.decode(token, key, algorithms=["RS256"])
"""


@pytest.mark.parametrize("lines", VERIFIED)
def test_reading_a_part_first_and_then_really_checking_stays_a_proof(lines):
    files = read_app(lines)
    files["main.py"] = files["main.py"].replace("def read(token):", HELPER + "def read(token):")
    assert opens(files)["DELETE /admin/users"] == "certain"
    assert not admin_findings(files)


def test_other_base64_is_no_token():
    lines = 'name = base64.b64decode(authorization.split(",")[1])\n    p = check(name)'
    assert not admin_findings(read_app(lines))
