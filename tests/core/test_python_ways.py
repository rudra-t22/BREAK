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
