"""Small things that let more people in than it seems: a spare key in the code, a login that is
swapped for another one, and a yes-or-no field that is about anything but a role."""

from pathlib import Path

import pytest

from breaksec.doors import Door, Opens, Reason, python
from breaksec.models import Repo

E, A, C, U = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE

START = """
import hmac, os, secrets
from os import environ, getenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from flask_login import current_user
app = FastAPI()
def get_current_user(request: Request):
    diver = db.query(User).filter(User.id == request.session["user_id"]).first()
    if diver is None:
        raise HTTPException(401)
    return diver
"""


def door(code: str, files: dict[str, str] | None = None) -> Door:
    (found,) = python.check(Repo(Path(), {"main.py": START + code} | (files or {})))
    return found


# A key with a spare value: whoever reads the code knows it.

WITH_KEY = """
{before}
@app.delete("/tanks")
def drain(x_api_key: str = Header()):
    if {test}:
        raise HTTPException(403)
    db.query(Tank).delete()
"""
TESTS = [
    "x_api_key != {}",
    "not hmac.compare_digest(x_api_key, {})",
    "not secrets.compare_digest(x_api_key.encode(), {}.encode())",
]
SPARE = [
    'os.getenv("API_KEY", "dev")',
    'os.environ.get("API_KEY", "dev")',
    'getenv("API_KEY", default="dev")',
    '(os.getenv("API_KEY") or "dev")',
    '(os.environ["API_KEY"] if "API_KEY" in os.environ else "dev")',
]
SAFE = [
    'os.getenv("API_KEY")',
    'os.environ["API_KEY"]',
    'environ.get("API_KEY", None)',
    "settings.API_KEY",
]


@pytest.mark.parametrize("test", TESTS)
@pytest.mark.parametrize("key", SPARE)
def test_a_spare_key_in_the_code_is_a_second_way_in(test, key):
    for before, name in (("", key), (f"API_KEY = {key}", "API_KEY")):
        found = door(WITH_KEY.format(before=before, test=test.format(name)))
        assert (found.opens, found.otherwise) == (U, C)
        assert [x.reason for x in found.why] == [Reason.WAY_IN]


@pytest.mark.parametrize("test", TESTS)
@pytest.mark.parametrize("key", SAFE)
def test_a_key_without_a_spare(test, key):
    for before, name in (("", key), (f"API_KEY = {key}", "API_KEY")):
        assert door(WITH_KEY.format(before=before, test=test.format(name))).opens is C


def test_a_spare_key_in_a_variable_or_another_file():
    code = WITH_KEY.format(before="from config import API_KEY", test="x_api_key != API_KEY")
    files = {"config.py": "import os\nAPI_KEY = os.getenv('API_KEY', 'dev')\n"}
    assert door(code, files).otherwise is C
    code = code.replace("    if", "    wanted = os.getenv('API_KEY', 'dev')\n    if", 1)
    assert door(code.replace("!= API_KEY", "!= wanted")).otherwise is C


def test_a_list_of_keys_and_a_spare_with_a_name():
    keys = 'KEYS = os.getenv("API_KEYS", "dev").split(",")'
    assert door(WITH_KEY.format(before=keys, test="x_api_key not in KEYS")).otherwise is C
    keys = 'KEYS = os.environ["API_KEYS"].split(",")'
    assert door(WITH_KEY.format(before=keys, test="x_api_key not in KEYS")).opens is C
    named = 'SPARE = "dev"\nAPI_KEY = os.getenv("API_KEY", SPARE)'
    assert door(WITH_KEY.format(before=named, test="x_api_key != API_KEY")).otherwise is C


@pytest.mark.parametrize("sent", ["request.headers.get('x-api-key', 'none')", "(x_key or 'none')"])
def test_what_stands_for_a_missing_header_is_no_spare_key(sent):
    code = WITH_KEY.format(before="", test=f"{sent} != os.environ['API_KEY']")
    code = code.replace("x_api_key: str", "request: Request, x_key: str")
    assert door(code).opens is C


# app.dependency_overrides

OVERRIDDEN = """
def pool_diver():
    return User(id=1)
{switch}
@app.delete("/tanks")
def drain(me=Depends(get_current_user)):
    db.query(Tank).delete()
"""
SWITCHES = [
    "if os.getenv('POOL_DAY'):\n    app.dependency_overrides[get_current_user] = pool_diver",
    "app.dependency_overrides[get_current_user] = lambda: User(id=1)",
    "app.dependency_overrides = {get_current_user: pool_diver}",
    "app.dependency_overrides.update({get_current_user: pool_diver})",
]


@pytest.mark.parametrize("switch", SWITCHES)
def test_a_login_that_is_swapped_for_another_one(switch):
    found = door(OVERRIDDEN.format(switch=switch))
    assert (found.opens, found.otherwise) == (U, A)
    assert [x.reason for x in found.why] == [Reason.WAY_IN]


def test_a_role_on_top_of_a_swapped_login():
    code = OVERRIDDEN.format(switch=SWITCHES[0]).replace(
        "    db.query", "    if me.role != 'admin': raise HTTPException(403)\n    db.query"
    )
    assert (door(code).opens, door(code).otherwise) == (U, C)


def test_a_login_that_is_only_swapped_in_tests():
    swap = "from main import app, get_current_user\n" + SWITCHES[1]
    paths = ["tests/conftest.py", "tests/test_tanks.py", "conftest.py", "test_tanks.py"]
    paths += ["app/tests/test_tanks.py", "backend/app/tests/api/helpers.py", "app/tanks_test.py"]
    for path in paths:
        assert door(OVERRIDDEN.format(switch=""), {path: swap}).opens is A, path
    for path in ("app/contests/setup.py", "app/latest.py", "app/testing_day.py"):  # the app itself
        assert door(OVERRIDDEN.format(switch=""), {path: swap}).opens is U, path
    for other in ("update(tanks)", "app.dependency_overrides.update(tanks)", "x = {**tanks}"):
        assert door(OVERRIDDEN.format(switch=other)).opens is A
    other = "app.dependency_overrides[get_db] = lambda: None"
    assert door(OVERRIDDEN.format(switch=other)).opens is A


# Which details of a visitor are a role?


@pytest.mark.parametrize(
    "field",
    ["is_trial", "is_adult", "is_human", "accepted_terms", "has_accepted_terms", "is_over_18"]
    + ["terms_accepted", "agreed_to_rules", "is_new", "is_online", "is_old_enough"],
)
def test_a_detail_that_says_nothing_about_a_role(field):
    code = """
@app.delete("/tanks")
def drain(me=Depends(get_current_user)):
    if not me.FIELD:
        raise HTTPException(403)
    db.query(Tank).delete()
""".replace("FIELD", field)
    assert door(code).opens is A


@pytest.mark.parametrize(
    "field", ["is_warden", "is_admin", "is_trial_admin", "can_accept", "staff"]
)
def test_a_detail_that_is_a_role(field):
    code = """
@app.delete("/tanks")
def drain(me=Depends(get_current_user)):
    if not me.FIELD:
        raise HTTPException(403)
    db.query(Tank).delete()
""".replace("FIELD", field)
    assert door(code).opens is C


@pytest.mark.parametrize(
    "use",
    ["if ready:", "if not ready:", "if os.getenv(ready):", "if ready == 'x':", "if ready and me:"]
    + ["if me.role != ready:", "if me.id in ready:", "for x in ready:", "if check(ready):"],
)
def test_a_variable_that_is_announced_without_a_value(use):
    """`ready: bool` gives it no value, and must not stop the check of all Python code."""
    code = f"""
@app.delete("/tanks")
def drain(me=Depends(get_current_user)):
    ready: bool
    {use}
        raise HTTPException(403)
    db.query(Tank).delete()
"""
    assert door(code).opens in (A, C, U)


def test_an_announcement_does_not_change_the_variable():
    code = """
@app.delete("/tanks")
def drain(me=Depends(get_current_user)):
    captain = me.role == "captain"
    captain: bool
    if not captain:
        raise HTTPException(403)
    db.query(Tank).delete()
"""
    assert door(code).opens is C
