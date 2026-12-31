"""@login_required and IsAuthenticated believe the code of the app that says who the visitor is.

So BREAK reads that code: does it also let somebody in who never logged in?"""

from pathlib import Path

import pytest

from breaksec.doors import Door, Opens, Reason, python
from breaksec.models import Repo

E, A, C, U = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE
WAY_IN = Reason.WAY_IN


def doors(files: dict[str, str]) -> dict[str, Door]:
    return {d.name: d for d in python.check(Repo(Path(), files))}


def seen(found: Door) -> tuple:
    """All that BREAK says about it, with every reason"""
    return found.opens, found.otherwise, [w.reason for w in found.why]


GUEST = (U, A, [WAY_IN])
LOGIN = (A, None, [])

# Django REST framework

VIEWS = """
from rest_framework.views import APIView
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny, IsAdminUser, IsAuthenticated
from rest_framework.authentication import SessionAuthentication, TokenAuthentication
from .passes import PassAuth
class Logbook(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request): return Response(1)
    def post(self, request): return Response(1)
"""
URLS = """
from django.urls import path
from . import views
urlpatterns = [path("log/", views.Logbook.as_view())]
"""
PASSES = """
from django.conf import settings
from django.contrib.auth.models import AnonymousUser, User
from django.core import signing
from rest_framework.authentication import BaseAuthentication, TokenAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import SAFE_METHODS
"""
REAL = """
        sent = request.headers.get("Authorization", "")
        if not sent:
            return None
        try:
            data = signing.loads(sent, salt="pass", max_age=3600)
        except signing.BadSignature:
            raise AuthenticationFailed("no")
        diver = User.objects.filter(pk=data["uid"]).first()
        if diver is None:
            raise AuthenticationFailed("no")
        return diver, sent
"""
DEFAULT = 'REST_FRAMEWORK = {"DEFAULT_AUTHENTICATION_CLASSES": ["club.passes.PassAuth"]}\n'


def rest(passes: str, views: str = VIEWS, settings: str = DEFAULT) -> dict[str, Door]:
    return doors(
        {
            "club/__init__.py": "",
            "club/settings.py": settings,
            "club/passes.py": PASSES + passes,
            "club/views.py": views,
            "club/urls.py": URLS,
        }
    )


def pass_auth(before: str, more: str = "") -> str:
    head = "\nclass PassAuth(BaseAuthentication):\n    def authenticate(self, request):\n"
    return head + "".join(f"        {line}\n" for line in before.splitlines()) + REAL + more


GUESTS = {
    "a setting": "if settings.POOL_DAY:\n    return User.objects.get(username='pool'), None",
    "a setting that is off": "if not settings.LOCKED:\n    return POOL_DIVER, None",
    "a header": "if request.headers.get('X-Pool'):\n    return User.objects.first(), None",
    "always, without a pass": "if 'Authorization' not in request.headers:\n    return POOL, None",
    "made here": "if settings.POOL_DAY:\n    d = User(username='pool')\n    return (d, 'pool')",
    "a fallback": "if settings.POOL_DAY:\n    d, _ = User.objects.get_or_create(username='p')\n"
    "    return d, None",
    "a helper": "if not request.headers.get('Authorization'):\n    return self._pool(request)",
}
HELPER = """
    def _pool(self, request):
        if not settings.POOL_DAY or request.headers.get("X-Net"):
            return None
        return User.objects.get(username="pool"), None
"""


@pytest.mark.parametrize("before", GUESTS.values(), ids=GUESTS)
def test_an_authentication_class_that_makes_up_a_visitor(before):
    found = rest(pass_auth(before, HELPER))
    assert [seen(d) for d in found.values()] == [GUEST, GUEST]
    lines = (PASSES + pass_auth(before, HELPER)).splitlines()
    assert "return" in lines[found["GET /log/"].why[0].line - 1]


NOBODY = {
    "nothing": "pass",
    "None": "if settings.POOL_DAY:\n    return None",
    "AnonymousUser": "if not request.headers.get('Authorization'):\n"
    "    return AnonymousUser(), None",
    "no user": "if settings.POOL_DAY:\n    return None, None",
    "refused": "if settings.POOL_DAY:\n    raise AuthenticationFailed('closed')",
}


@pytest.mark.parametrize("before", NOBODY.values(), ids=NOBODY)
def test_an_answer_that_is_nobody_is_no_way_in(before):
    assert [seen(d) for d in rest(pass_auth(before)).values()] == [LOGIN, LOGIN]


def test_a_way_in_that_is_only_for_looking():
    helper = HELPER.replace("request.headers.get('X-Net')", "x").replace(
        'request.headers.get("X-Net")', "request.method not in SAFE_METHODS"
    )
    found = rest(pass_auth(GUESTS["a helper"], helper))
    assert seen(found["GET /log/"]) == GUEST
    assert seen(found["POST /log/"]) == LOGIN


POOL = pass_auth(GUESTS["a setting"])
PLACES = {
    "in the view": (POOL, "    authentication_classes = [PassAuth]\n", ""),
    "one of several": (POOL, "    authentication_classes = (TokenAuthentication, PassAuth)\n", ""),
    "inherited": (
        POOL.replace("class PassAuth(", "class Base(") + "class PassAuth(Base): pass\n",
        "",
        DEFAULT,
    ),
    "above the library's": (
        """
class PassAuth(TokenAuthentication):
    def authenticate(self, request):
        found = super().authenticate(request)
        if found is None and settings.POOL_DAY:
            return User.objects.get(username="pool"), None
        return found
""",
        "",
        DEFAULT,
    ),
    "only the part about the token": (
        """
class PassAuth(TokenAuthentication):
    def authenticate_credentials(self, key):
        if key == "pool":
            return User.objects.get(username="pool"), None
        return super().authenticate_credentials(key)
""",
        "",
        DEFAULT,
    ),
}


@pytest.mark.parametrize("passes, line, settings", PLACES.values(), ids=PLACES)
def test_where_the_authentication_class_stands(passes, line, settings):
    views = VIEWS.replace("    permission_classes", line + "    permission_classes", 1)
    assert seen(rest(passes, views, settings)["GET /log/"]) == GUEST


def test_another_view_with_its_own_login_has_no_way_in():
    line = "    authentication_classes = [TokenAuthentication]\n    permission_classes"
    views = VIEWS.replace("    permission_classes", line, 1)
    assert seen(rest(POOL, views)["GET /log/"]) == LOGIN


def test_a_view_that_is_a_function():
    view = """
@api_view(["GET"])
@authentication_classes([PassAuth])
@permission_classes([IsAuthenticated])
def log(request): return Response(1)
"""
    urls = URLS.replace("views.Logbook.as_view()", "views.log")
    files = {
        "club/passes.py": PASSES + POOL,
        "club/views.py": VIEWS + view,
        "club/urls.py": urls,
        "club/__init__.py": "",
    }
    assert seen(doors(files)["GET /log/"]) == GUEST
    files["club/views.py"] = VIEWS + view.replace("[PassAuth]", "[TokenAuthentication]")
    assert seen(doors(files)["GET /log/"]) == LOGIN
    files["club/views.py"] = VIEWS + view.replace("IsAuthenticated", "AllowAny")
    assert seen(doors(files)["GET /log/"]) == (E, None, [])


def test_the_way_in_also_counts_for_checks_of_a_role_and_of_the_owner():
    admin = VIEWS.replace("[IsAuthenticated]\n", "[IsAdminUser]\n")
    assert seen(rest(POOL, admin)["GET /log/"]) == (U, C, [WAY_IN])
    own = """
class IsMine(BasePermission):
    def has_permission(self, request, view): return request.user.is_authenticated
"""
    mine = VIEWS.replace("class Logbook", own + "class Logbook").replace(
        "[IsAuthenticated]\n", "[IsMine]\n"
    )
    assert seen(rest(POOL, mine)["GET /log/"]) == GUEST


def test_a_token_that_nobody_checked():
    passes = """
import jwt
class PassAuth(BaseAuthentication):
    def authenticate(self, request):
        sent = request.headers.get("Authorization")
        if not sent:
            return None
        data = jwt.decode(sent, options={"verify_signature": False})
        return User.objects.get(pk=data["sub"]), None
"""
    assert seen(rest(passes)["GET /log/"]) == (U, None, [Reason.UNCHECKED])


# Django

SITE = """
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.mixins import LoginRequiredMixin
@login_required
def log(request): return HttpResponse(1)
@permission_required("club.close")
def close(request): return HttpResponse(1)
def own(request):
    if not request.user.is_authenticated:
        return redirect("/login")
    return HttpResponse(1)
class Boats(LoginRequiredMixin, ListView):
    model = Boat
"""
SITE_URLS = """
from django.urls import path
from . import views
urlpatterns = [path("log/", views.log), path("close/", views.close), path("own/", views.own),
    path("boats/", views.Boats.as_view())]
"""


def site(code: str, settings: str) -> list[tuple]:
    start = "from django.conf import settings\nfrom django.contrib.auth.models import *\n"
    files = {
        "club/__init__.py": "",
        "club/settings.py": settings,
        "club/entry.py": start + code,
        "club/views.py": SITE,
        "club/urls.py": SITE_URLS,
    }
    found = doors(files)
    names = [
        f"{verb}/{page}/" for page in ("log", "close", "own", "boats") for verb in ("GET ", "")
    ]
    return [seen(found[name]) for name in names if name in found]


BACKEND = 'AUTHENTICATION_BACKENDS = ["club.entry.Entry"]\n'
MIDDLEWARE = 'MIDDLEWARE = ["django.middleware.common.CommonMiddleware", "club.entry.{}"]\n'
WAYS = {
    "a backend": (
        BACKEND,
        """
class Entry(ModelBackend):
    def authenticate(self, request, username=None, password=None):
        if settings.POOL_DAY and username == "pool":
            return User.objects.get(username="pool")
        return super().authenticate(request, username=username, password=password)
""",
    ),
    "a backend of its own": (
        BACKEND,
        """
class Entry(BaseBackend):
    def authenticate(self, request, username=None, password=None):
        diver = User.objects.filter(username=username).first()
        if settings.POOL_DAY:
            return diver
        if diver and diver.check_password(password):
            return diver
        return None
""",
    ),
    "middleware": (
        MIDDLEWARE.format("PoolMiddleware"),
        """
class PoolMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        if settings.POOL_DAY and not request.user.is_authenticated:
            request.user = User.objects.get(username="pool")
        return self.get_response(request)
""",
    ),
    "old middleware": (
        MIDDLEWARE.format("PoolMiddleware"),
        """
class PoolMiddleware(MiddlewareMixin):
    def process_request(self, request):
        if request.user.is_anonymous:
            request.user = User.objects.get(username="pool")
""",
    ),
    "a function": (
        MIDDLEWARE.format("pool_day"),
        """
def pool_day(get_response):
    def middleware(request):
        if request.user.is_anonymous and settings.POOL_DAY:
            request.user = SimpleLazyObject(lambda: User.objects.get(username="pool"))
        return get_response(request)
    return middleware
""",
    ),
    "a backend that also takes a switch for the password": (
        BACKEND,
        """
class Entry(BaseBackend):
    def authenticate(self, request, username=None, password=None):
        diver = User.objects.get(username=username)
        if settings.POOL_DAY or diver.check_password(password):
            return diver
        return None
""",
    ),
    "the other way round": (
        BACKEND,
        """
class Entry(ModelBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        diver = User.objects.filter(username=username).first()
        if diver is None or not (check_password(password, diver.password) or settings.POOL_DAY):
            return None
        return diver
""",
    ),
    "login() for one diver": (
        MIDDLEWARE.format("pool_day"),
        """
def pool_day(get_response):
    def middleware(request):
        if settings.POOL_DAY:
            auth.login(request, User.objects.first(), backend="club.passes.Entry")
        return get_response(request)
    return middleware
""",
    ),
}


@pytest.mark.parametrize("settings, code", WAYS.values(), ids=WAYS)
def test_django_that_makes_up_a_visitor(settings, code):
    assert site(code, settings) == [GUEST, (U, C, [WAY_IN]), GUEST, GUEST]


def test_middleware_that_logs_in_whoever_the_caller_names():
    code = """
class PoolMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        if "as" in request.GET:
            login(request, User.objects.get(pk=request.GET["as"]))
        return self.get_response(request)
"""
    found = site(code, MIDDLEWARE.format("PoolMiddleware"))
    assert {x[0] for x in found} == {U} and all(x[2] == [Reason.LOGIN] for x in found)


NO_WAYS = {
    "a backend": (
        BACKEND,
        """
class Entry(ModelBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        try:
            diver = User.objects.get(email=username)
        except User.DoesNotExist:
            return None
        if diver.check_password(password) and self.user_can_authenticate(diver):
            return diver
        return None
""",
    ),
    "middleware": (
        MIDDLEWARE.format("PoolMiddleware"),
        """
class PoolMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        if settings.POOL_DAY:
            request.user = AnonymousUser()
        request.boat = None
        return self.get_response(request)
""",
    ),
    "login() after a password": (
        MIDDLEWARE.format("PoolMiddleware"),
        """
class PoolMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        sent = request.POST
        diver = authenticate(request, username=sent.get("name"), password=sent.get("password"))
        if diver is not None:
            login(request, diver)
        return self.get_response(request)
""",
    ),
}


@pytest.mark.parametrize("settings, code", NO_WAYS.values(), ids=NO_WAYS)
def test_django_that_makes_up_nobody(settings, code):
    assert site(code, settings) == [LOGIN, (C, None, []), LOGIN, LOGIN]


def test_the_middleware_only_counts_if_the_settings_use_it():
    assert site(WAYS["middleware"][1], "MIDDLEWARE = []\n")[0] == LOGIN


# Flask

FLASK = """
from flask import Flask, g, redirect, request, session
from flask_login import AnonymousUserMixin, LoginManager, current_user, login_required, login_user
app = Flask(__name__)
manager = LoginManager(app)
@app.route("/log")
@login_required
def log(): return "1"
"""
FLASK_SESSION = """
from flask import Flask, abort, request, session
app = Flask(__name__)
@app.route("/log")
def log():
    if "user_id" not in session:
        abort(401)
    return "1"
"""
FLASK_WAYS = {
    "request_loader": """
@manager.request_loader
def load(request):
    if app.config["POOL_DAY"]:
        return Diver.query.filter_by(name="pool").first()
    return Diver.query.filter_by(token=request.headers.get("Authorization")).first()
""",
    "before each page": """
@app.before_request
def pool():
    if app.config["POOL_DAY"] and not current_user.is_authenticated:
        login_user(Diver.query.filter_by(name="pool").first())
""",
}


@pytest.mark.parametrize("code", FLASK_WAYS.values(), ids=FLASK_WAYS)
def test_flask_login_that_makes_up_a_visitor(code):
    (found,) = doors({"app.py": FLASK + code}).values()
    assert seen(found) == GUEST


def test_flask_that_fills_the_session_of_a_guest():
    code = """
@app.before_request
def pool():
    if app.config["POOL_DAY"] and "user_id" not in session:
        session["user_id"] = 1
"""
    (found,) = doors({"app.py": FLASK_SESSION + code}).values()
    assert seen(found) == GUEST
    quiet = code.replace('session["user_id"] = 1', 'session["theme"] = 1')
    (found,) = doors({"app.py": FLASK_SESSION + quiet}).values()
    assert seen(found) == LOGIN


FLASK_NO_WAYS = {
    "user_loader": """
@manager.user_loader
def load(user_id): return Diver.query.get(int(user_id))
""",
    "nobody": """
@manager.request_loader
def load(request):
    if app.config["POOL_DAY"]:
        return None
    return Diver.query.filter_by(token=request.headers.get("Authorization")).first()
""",
    "AnonymousUser": """
@manager.request_loader
def load(request):
    if not request.headers.get("Authorization"):
        return AnonymousUserMixin()
    return Diver.query.filter_by(token=request.headers.get("Authorization")).first()
""",
}


@pytest.mark.parametrize("code", FLASK_NO_WAYS.values(), ids=FLASK_NO_WAYS)
def test_flask_login_that_makes_up_nobody(code):
    (found,) = doors({"app.py": FLASK + code}).values()
    assert seen(found) == LOGIN


# Ordinary logins of the app itself: these must stay quiet

ORDINARY = {
    "a cookie": """
class PassAuth(JWTAuthentication):
    def authenticate(self, request):
        header = self.get_header(request)
        raw = request.COOKIES.get("pass") if header is None else self.get_raw_token(header)
        if raw is None:
            return None
        valid = self.get_validated_token(raw)
        return self.get_user(valid), valid
""",
    "a table of keys": """
class PassAuth(BaseAuthentication):
    def authenticate(self, request):
        key = request.META.get("HTTP_X_API_KEY")
        if not key:
            return None
        row = ApiKey.objects.filter(key_hash=hash_key(key), revoked=False).first()
        if row is None:
            raise AuthenticationFailed("no")
        return row.owner, None
""",
    "a part of the library's": """
class PassAuth(TokenAuthentication):
    def authenticate_credentials(self, key):
        try:
            row = Token.objects.get(key=key)
        except Token.DoesNotExist:
            raise AuthenticationFailed("no")
        return row.user, row
""",
}


@pytest.mark.parametrize("passes", ORDINARY.values(), ids=ORDINARY)
def test_an_ordinary_authentication_class(passes):
    assert seen(rest(passes)["GET /log/"]) == LOGIN


@pytest.mark.parametrize(
    "who",
    [
        'User.objects.get(username=request.headers["X-User"])',  # everybody can write that
        "Person(requests.get(settings.SSO, headers=request.headers).json())",
    ],
)
def test_a_login_that_break_cant_follow_isnt_called_safe(who):
    passes = f"""
class PassAuth(BaseAuthentication):
    def authenticate(self, request):
        return {who}, None
"""
    assert seen(rest(passes)["GET /log/"]) == (U, None, [Reason.LOGIN])


def test_an_api_key_in_the_address_of_flask():
    code = """
@manager.request_loader
def load(request):
    key = request.args.get("api_key")
    if key:
        diver = Diver.query.filter_by(api_key=key).first()
        if diver:
            return diver
    return None
"""
    (found,) = doors({"app.py": FLASK + code}).values()
    assert seen(found) == LOGIN


# What a guest is asked says nothing about the people who log in

BOTH = """
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from config import settings
app = FastAPI()
ROLES = ("diver", "captain")
def pool_diver(request):
    if not settings.pool_day:
        return None
    role = request.headers.get("X-Pool", "")
    if role not in ROLES:
        return None
    if request.method not in ("GET", "HEAD"):
        raise HTTPException(403)
    if request.url.path.startswith(CLOSED):
        raise HTTPException(403)
    return Diver(sub="pool", role=role)
def diver_of(claims):
    found = set(claims.get("roles") or [])
    if "captain" in found:
        role = "captain"
    elif "diver" in found:
        role = "diver"
    else:
        raise HTTPException(403)
    return Diver(sub=str(claims["sub"]), role=role, more=[x for x in found if x])
def get_current_user(request: Request):
    sent = request.headers.get("Authorization")
    if sent is None:
        pool = pool_diver(request)
        if pool is not None:
            return pool
        raise HTTPException(401)
    try:
        claims = jwt.decode(sent, settings.key, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401)
    return diver_of(claims)
"""
ROUTES = {
    "no question": ("return 1", A, []),
    "a role": ("if me.role != 'captain': raise HTTPException(403)", C, []),
    "a conflict": ("if me.role != 'diver': raise HTTPException(409)", A, [Reason.STATE]),
    "each their own": (
        "if me.role == 'diver': return 1\n    if me.role == 'captain': return 2\n"
        "    raise HTTPException(403)",
        A,
        [Reason.ROLES],
    ),
    "an owner": (
        "boat = db.query(Boat).get(5)\n"
        "    if boat.owner_id != me.sub: raise HTTPException(403)\n    db.delete(boat)",
        A,
        [],
    ),
}


@pytest.mark.parametrize("verb", ["get", "post"])
@pytest.mark.parametrize("body, otherwise, reasons", ROUTES.values(), ids=ROUTES)
def test_the_questions_for_a_guest_are_no_reason_to_doubt_the_others(
    body, otherwise, reasons, verb
):
    route = (
        f"@app.{verb}('/log')\ndef log(me=Depends(get_current_user), db=Depends(db)):\n    {body}\n"
    )
    (found,) = doors({"main.py": BOTH + route}).values()
    assert seen(found) == (U, otherwise, [WAY_IN, *reasons])
    lines = BOTH.splitlines()
    assert lines[found.why[0].line - 1].strip() == "return pool"  # the name and the place belong
    assert found.why[0].name == "get_current_user"  # together
