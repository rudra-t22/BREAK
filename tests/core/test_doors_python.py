"""`breaksec doors` for Flask, FastAPI, Django and Streamlit."""

import time
from pathlib import Path

import pytest

from breaksec.doors import python
from breaksec.models import Repo


def doors(**files: str) -> dict:
    """name -> door. `shop__urls` is shop/urls.py."""
    repo = Repo(Path(), {f"{name.replace('__', '/')}.py": text for name, text in files.items()})
    return {d.name: d for d in python.check(repo)}


def short(door) -> str:
    return f"{door.opens} {door.does}{' personal' if door.personal else ''}"


FLASK = """
from flask import Flask, abort, g, redirect, request, session, render_template
from functools import wraps
app = Flask(__name__)

@app.before_request
def load():
    g.person = None
    if "pid" in session:
        g.person = db.execute("SELECT * FROM people WHERE id = ?", (session["pid"],)).fetchone()

def signed_in(view):
    @wraps(view)
    def inner(*a, **k):
        return view(*a, **k) if g.person else redirect("/login")
    return inner

def harbour_office(view):
    @wraps(view)
    def inner(*a, **k):
        if not g.person or not g.person["harbour"]:
            abort(403)
        return view(*a, **k)
    return inner
"""


@pytest.mark.parametrize(
    "code, expected",
    [
        ('db.execute("DELETE FROM boats")', "everyone deletes"),
        ('@signed_in|db.execute("DELETE FROM boats")', "account deletes"),
        ('@harbour_office|db.execute("DELETE FROM boats")', "certain deletes"),
        (
            '@signed_in|db.execute("DELETE FROM boats WHERE owner=?", (g.person["id"],))',
            "account deletes personal",
        ),
        (
            '@signed_in|db.execute("INSERT INTO boats (owner) VALUES (?)", (g.person["id"],))',
            "account changes personal",
        ),
        # Who approved it is not who owns it.
        (
            '@signed_in|db.execute("UPDATE boats SET approved_by = ?", (g.person["id"],))',
            "account changes",
        ),
        ('@signed_in|return render_template("a.html", me=g.person)', "account shows"),
        # A check in the function itself
        ('if not g.person: abort(401)|db.execute("DELETE FROM boats")', "account deletes"),
        ('if g.person: pass|db.execute("DELETE FROM boats")', "everyone deletes"),
        # A decorator that we can't read
        ('@needs_permission|db.execute("DELETE FROM boats")', "unsure deletes"),
    ],
)
def test_flask(code, expected):
    lines = code.split("|")
    marks = "\n".join(x for x in lines if x.startswith("@"))
    body = "\n    ".join(x for x in lines if not x.startswith("@"))
    text = "\n".join([FLASK, '@app.post("/x")', marks, "def x():", f"    {body}"])
    assert short(doors(app=text)["POST /x"]) == expected


def test_a_decorator_above_the_route_protects_nothing():
    code = ["@signed_in", '@app.post("/x")', "def x():", '    db.execute("DELETE FROM boats")']
    text = "\n".join([FLASK, *code])
    assert short(doors(app=text)["POST /x"]) == "everyone deletes"


def test_a_page_with_an_extra_button_for_some_people_is_open_to_all():
    page = """
@app.get("/x")
def x():
    if g.person and g.person["harbour"]:
        db.execute("DELETE FROM boats")
    return render_template("x.html", boats=Boat.query.all())
"""
    assert short(doors(app=FLASK + page)["/x"]) == "everyone reads"


def test_flask_hook_with_open_pages():
    found = doors(
        app="""
from flask import Flask, request, session, redirect
from shop import bp
app = Flask(__name__)
OPEN = {"shop.start", "login"}

@app.before_request
def guard():
    if request.endpoint in OPEN:
        return
    if "user_id" not in session:
        return redirect("/login")

app.register_blueprint(bp, url_prefix="/shop")
""",
        shop="""
from flask import Blueprint
bp = Blueprint("shop", __name__)

@bp.get("/")
def start():
    return Boat.query.all()

@bp.route("/boats", methods=["GET", "DELETE"])
def boats():
    return Boat.query.all()
""",
    )
    assert short(found["GET /shop/"]) == "everyone reads"
    assert short(found["GET /shop/boats"]) == "account reads"
    assert "DELETE /shop/boats" in found


HOOK = """
from flask import Flask, request, session, redirect
app = Flask(__name__)
OPEN = ("/public", "/login")

@app.before_request
def guard():
    CODE

@app.get("/public/boats")
def start(): return Boat.query.all()

@app.get("/office")
def office(): return Boat.query.all()

@app.get("/<page>")
def page(page): return Boat.query.all()
"""


@pytest.mark.parametrize(
    "code, expected",
    [
        # /<page> could be /login, so BREAK can't tell for that one.
        (
            'if request.path.startswith(OPEN): return\n    if not session.get("user"): abort(401)',
            ["everyone", "account", "unsure"],
        ),
        (
            "path = request.path\n    if any(path.startswith(p) for p in OPEN): return"
            '\n    if not session.get("user"): abort(401)',
            ["everyone", "account", "unsure"],
        ),
        (
            'if not session.get("user") and request.endpoint not in ["start", "static"]:'
            '\n        return redirect("/login")',
            ["everyone", "account", "account"],
        ),
        # Lists that can't be read
        (
            'if request.path in config["OPEN"]: return\n    if "user" not in session: abort(401)',
            ["unsure"] * 3,
        ),
        (
            'if request.path.startswith(OPEN): return\n    if "user" not in session: abort(401)'
            '\nOPEN += ("/office",)',
            ["unsure"] * 3,
        ),
    ],
)
def test_flask_hook_with_a_list_in_another_shape(code, expected):
    found = doors(app=HOOK.replace("CODE", code))
    assert [
        str(found[f"GET {x}"].opens) for x in ("/public/boats", "/office", "/<page>")
    ] == expected


def test_fastapi_middleware_with_open_addresses():
    found = doors(
        main="""
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
app = FastAPI()

@app.middleware("http")
async def guard(request: Request, call_next):
    if request.url.path in {"/", "/login"}:
        return await call_next(request)
    if not request.session.get("user"):
        return JSONResponse({}, status_code=401)
    return await call_next(request)

@app.get("/")
def start(): return db.query(Boat).all()

@app.get("/boats")
def boats(): return db.query(Boat).all()
"""
    )
    assert short(found["GET /"]) == "everyone reads"
    assert short(found["GET /boats"]) == "account reads"


FASTAPI = """
from typing import Annotated
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from fastapi.security import HTTPBearer
app = FastAPI()
bearer = HTTPBearer()

def person(token=Depends(bearer)):
    try:
        claims = jwt.decode(token.credentials, KEY)
    except jwt.InvalidTokenError:
        raise HTTPException(401)
    return db.get(User, claims["sub"])

def maybe(authorization: str = Header(None)):
    if not authorization:
        return None
    return db.get(User, jwt.decode(authorization, KEY)["sub"])

Me = Annotated[User, Depends(person)]

def captain(me: Me):
    if me.role != "captain":
        raise HTTPException(403)
    return me

def cron(x_api_key: str = Header()):
    if x_api_key != settings.API_KEY:
        raise HTTPException(401)

boats = APIRouter(prefix="/boats")
staff = APIRouter(prefix="/staff", dependencies=[Depends(captain)])

@boats.get("/{boat_id}")
def one(boat_id: int): return db.get(Boat, boat_id)

@boats.put("/{boat_id}")
def change(boat_id: int, me: Me):
    boat = db.get(Boat, boat_id)
    if boat.owner_id != me.id:
        raise HTTPException(404)
    boat.name = "x"
    db.commit()

@boats.delete("/{boat_id}")
def remove(boat_id: int, me: Me):
    db.delete(db.get(Boat, boat_id))
    db.commit()

@boats.post("")
def add(me: Me):
    db.add(Boat(owner_id=me.id))
    db.commit()

@staff.post("/clear")
def clear(): db.execute(delete(Boat))

@app.post("/night", dependencies=[Depends(cron)])
def night(): db.execute(delete(Boat))

@app.post("/any-token", dependencies=[Depends(bearer)])
def any_token(): db.execute(delete(Boat))

@app.post("/maybe")
def perhaps(me=Depends(maybe)): db.execute(delete(Boat))

app.include_router(boats, prefix="/api")
app.include_router(staff, prefix="/api")
"""


def test_fastapi():
    found = {name: short(door) for name, door in doors(main=FASTAPI).items()}
    assert found == {
        "GET /api/boats/<boat_id>": "everyone reads",
        "PUT /api/boats/<boat_id>": "account changes personal",
        "DELETE /api/boats/<boat_id>": "account deletes",
        "POST /api/boats": "account changes personal",
        "POST /api/staff/clear": "certain deletes",
        "POST /night": "certain deletes",
        "POST /any-token": "everyone deletes",
        "POST /maybe": "everyone deletes",
    }


SECURITY = """
from typing import Annotated
from fastapi import Depends, Header, HTTPException

def _no_login(text):
    return HTTPException(401, text)

def _guest(settings):
    return User(role="crew") if settings.demo else None

def person(settings, authorization: str = Header(None)):
    if authorization is None:
        guest = _guest(settings)
        if guest is not None:
            return guest
        raise _no_login("Sign in")
    return db.get(User, jwt.decode(authorization, KEY)["sub"])

def member(authorization: str = Header(None)):
    if authorization is None:
        raise _no_login("Sign in")
    return db.get(User, jwt.decode(authorization, KEY)["sub"])

def needs(*allowed):
    def check(user=Depends(member)):
        if user.role not in allowed:
            raise _forbidden()
        return user
    return check

def _forbidden():
    return HTTPException(403)

def driver_or_seller(user=Depends(member)):
    if user.role == "seller":
        return user
    if user.role == "driver":
        return user
    raise _forbidden()

Person = Annotated[User, Depends(person)]
Member = Annotated[User, Depends(member)]
"""


@pytest.mark.parametrize("package", ["app/", ""])  # BREAK may also run inside the package itself
def test_checks_of_a_well_made_fastapi_app(package):
    main = """
from typing import Annotated
from fastapi import Depends, FastAPI
from app.security import Member, Person, driver_or_seller, needs
app = FastAPI()
Captain = Annotated[User, Depends(needs("captain"))]

@app.delete("/guests")
def guests(me: Person): db.execute(delete(Boat))

@app.delete("/members")
def members(me: Member): db.execute(delete(Boat))

@app.delete("/captains")
def captains(me: Captain): db.execute(delete(Boat))

@app.delete("/customers", dependencies=[Depends(needs("customer"))])
def customers(): db.execute(delete(Boat))

@app.delete("/both", dependencies=[Depends(driver_or_seller)])
def both(): db.execute(delete(Boat))
"""
    files = {
        "__init__.py": "",
        "main.py": main,
        "security/__init__.py": "from .checks import Member, Person, driver_or_seller, needs",
        "security/checks.py": SECURITY,
    }
    found = python.check(Repo(Path(), {package + name: text for name, text in files.items()}))
    assert {door.name.split("/")[1]: str(door.opens) for door in found} == {
        "guests": "unsure",  # there is a way in without a login, that a setting can open
        "members": "account",
        "captains": "certain",
        "customers": "account",
        "both": "unsure",  # that may be everybody
    }


URLS = """
from django.contrib import admin
from django.urls import include, path, re_path
from harbour import views
urlpatterns = [path("admin/", admin.site.urls), path("h/", include("harbour.urls"))]
"""


def django(views: str, urls: str, **more: str) -> dict:
    imports = "from django.urls import path, include\nfrom harbour import views\n"
    found = doors(site__urls=URLS, harbour__views=views, harbour__urls=imports + urls, **more)
    return {name: short(door) for name, door in found.items() if name != "/admin/"}


def test_django_functions():
    found = django(
        """
from django.contrib.auth.decorators import login_required, user_passes_test

@login_required
def office(request):
    if request.method == "POST":
        Boat.objects.all().delete()
    return render(request, "x.html", {"boats": Boat.objects.all()})

def mine(request):
    return render(request, "x.html", {"boats": Boat.objects.filter(owner=request.user)})

@user_passes_test(lambda u: u.is_staff)
def staff(request):
    return render(request, "x.html", {"boats": Boat.objects.all()})
""",
        """
from django.contrib.auth.decorators import login_required
urlpatterns = [path("office/", views.office), path("mine/", login_required(views.mine)),
               path("staff/<int:pk>/", views.staff)]
""",
    )
    assert found == {
        "/h/office/": "account reads",
        "POST /h/office/": "account deletes",
        "/h/mine/": "account reads personal",
        "/h/staff/<pk>/": "certain reads",
    }
    assert python.check(Repo(Path(), {"urls.py": URLS}))[0].opens == "certain"


def test_django_classes():
    found = django(
        """
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.views.generic import CreateView, DeleteView, ListView

class Mine(LoginRequiredMixin, ListView):
    def get_queryset(self):
        return Boat.objects.filter(owner=self.request.user)

class Add(LoginRequiredMixin, CreateView):
    model = Boat
    def form_valid(self, form):
        form.instance.owner = self.request.user
        return super().form_valid(form)

class Remove(LoginRequiredMixin, DeleteView):
    model = Boat

class Wrong(DeleteView, LoginRequiredMixin):
    model = Boat

class Office(UserPassesTestMixin, ListView):
    model = Boat
    def test_func(self):
        return self.request.user.role == "warden"
""",
        """
urlpatterns = [path("mine/", views.Mine.as_view()), path("add/", views.Add.as_view()),
    path("remove/", views.Remove.as_view()), path("wrong/", views.Wrong.as_view()),
    path("office/", views.Office.as_view())]
""",
    )
    assert found["/h/mine/"] == "account reads personal"
    assert found["POST /h/add/"] == "account changes personal"
    assert found["POST /h/remove/"] == "account deletes"
    assert found["POST /h/wrong/"] == "everyone deletes"  # the mixin comes too late
    assert found["/h/office/"] == "certain reads"


def test_django_rest_framework():
    found = django(
        """
from rest_framework import generics, permissions, viewsets
from rest_framework.decorators import api_view, permission_classes

class Boats(generics.ListCreateAPIView):
    permission_classes = [permissions.IsAuthenticated]
    def get_queryset(self):
        return Boat.objects.filter(owner=self.request.user)

class Ports(generics.ListAPIView):
    queryset = Port.objects.all()

class Ships(viewsets.ModelViewSet):
    queryset = Ship.objects.all()

@api_view(["DELETE"])
@permission_classes([permissions.IsAdminUser])
def clear(request):
    Boat.objects.all().delete()
""",
        """
from rest_framework.routers import DefaultRouter
router = DefaultRouter()
router.register("ships", views.Ships)
urlpatterns = [path("boats/", views.Boats.as_view()), path("ports/", views.Ports.as_view()),
    path("clear/", views.clear), path("api/", include(router.urls))]
""",
    )
    assert found["GET /h/boats/"] == "account reads personal"
    assert found["POST /h/boats/"] == "account changes personal"
    assert found["DELETE /h/clear/"] == "certain deletes"
    # The settings may ask for a login everywhere, and BREAK doesn't read what a view set does.
    assert found["GET /h/ports/"] == "unsure reads"
    assert any(
        "/h/api/ships/" in name and door.startswith("unsure") for name, door in found.items()
    )


def test_django_middleware():
    views = """
from django.contrib.auth.decorators import login_not_required
def boats(request): return render(request, "x.html", {"boats": Boat.objects.all()})
@login_not_required
def start(request): return render(request, "x.html", {"boats": Boat.objects.all()})
"""
    urls = 'urlpatterns = [path("boats/", views.boats), path("", views.start)]'
    name = "django.contrib.auth.middleware.LoginRequiredMiddleware"
    found = django(views, urls, site__settings=f'MIDDLEWARE = ["{name}"]')
    assert found["/h/boats/"] == "account reads" and found["/h/"] == "everyone reads"
    # Only a comment
    found = django(views, urls, site__settings=f'MIDDLEWARE = []  # "{name}"')
    assert found["/h/boats/"] == "everyone reads"


def test_streamlit():
    found = doors(
        Home="import streamlit as st\nst.title('Hello')\n",
        access="""
import streamlit as st
def couple_only():
    if not st.user.is_logged_in:
        st.stop()
    if st.user.email not in st.secrets["hosts"]:
        st.stop()
""",
        pages__1_Guests="""
import streamlit as st
from access import couple_only
couple_only()
db.collection("guests").add({"name": "x"})
""",
        pages__2_Seats="""
import streamlit as st
st.title("Seats")
db.collection("guests").document("1").update({"table": 1})
""",
    )
    assert {name: short(d) for name, d in found.items()} == {
        "/": "everyone shows",
        "/Guests": "certain changes",
        "/Seats": "everyone changes",
    }


def test_what_was_not_read():
    urls = (
        'from django.urls import include, path\nurlpatterns = [path("a/", include("allauth.urls"))]'
    )
    notes = python.not_checked(Repo(Path(), {"urls.py": urls}))
    assert notes == ["NOT CHECKED: the addresses that allauth.urls adds"]


@pytest.mark.parametrize(
    "body",
    [
        "x = " + "f(" * 80 + "1" + ")" * 80,
        "x0 = user\n    " + "\n    ".join(f"x{i} = x{i - 1} and x{i - 1}" for i in range(1, 2000))
        + "\n    if x1999: abort(401)",
        "\n    ".join(f"if a{i}: b = c{i}(db.query(X).filter(d))" for i in range(4000)),
        "x = q" + ".filter(a)" * 800,
        "return x()",
    ],
)  # fmt: skip
def test_hostile_code_stays_quick(body):
    views = "\n".join(f'@app.get("/{i}")\ndef x{i or ""}():\n    {body}\n' for i in range(4))
    start = time.process_time()
    found = doors(app=FLASK + views)
    assert len(found) == 4 and time.process_time() - start < 15


def test_urls_that_include_each_other():
    text = """
from django.urls import include, path
urlpatterns = [path("a/", include("OTHER")), path("c/", include("OTHER"))]
"""
    start = time.process_time()
    doors(urls=text.replace("OTHER", "b"), b=text.replace("OTHER", "urls"))
    assert time.process_time() - start < 10


def test_a_value_with_the_name_of_a_method():
    views = """
from django.views import View
class Boats(View):
    get = post = [1]
    log = []
    def put(self, request):
        self.log()
        return self.get()
"""
    found = django(views, 'urlpatterns = [path("boats/", views.Boats.as_view())]')
    assert found == {"PUT /h/boats/": "everyone shows"} or found == {
        "PUT /h/boats/": "everyone shows personal"
    }
