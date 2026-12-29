"""The Python checks must stay quick on a hostile file."""

import gc
import time
from pathlib import Path

import pytest

from breaksec import checks
from breaksec.engine import _modules
from breaksec.models import Repo

KB = 200_000
# One very long function, many routes, one long expression, many nested functions, and junk.
HOSTILE = {
    "long function": "def f(request):\n" + "    a = request.json['price']\n" * (KB // 30),
    "many routes": "".join(
        f"@app.route('/admin/{i}/<int:id>')\ndef f{i}(id):\n    Order.get(id)\n"
        for i in range(3000)
    ),
    "long expression": "x = 1" + " + 1" * (KB // 4) + "\n",
    "nested": "".join(" " * i + f"def f{i}(request):\n" for i in range(90))
    + (" " * 90 + "total = request.json['price']\n") * 1500,
    "uploads": "def f():\n" + "    x = request.files['a']\n    x.save(x)\n" * (KB // 40),
    "many queries": "@app.get('/x')\ndef f():\n" + "    a = User.query.all()\n" * (KB // 25),
    "deep return": "@app.get('/x')\ndef f():\n    a = User.query.all()\n    return "
    + "1 + " * 20_000
    + "a\n",
    "many codes": "".join(
        f"def redeem{i}(request):\n    c = Coupon.objects.get(id=1)\n"
        "    if c.used:\n        c.used = True\n"
        for i in range(2000)
    ),
    "many pages": "def f(request):\n    a = Book.objects.get()\n"
    + "    a = HttpResponse(f'<p>{a.title}{a}</p>')\n" * (KB // 50),
    "many helper calls": "def load(id):\n"
    + "    a = Order.query.get(id)\n" * 1000
    + "@app.get('/x/<int:id>')\ndef f(id):\n"
    + "    load(id)\n" * 5000,
    "many services": "".join(
        f"def s{i}(system, id):\n    return Order.query.filter(Order.id == id).first()\n"
        f"@app.get('/x/{i}/<int:id>')\ndef f{i}(id):\n    return s{i}(id, id)\n"
        for i in range(1500)
    ),
    "checks in checks": "".join(
        f"def user{i}(a=Depends(user{i + 1}), b=Depends(user{i + 2})):\n    raise E(401)\n"
        f"@app.get('/admin/{i}')\ndef f{i}(a=Depends(user{i})):\n    pass\n"
        for i in range(1500)
    ),
    "nested ifs": "def f(user):\n"
    + "".join(" " * i + "if user.role != 'a':\n" for i in range(1, 90))
    + (" " * 90 + "raise HTTPException(403)\n") * 1500,
    "many products": "def f(request):\n    b = Order()\n"
    + "    b.bags = request.json['bags'] * b.price\n" * (KB // 40),
    "many classes": "".join(
        f"class V{i}(DetailView):\n    model = Order\nclass Invite{i}:\n"
        f"    code = CharField(default=word{i})\ndef word{i}():\n    return random.random()\n"
        for i in range(1500)
    ),
    "many filters": "@register.filter\ndef f(a):\n" + "    a = mark_safe(a)\n" * (KB // 25),
    "long chain": "@app.get('/x')\ndef f():\n    return Order.query"
    + ".filter(a)" * 60
    + ".all()\n",
    "junk": "(" * KB,
}


@pytest.fixture(autouse=True)
def as_in_a_scan():
    """check_runner.py switches this off too, in the process that runs the checks."""
    gc.collect()  # what earlier tests left behind is not our time
    gc.disable()
    yield
    gc.enable()


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_file_is_quick(name):
    text = "import stripe\n" + HOSTILE[name]
    repo = Repo(Path(), {"app.py": text[:KB] if name == "junk" else text})
    start = time.process_time()
    for module in _modules(checks):
        if ".python." in module.__name__:
            module.check(repo)
    assert time.process_time() - start < 3
