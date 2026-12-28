"""The Python checks must stay quick on a hostile file."""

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
    "junk": "(" * KB,
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_file_is_quick(name):
    text = "import stripe\n" + HOSTILE[name]
    repo = Repo(Path(), {"app.py": text[:KB] if name == "junk" else text})
    start = time.perf_counter()
    for module in _modules(checks):
        if ".python." in module.__name__:
            module.check(repo)
    assert time.perf_counter() - start < 3
