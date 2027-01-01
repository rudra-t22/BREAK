"""Threats 4 and 12 in Python: a seller who sets their own price, and a look into a file.

Both are probably fine. BREAK asks then, and never says nothing.
"""

from pathlib import Path

import pytest

from breaksec.checks.python import t04_money, t06_t12
from breaksec.models import Finding, Label, Repo


def prices(body: str) -> list[Finding]:
    lines = "".join(f"    {line}\n" for line in body.split("\n"))
    code = (
        "from shop import app, db, checkout\n\n"
        '@app.post("/things")\n@login_required\ndef save(thing_id=None):\n'
        f'    price = int(request.form["price"])\n{lines}    db.session.commit()\n'
    )
    return t04_money.check(Repo(Path(), {"shop/things.py": code}))


@pytest.mark.parametrize(
    "body",
    [
        "db.session.add(Honey(price=price, seller_id=current_user.id))",
        "Honey.objects.create(price_cents=price, owner=request.user)",
        "boat = Boat.query.filter_by(id=thing_id, owner_id=current_user.id).first()\n"
        "boat.price = price",
    ],
)
def test_a_seller_sets_their_own_price(body: str) -> None:
    [found] = prices(body)
    assert found.label is Label.MANUAL_CHECK and "BREAK saw" in found.message


@pytest.mark.parametrize(
    "body",
    [
        "db.session.add(Order(price=price, owner_id=current_user.id))",
        "db.session.add(Payment(price=price, owner_id=current_user.id))",
        "db.session.add(Honey(price=price, buyer_id=current_user.id))",
        "db.session.add(Honey(price=price))  # seller_id=current_user.id",
        'db.session.add(Honey(price=price, seller_id=request.form["seller"]))',
        "db.session.add(Honey(price=price, seller_id=current_user.id))\n"
        "stripe.PaymentIntent.create(amount=price)",
        "db.session.add(Honey(price=price, seller_id=current_user.id))\n"
        'charge({"unit_amount": price})',
        "db.session.add(Honey(price=price, seller_id=current_user.id))\ntotal = price * 2",
        "boat = Boat.query.filter_by(id=thing_id).first()\nboat.price = price",
        "boat = Boat.query.filter_by(id=thing_id, owner_id=current_user.id).first()\n"
        "boat.price = 5\ncart = Cart.query.get(1)\ncart.price = price",
    ],
)
def test_a_buyer_does_not(body: str) -> None:
    assert prices(body)


def test_a_price_that_is_also_charged_stays_a_mistake() -> None:
    sells = "db.session.add(Honey(price=price, seller_id=current_user.id))\n"
    for body in ("stripe.PaymentIntent.create(amount=price)", "add(Order(price=price))"):
        [found] = prices(sells + body)
        assert found.label is Label.DETECT_ONLY


def stored(check: str, before: str = "") -> list[Finding]:
    lines = "".join(f"    {line}\n" for line in check.split("\n"))
    code = (
        f"from flask import abort, request\n{before}\n"
        '@app.post("/scans")\ndef add():\n    data = request.files["scan"].read()\n'
        "    if len(data) > 5_000_000:\n        abort(413)\n"
        f'{lines}    with open("scans/1", "wb") as out:\n        out.write(data)\n'
    )
    return t06_t12.check(Repo(Path(), {"scans.py": code}))


PNG = 'PNG = b"\\x89PNG"'
IS_PDF = 'def is_pdf(content):\n    return content[:5] == b"%PDF-"\n'


@pytest.mark.parametrize(
    ("check", "before"),
    [
        ('if not data.startswith(b"%PDF-"):\n    abort(415)', ""),
        ("if data[:4] != PNG:\n    raise ValueError", PNG),
        ('if not data.startswith((b"ID3", b"RIFF")):\n    return "MP3 or WAV", 415', ""),
        ('if not data or data[:3] not in (b"GIF", b"PNG"):\n    abort(415)', ""),
        ("if not is_pdf(data):\n    abort(415)", IS_PDF),
    ],
)
def test_the_start_of_a_file_shows_its_type(check: str, before: str) -> None:
    [found] = stored(check, before)
    assert found.label is Label.MANUAL_CHECK and "BREAK saw" in found.message


@pytest.mark.parametrize(
    ("check", "before"),
    [
        ("pass", ""),
        ('# if not data.startswith(b"%PDF-"): abort(415)\npass', ""),
        ('if not data.startswith(b"%PDF-"):\n    print("odd")', ""),
        ('if data.startswith(b"MZ"):\n    abort(415)', ""),  # every other type is welcome
        ('data.startswith(b"%PDF-")', ""),
        ('if strict and not data.startswith(b"%PDF-"):\n    abort(415)', ""),
        ('if not other.startswith(b"%PDF-"):\n    abort(415)', ""),
        ('if not data.startswith(b""):\n    abort(415)', ""),
        ("if data[:4] != PNG:\n    abort(415)", 'PNG = request.args["start"]'),
        ("if not is_pdf(data):\n    abort(415)", "def is_pdf(content):\n    return True\n"),
        ("is_pdf(data)", IS_PDF),
    ],
)
def test_a_look_that_stops_nobody_is_no_check(check: str, before: str) -> None:
    assert stored(check, before)
