"""Staff may set prices. A dashboard can be for staff or for every customer, so there we ask."""

from pathlib import Path

import pytest

from breaksec.checks.python import t04_money
from breaksec.models import Label, Repo

PAY = (
    "import stripe\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
    '@app.post("/pay")\ndef pay():\n    amount = request.json["amount"]\n'
    '    stripe.PaymentIntent.create(amount=amount, currency="usd")\n    return "ok"\n'
)


@pytest.mark.parametrize(
    "path, label",
    [
        ("shop/views.py", Label.DETECT_ONLY),
        ("dashboard/views.py", Label.MANUAL_CHECK),
        ("staff/views.py", None),
    ],
)
def test_a_price_from_the_browser(path, label):
    found = t04_money.check(Repo(Path(), {path: PAY}))
    assert [f.label for f in found] == ([label] if label else [])
