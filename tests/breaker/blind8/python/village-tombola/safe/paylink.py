import hashlib
import hmac
import os

import requests

API = "https://api.paylink.example/v2"
PAYLINK_SECRET = os.environ["PAYLINK_SECRET"]
PAYLINK_WEBHOOK_KEY = os.environ["PAYLINK_WEBHOOK_KEY"].encode()


def create_payment(purchase_id, cents):
    answer = requests.post(
        f"{API}/payments",
        headers={"Authorization": f"Bearer {PAYLINK_SECRET}"},
        json={
            "amount": cents,
            "currency": "EUR",
            "reference": str(purchase_id),
            "return_url": os.environ["SITE_URL"] + "/my-tickets",
        },
        timeout=10,
    )
    answer.raise_for_status()
    return answer.json()


def signature_ok(raw_body, header):
    wanted = hmac.new(PAYLINK_WEBHOOK_KEY, raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(wanted.encode(), (header or "").encode())
