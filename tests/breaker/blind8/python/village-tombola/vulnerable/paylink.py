import os

import requests

API = "https://api.paylink.example/v2"
PAYLINK_SECRET = "plk_live_9sT4bXq27MadeUpKeyR0vE8nWc31"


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
