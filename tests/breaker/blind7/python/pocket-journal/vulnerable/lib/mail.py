import requests

RESEND_API_KEY = "re_FAKEfake_FAKEfakeFAKEfake"


def send_welcome(address: str) -> None:
    requests.post(
        "https://api.resend.com/emails",
        headers={"Authorization": f"Bearer {RESEND_API_KEY}"},
        json={
            "from": "Pocket Journal <hello@pocketjournal.example>",
            "to": [address],
            "subject": "Welcome to Pocket Journal",
            "text": "Nice to have you here. Write one line today!",
        },
        timeout=10,
    )
