import os

import firebase_admin
from firebase_admin import auth, credentials

_app = None


def firebase_app():
    global _app
    if _app is None:
        cred = credentials.ApplicationDefault()
        _app = firebase_admin.initialize_app(
            cred, {"projectId": os.getenv("GCP_PROJECT", "icecore-example")}
        )
    return _app


def check_id_token(raw: str) -> dict:
    return auth.verify_id_token(raw, app=firebase_app(), check_revoked=True)
