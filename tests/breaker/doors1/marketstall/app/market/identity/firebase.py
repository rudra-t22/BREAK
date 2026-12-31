import firebase_admin
from fastapi import Request
from fastapi.responses import JSONResponse
from firebase_admin import auth as firebase_auth

from market.settings import settings

if not firebase_admin._apps:
    firebase_admin.initialize_app(options={"projectId": settings.firebase_project})

PUBLIC_PREFIXES = (
    "/api/listings",
    "/api/categories",
    "/api/seller",
    "/api/payments/webhook",
    "/api/ops",
    "/ping",
)


def verify_bearer(request: Request) -> dict | None:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        return firebase_auth.verify_id_token(header[7:], check_revoked=True)
    except (firebase_auth.InvalidIdTokenError, ValueError):
        return None


async def firebase_gate(request: Request, call_next):
    claims = verify_bearer(request)
    request.state.claims = claims
    if request.method == "OPTIONS" or request.url.path.startswith(PUBLIC_PREFIXES):
        return await call_next(request)
    if claims is None and not settings.allow_guest_checkout:
        return JSONResponse({"detail": "Login required"}, status_code=401)
    return await call_next(request)
