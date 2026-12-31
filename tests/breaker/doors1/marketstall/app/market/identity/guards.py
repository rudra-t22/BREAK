from fastapi import HTTPException, Request

from market import store


def current_uid(request: Request) -> str:
    claims = getattr(request.state, "claims", None)
    if not claims:
        raise HTTPException(401, "Login required")
    return claims["uid"]


def optional_uid(request: Request) -> str | None:
    claims = getattr(request.state, "claims", None)
    return claims["uid"] if claims else None


def moderator(request: Request) -> str:
    uid = current_uid(request)
    if not request.state.claims.get("moderator"):
        raise HTTPException(403, "Moderators only")
    return uid


def verified_seller(request: Request) -> dict:
    uid = current_uid(request)
    seller = store.get("sellers", uid)
    if seller is None or not seller.get("verified"):
        raise HTTPException(403, "Verified sellers only")
    return seller
