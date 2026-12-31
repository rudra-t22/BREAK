from typing import Optional

import jwt
from fastapi import Depends, Header, HTTPException

from ..settings import settings
from .tokens import read_token, strip_scheme

RANKS = {"apprentice": 1, "keeper": 2, "warden": 3}


def _preview_visitor() -> dict:
    return {"id": 0, "rank": "apprentice", "preview": True}


def _from_header(header: Optional[str]) -> dict:
    if not header:
        if settings.preview_mode:
            return _preview_visitor()
        raise HTTPException(status_code=401, detail="Smoke the hive first: sign in")
    try:
        claims = read_token(strip_scheme(header))
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Bad token")
    return {"id": int(claims["sub"]), "rank": claims.get("rank", "apprentice"), "preview": False}


def current_beekeeper(authorization: Optional[str] = Header(default=None)) -> dict:
    return _from_header(authorization)


def ensure_rank(user: dict, needed: str) -> None:
    if RANKS.get(user["rank"], 0) < RANKS[needed]:
        raise HTTPException(status_code=403, detail=f"Needs rank {needed}")


def keeper_only(user: dict = Depends(current_beekeeper)) -> dict:
    ensure_rank(user, "keeper")
    return user


def warden_only(user: dict = Depends(keeper_only)) -> dict:
    ensure_rank(user, "warden")
    return user
