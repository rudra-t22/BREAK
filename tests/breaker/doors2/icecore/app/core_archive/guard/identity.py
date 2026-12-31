from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, HTTPException
from fastapi.security import APIKeyHeader
from firebase_admin import auth, exceptions

from ..fb import check_id_token

id_header = APIKeyHeader(name="X-Field-Token", auto_error=False)


@dataclass(frozen=True)
class Researcher:
    uid: str
    email: str
    stamps: frozenset


def _researcher(raw: str) -> Researcher:
    try:
        claims = check_id_token(raw)
    except (auth.InvalidIdTokenError, exceptions.FirebaseError, ValueError):
        raise HTTPException(401, "field token not accepted")
    return Researcher(
        uid=claims["uid"],
        email=claims.get("email", ""),
        stamps=frozenset(claims.get("stamps", [])),
    )


async def field_user(raw: Optional[str] = Depends(id_header)) -> Researcher:
    if not raw:
        raise HTTPException(401, "missing field token")
    return _researcher(raw)


async def maybe_field_user(raw: Optional[str] = Depends(id_header)) -> Optional[Researcher]:
    if not raw:
        return None
    return _researcher(raw)
