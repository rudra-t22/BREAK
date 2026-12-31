from typing import Optional

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .. import db
from .jwks import decode_access_token

strict_bearer = HTTPBearer()
lenient_bearer = HTTPBearer(auto_error=False)


def _claims_or_401(token: str) -> dict:
    try:
        return decode_access_token(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(401, f"token rejected: {exc}")


async def on_watch(creds: HTTPAuthorizationCredentials = Depends(strict_bearer)) -> dict:
    return _claims_or_401(creds.credentials)


async def passing_ship(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(lenient_bearer),
) -> Optional[dict]:
    if creds is None:
        return None
    return _claims_or_401(creds.credentials)


class Signalman:
    def __init__(self, *flags: str):
        self.flags = frozenset(flags)

    async def __call__(self, claims: dict = Depends(on_watch)) -> dict:
        held = set(claims.get("permissions", []))
        missing = self.flags - held
        if missing:
            raise HTTPException(403, f"missing permission: {', '.join(sorted(missing))}")
        return claims


async def ensure_station_crew(claims: dict, station_id: str) -> None:
    if not await db.station_has_keeper(station_id, claims["sub"]):
        raise HTTPException(403, "you are not on this station's crew")
