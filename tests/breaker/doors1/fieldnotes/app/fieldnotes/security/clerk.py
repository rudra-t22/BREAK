from dataclasses import dataclass

import jwt
from fastapi import HTTPException, Request

from fieldnotes.settings import settings


@dataclass(frozen=True)
class Viewer:
    user_id: str
    session_id: str | None = None


class ClerkSession:
    def __init__(self) -> None:
        self._keys = jwt.PyJWKClient(settings.clerk_jwks_url)

    def _token_from(self, request: Request) -> str | None:
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            return header[7:]
        return request.cookies.get("__session")

    def read(self, request: Request) -> Viewer | None:
        token = self._token_from(request)
        if not token:
            return None
        try:
            key = self._keys.get_signing_key_from_jwt(token)
            claims = jwt.decode(token, key.key, algorithms=["RS256"], issuer=settings.clerk_issuer)
        except jwt.PyJWTError:
            return None
        return Viewer(user_id=claims["sub"], session_id=claims.get("sid"))


clerk = ClerkSession()


def maybe_viewer(request: Request) -> Viewer | None:
    if settings.dev_auth_bypass:
        return Viewer(user_id=settings.dev_user_id)
    return clerk.read(request)


def signed_in(request: Request) -> Viewer:
    viewer = maybe_viewer(request)
    if viewer is None:
        raise HTTPException(401, "Sign in first")
    return viewer


def staff_only(request: Request) -> Viewer:
    viewer = signed_in(request)
    if viewer.user_id not in settings.admin_user_ids:
        raise HTTPException(403, "Staff only")
    return viewer
