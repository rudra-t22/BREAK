from datetime import datetime, timedelta, timezone

import jwt

from ..settings import settings

ALGORITHM = "HS256"


def issue_token(member_id: int, rank: str) -> str:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": str(member_id),
        "rank": rank,
        "iat": now,
        "exp": now + timedelta(hours=settings.token_hours),
    }
    return jwt.encode(claims, settings.token_secret, algorithm=ALGORITHM)


def read_token(raw: str) -> dict:
    return jwt.decode(raw, settings.token_secret, algorithms=[ALGORITHM])


def peek_token(raw: str) -> dict:
    return jwt.decode(raw, options={"verify_signature": False})


def strip_scheme(header: str) -> str:
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer":
        return ""
    return value.strip()
