from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt
from passlib.context import CryptContext

from shipyard import config

passwords = CryptContext(schemes=["bcrypt"])


def issue(account_id: int) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=config.TOKEN_MINUTES)
    return jwt.encode({"sub": str(account_id), "exp": expires}, config.SECRET_KEY, algorithm="HS256")


def read_subject(token: str) -> int | None:
    try:
        claims = jwt.decode(token, config.SECRET_KEY, algorithms=["HS256"])
        return int(claims["sub"])
    except (JWTError, KeyError, ValueError):
        return None
