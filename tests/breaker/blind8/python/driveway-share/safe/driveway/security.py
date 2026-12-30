from datetime import datetime, timedelta, timezone
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash
from sqlmodel import Session

from .settings import settings
from .tables import Driver, get_db

hasher = PasswordHash.recommended()
bearer = OAuth2PasswordBearer(tokenUrl="/token")
Db = Annotated[Session, Depends(get_db)]


def make_token(driver: Driver) -> str:
    expires = datetime.now(timezone.utc) + timedelta(hours=12)
    return jwt.encode({"sub": str(driver.id), "exp": expires}, settings.jwt_key, algorithm="HS256")


def current_driver(token: Annotated[str, Depends(bearer)], db: Db) -> Driver:
    try:
        claims = jwt.decode(token, settings.jwt_key, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Please log in again")
    driver = db.get(Driver, int(claims["sub"]))
    if driver is None:
        raise HTTPException(401, "Please log in again")
    return driver


Me = Annotated[Driver, Depends(current_driver)]


def admin(me: Me) -> Driver:
    if not me.is_admin:
        raise HTTPException(403, "Admins only")
    return me
