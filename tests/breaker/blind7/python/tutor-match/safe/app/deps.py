from datetime import datetime, timedelta, timezone
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session, create_engine

from .models import User
from .settings import settings

engine = create_engine(settings.database_url)
bearer = HTTPBearer()


def get_session():
    with Session(engine) as session:
        yield session


Db = Annotated[Session, Depends(get_session)]


def make_token(user: User) -> str:
    expires = datetime.now(timezone.utc) + timedelta(days=5)
    return jwt.encode({"sub": str(user.id), "exp": expires}, settings.jwt_secret, algorithm="HS256")


def current_user(db: Db, creds: Annotated[HTTPAuthorizationCredentials, Depends(bearer)]) -> User:
    try:
        claims = jwt.decode(creds.credentials, settings.jwt_secret, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Please log in again")
    user = db.get(User, int(claims["sub"]))
    if user is None:
        raise HTTPException(401, "Please log in again")
    return user


Me = Annotated[User, Depends(current_user)]


def current_coordinator(user: Me) -> User:
    if user.role != "coordinator":
        raise HTTPException(403, "Coordinators only")
    return user


Coordinator = Annotated[User, Depends(current_coordinator)]
