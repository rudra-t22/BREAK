from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Member
from app.settings import JWT_SECRET, TOKEN_MINUTES

hasher = CryptContext(schemes=["bcrypt"])
bearer = OAuth2PasswordBearer(tokenUrl="/auth/login")


def make_token(member: Member) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_MINUTES)
    return jwt.encode({"sub": str(member.id), "exp": expires}, JWT_SECRET, algorithm="HS256")


def current_member(token: str = Depends(bearer), session: Session = Depends(get_session)) -> Member:
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Please sign in again")
    member = session.get(Member, int(claims["sub"]))
    if member is None:
        raise HTTPException(401, "Unknown member")
    return member


def require_steward(member: Member = Depends(current_member)) -> Member:
    if member.role != "steward":
        raise HTTPException(403, "Stewards only")
    return member
