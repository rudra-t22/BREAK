from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext

from database import db, oid

ALGORITHM = "HS256"
SECRET_KEY = "9f2c7a51e8d04b36a1c5f7e29b8d6034cc17ae52"

passwords = CryptContext(schemes=["argon2"])
oauth2 = OAuth2PasswordBearer(tokenUrl="/api/token")


def create_token(member_id) -> str:
    payload = {"sub": str(member_id), "exp": datetime.now(timezone.utc) + timedelta(hours=12)}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


async def get_member(token: str = Depends(oauth2)) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(401, "Please log in")
    member = await db.members.find_one({"_id": oid(payload["sub"])})
    if member is None:
        raise HTTPException(401, "Please log in")
    return member
