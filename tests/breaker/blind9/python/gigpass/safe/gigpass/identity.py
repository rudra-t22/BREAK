from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from gigpass.env import TOKEN_KEY
from gigpass.mongo import mongo, oid

scheme = HTTPBearer()


def sign_token(user_id) -> str:
    payload = {"uid": str(user_id), "exp": datetime.now(timezone.utc) + timedelta(hours=8)}
    return jwt.encode(payload, TOKEN_KEY, algorithm="HS256")


def viewer(creds: HTTPAuthorizationCredentials = Depends(scheme)) -> dict:
    try:
        payload = jwt.decode(creds.credentials, TOKEN_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Token expired or invalid")
    user = mongo.users.find_one({"_id": oid(payload["uid"])})
    if not user:
        raise HTTPException(401, "Account not found")
    return user


def door_staff(user: dict = Depends(viewer)) -> dict:
    if user.get("kind") != "door":
        raise HTTPException(403, "Door staff only")
    return user
