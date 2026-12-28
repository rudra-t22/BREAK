import os

import jwt
from fastapi import Header, HTTPException


def current_user_id(authorization: str = Header(default="")) -> int:
    try:
        payload = jwt.decode(authorization.removeprefix("Bearer "), os.environ["JWT_SECRET"], algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return int(payload["sub"])
