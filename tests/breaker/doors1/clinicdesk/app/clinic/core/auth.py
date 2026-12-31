from enum import Enum
from typing import Annotated

import jwt
from fastapi import Depends, Header, HTTPException
from pydantic import BaseModel

from clinic.core.config import settings
from clinic.core.database import fetch_one


class Role(str, Enum):
    patient = "patient"
    nurse = "nurse"
    doctor = "doctor"
    manager = "manager"


class User(BaseModel):
    id: str
    email: str
    role: Role


DEMO_USER = User(id="00000000-demo", email="demo@example.com", role=Role.doctor)


def decode_token(token: str) -> dict:
    return jwt.decode(
        token,
        settings.supabase_jwt_secret,
        algorithms=["HS256"],
        audience="authenticated",
    )


def get_current_user(authorization: Annotated[str | None, Header()] = None) -> User:
    if settings.demo_mode and not authorization:
        return DEMO_USER
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    try:
        claims = decode_token(authorization.removeprefix("Bearer "))
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid token")
    profile = fetch_one("profiles", id=claims["sub"])
    role = profile["role"] if profile else Role.patient
    return User(id=claims["sub"], email=claims.get("email", ""), role=role)


def require_roles(*roles: Role):
    allowed = set(roles)

    def dependency(user: Annotated[User, Depends(get_current_user)]) -> User:
        if user.role not in allowed:
            raise HTTPException(403, "Your role does not allow this")
        return user

    return dependency


CurrentUser = Annotated[User, Depends(get_current_user)]
ClinicalUser = Annotated[User, Depends(require_roles(Role.nurse, Role.doctor))]
DoctorUser = Annotated[User, Depends(require_roles(Role.doctor))]
ManagerUser = Annotated[User, Depends(require_roles(Role.manager))]
