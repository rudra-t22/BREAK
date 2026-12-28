from typing import Optional

from pydantic import BaseModel


class UserCreate(BaseModel):
    email: str
    password: str
    full_name: str
    role: Optional[str] = "user"


class LoginIn(BaseModel):
    email: str
    password: str
