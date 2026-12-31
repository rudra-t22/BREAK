from fastapi import APIRouter, HTTPException
from passlib.hash import pbkdf2_sha256
from pydantic import BaseModel

from ..security.tokens import issue_token
from ..store import store

router = APIRouter(prefix="/auth", tags=["auth"])


class Credentials(BaseModel):
    email: str
    password: str


@router.post("/login")
def login(body: Credentials):
    member = store.member_by_email(body.email)
    if member is None or not pbkdf2_sha256.verify(body.password, member.password_hash):
        raise HTTPException(status_code=401, detail="Wrong email or password")
    return {"token": issue_token(member.id, member.rank)}
