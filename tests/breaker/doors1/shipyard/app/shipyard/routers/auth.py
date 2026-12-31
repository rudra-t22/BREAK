from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from shipyard import config
from shipyard.repo import repo
from shipyard.security.tokens import issue, passwords

router = APIRouter(prefix="/auth")


class Credentials(BaseModel):
    email: str
    password: str


@router.post("/register", status_code=201)
def register(body: Credentials):
    if not config.SIGNUP_OPEN:
        raise HTTPException(403, "Sign-up is closed")
    if repo.account_by_email(body.email):
        raise HTTPException(409, "Email already used")
    account = repo.add_account(body.email, passwords.hash(body.password))
    return {"token": issue(account.id)}


@router.post("/login")
def login(body: Credentials):
    account = repo.account_by_email(body.email)
    if account is None or not passwords.verify(body.password, account.password_hash):
        raise HTTPException(401, "Wrong email or password")
    return {"token": issue(account.id)}
