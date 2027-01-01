from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlmodel import Session, select

from core.auth import issue_cookie, signed_in
from core.database import db_session
from core.forms import Credentials, ProfilePatch
from core.tables import Account

router = APIRouter(prefix="/account")
passwords = PasswordHasher()


@router.post("/register", status_code=201)
def register(form: Credentials, response: Response, session: Session = Depends(db_session)):
    if session.exec(select(Account).where(Account.username == form.username)).first():
        raise HTTPException(409, "Username taken")
    account = Account(username=form.username, password_digest=passwords.hash(form.password))
    session.add(account)
    session.commit()
    session.refresh(account)
    issue_cookie(response, account)
    return {"username": account.username}


@router.post("/login")
def login(form: Credentials, response: Response, session: Session = Depends(db_session)):
    account = session.exec(select(Account).where(Account.username == form.username)).first()
    if account is None:
        raise HTTPException(401, "Wrong username or password")
    try:
        passwords.verify(account.password_digest, form.password)
    except VerifyMismatchError:
        raise HTTPException(401, "Wrong username or password")
    issue_cookie(response, account)
    return {"username": account.username}


@router.get("/me")
def me(account: Account = Depends(signed_in)):
    return {"username": account.username, "plan": account.plan, "diet": account.diet}


@router.patch("/me")
def edit_me(patch: ProfilePatch, account: Account = Depends(signed_in), session: Session = Depends(db_session)):
    for field, value in patch.model_dump(exclude_unset=True).items():
        setattr(account, field, value)
    session.add(account)
    session.commit()
    return {"saved": True}
