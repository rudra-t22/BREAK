import hashlib
import secrets
from datetime import datetime, timedelta

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlmodel import select

from ..deps import Db, Me, make_token
from ..models import SignUp, User
from ..settings import settings

router = APIRouter(tags=["accounts"])


class CodeRequest(BaseModel):
    email: str


class CodeLogin(BaseModel):
    email: str
    code: str


def digest(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def send_mail(to: str, subject: str, text: str) -> None:
    httpx.post(
        settings.mail_api_url,
        headers={"Authorization": f"Bearer {settings.mail_api_key}"},
        json={"to": to, "subject": subject, "text": text},
        timeout=10,
    )


@router.post("/signup", status_code=201)
def signup(data: SignUp, db: Db):
    if db.exec(select(User).where(User.email == data.email.lower())).first():
        raise HTTPException(409, "This email already has an account")
    user = User(email=data.email.lower(), full_name=data.full_name, subjects=data.subjects, role=data.role)
    db.add(user)
    db.commit()
    return {"message": "Welcome! Now log in with your email."}


@router.post("/login/code")
def request_code(data: CodeRequest, db: Db):
    user = db.exec(select(User).where(User.email == data.email.lower())).first()
    if user:
        code = secrets.token_urlsafe(32)
        user.login_code = digest(code)
        user.login_code_expires = datetime.utcnow() + timedelta(minutes=30)
        db.add(user)
        db.commit()
        send_mail(user.email, "Your login link", f"Log in here: {settings.site_url}/login#{code}")
    return {"message": "Check your inbox"}


@router.post("/login")
def login(data: CodeLogin, db: Db):
    user = db.exec(
        select(User).where(User.email == data.email.lower(), User.login_code == digest(data.code))
    ).first()
    if user is None or user.login_code_expires < datetime.utcnow():
        raise HTTPException(401, "Wrong or expired code")
    user.login_code = None
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"token": make_token(user)}


@router.get("/me")
def me(user: Me):
    return {"id": user.id, "name": user.full_name, "role": user.role, "approved": user.approved}
