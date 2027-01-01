from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Member
from app.schemas import JoinRequest, LoginRequest
from app.security import hasher, make_token

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/join", status_code=201)
def join(body: JoinRequest, session: Session = Depends(get_session)):
    if session.scalar(select(Member).where(Member.email == body.email)):
        raise HTTPException(409, "That email is already registered")
    member = Member(
        email=body.email,
        password_hash=hasher.hash(body.password),
        display_name=body.display_name,
        role="borrower",
    )
    session.add(member)
    session.commit()
    return {"token": make_token(member)}


@router.post("/login")
def login(body: LoginRequest, session: Session = Depends(get_session)):
    member = session.scalar(select(Member).where(Member.email == body.email))
    if member is None or not hasher.verify(body.password, member.password_hash):
        raise HTTPException(401, "Wrong email or password")
    return {"token": make_token(member)}
