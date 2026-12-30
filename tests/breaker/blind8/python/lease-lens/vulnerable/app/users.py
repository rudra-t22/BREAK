from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from passlib.context import CryptContext
from pymongo.errors import DuplicateKeyError

from .store import db, oid

router = APIRouter()
pwd = CryptContext(schemes=["bcrypt"])


async def tenant(request: Request) -> dict:
    user_id = request.session.get("user")
    user = await db.tenants.find_one({"_id": oid(user_id)}) if user_id else None
    if user is None:
        raise HTTPException(401, "Please sign in")
    return user


Tenant = Annotated[dict, Depends(tenant)]


@router.post("/signup")
async def signup(request: Request, email: Annotated[str, Form()], password: Annotated[str, Form(min_length=10)]):
    try:
        made = await db.tenants.insert_one({"email": email.lower(), "hash": pwd.hash(password)})
    except DuplicateKeyError:
        raise HTTPException(400, "Could not sign you up")
    request.session["user"] = str(made.inserted_id)
    return {"ok": True}


@router.post("/signin")
async def signin(request: Request, email: Annotated[str, Form()], password: Annotated[str, Form()]):
    user = await db.tenants.find_one({"email": email.lower()})
    if user is None or not pwd.verify(password, user["hash"]):
        raise HTTPException(401, "Wrong email or password")
    request.session["user"] = str(user["_id"])
    return {"ok": True}
