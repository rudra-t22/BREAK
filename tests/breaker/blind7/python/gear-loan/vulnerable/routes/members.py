from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError

from database import db
from security import create_token, get_member, passwords

router = APIRouter()


class NewMember(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=10, max_length=200)


@router.post("/members", status_code=201)
async def join(data: NewMember):
    member = {
        "name": data.name,
        "email": data.email.lower(),
        "password": passwords.hash(data.password),
        "balance": 0,
    }
    try:
        result = await db.members.insert_one(member)
    except DuplicateKeyError:
        raise HTTPException(409, "Email already registered")
    return {"access_token": create_token(result.inserted_id), "token_type": "bearer"}


@router.post("/token")
async def login(form: OAuth2PasswordRequestForm = Depends()):
    member = await db.members.find_one({"email": form.username.lower()})
    if member is None or not passwords.verify(form.password, member["password"]):
        raise HTTPException(401, "Wrong email or password")
    return {"access_token": create_token(member["_id"]), "token_type": "bearer"}


@router.get("/me")
async def me(member: dict = Depends(get_member)):
    return {"name": member["name"], "email": member["email"], "balance": member["balance"]}
