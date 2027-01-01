import random
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr, Field
from pymongo.errors import DuplicateKeyError

from gigpass.identity import sign_token
from gigpass.mailer import send_mail
from gigpass.mongo import mongo

users_router = APIRouter(prefix="/users")


class NewUser(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=72)


class ForgotIn(BaseModel):
    email: EmailStr


class ResetIn(BaseModel):
    email: EmailStr
    code: str = Field(max_length=64)
    password: str = Field(min_length=10, max_length=72)


def hash_pw(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())


@users_router.post("", status_code=201)
def sign_up(body: NewUser):
    try:
        result = mongo.users.insert_one(
            {"email": body.email, "pw": hash_pw(body.password), "kind": "fan"}
        )
    except DuplicateKeyError:
        raise HTTPException(409, "Already registered")
    return {"token": sign_token(result.inserted_id)}


@users_router.post("/session")
def sign_in(body: NewUser):
    user = mongo.users.find_one({"email": body.email})
    if not user or not bcrypt.checkpw(body.password.encode(), user["pw"]):
        raise HTTPException(401, "Wrong email or password")
    return {"token": sign_token(user["_id"])}


@users_router.post("/forgot")
def forgot(body: ForgotIn):
    if mongo.users.find_one({"email": body.email}):
        code = str(random.randint(100000, 999999))
        mongo.resets.replace_one(
            {"email": body.email},
            {"email": body.email, "code": code, "until": datetime.now(timezone.utc) + timedelta(minutes=30)},
            upsert=True,
        )
        send_mail(body.email, "Your reset code", f"Use this code to set a new password: {code}")
    return {"sent": True}


@users_router.post("/reset")
def reset(body: ResetIn):
    ticket = mongo.resets.find_one_and_delete(
        {"email": body.email, "code": body.code, "until": {"$gt": datetime.now(timezone.utc)}}
    )
    if not ticket:
        raise HTTPException(400, "That code is not valid")
    mongo.users.update_one({"email": body.email}, {"$set": {"pw": hash_pw(body.password)}})
    return {"changed": True}
