import os
from pathlib import Path

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException
from motor.motor_asyncio import AsyncIOMotorClient

mongo = AsyncIOMotorClient(os.environ["MONGODB_URI"])
db = mongo["lease_lens"]

STORAGE = Path("storage")
STORAGE.mkdir(exist_ok=True)


def oid(value: str) -> ObjectId:
    try:
        return ObjectId(value)
    except InvalidId:
        raise HTTPException(404, "Not found")
