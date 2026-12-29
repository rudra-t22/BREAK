import os
from pathlib import Path

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException
from motor.motor_asyncio import AsyncIOMotorClient

PHOTO_DIR = Path(__file__).parent / "photos"
PHOTO_DIR.mkdir(exist_ok=True)

client = AsyncIOMotorClient(os.environ["MONGO_URL"])
db = client["gearloan"]


async def prepare():
    await db.members.create_index("email", unique=True)
    await db.vouchers.create_index("code", unique=True)


def oid(value: str) -> ObjectId:
    try:
        return ObjectId(value)
    except InvalidId:
        raise HTTPException(404, "Not found")


def public(doc: dict) -> dict:
    """Mongo documents with ids as text, so that they fit in JSON."""
    return {("id" if k == "_id" else k): (str(v) if isinstance(v, ObjectId) else v) for k, v in doc.items()}
