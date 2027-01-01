from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException
from pymongo import MongoClient

from gigpass.env import MONGO_URL

mongo = MongoClient(MONGO_URL, tz_aware=True)["gigpass"]


def oid(raw: str) -> ObjectId:
    try:
        return ObjectId(raw)
    except (InvalidId, TypeError):
        raise HTTPException(404, "Not found")


def ensure_indexes():
    mongo.users.create_index("email", unique=True)
    mongo.promos.create_index("code", unique=True)
    mongo.redemptions.create_index([("code", 1), ("user_id", 1)], unique=True)
