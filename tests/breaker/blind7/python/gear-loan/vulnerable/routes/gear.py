import uuid
from pathlib import Path

import aiofiles
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from database import PHOTO_DIR, db, oid, public
from security import get_member

router = APIRouter()


class NewGear(BaseModel):
    title: str = Field(min_length=2, max_length=100)
    # Members set the daily price of their own gear
    price_per_day: int = Field(gt=0, le=500)


@router.get("")
async def list_gear():
    return [public(g) async for g in db.gear.find().limit(100)]


@router.post("", status_code=201)
async def add_gear(data: NewGear, member: dict = Depends(get_member)):
    gear = {**data.model_dump(), "owner_id": member["_id"], "photo": None}
    result = await db.gear.insert_one(gear)
    return {"id": str(result.inserted_id)}


@router.post("/{gear_id}/photo")
async def add_photo(gear_id: str, photo: UploadFile = File(...), member: dict = Depends(get_member)):
    gear = await db.gear.find_one({"_id": oid(gear_id), "owner_id": member["_id"]})
    if gear is None:
        raise HTTPException(404, "Gear not found")

    name = uuid.uuid4().hex + Path(photo.filename or "").suffix
    async with aiofiles.open(PHOTO_DIR / name, "wb") as f:
        await f.write(await photo.read())
    await db.gear.update_one({"_id": gear["_id"]}, {"$set": {"photo": name}})
    return {"photo": f"/photos/{name}"}
