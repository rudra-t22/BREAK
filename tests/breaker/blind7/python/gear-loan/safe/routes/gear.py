import uuid

import aiofiles
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from database import PHOTO_DIR, db, oid, public
from security import get_member

router = APIRouter()

MAX_PHOTO_BYTES = 5 * 1024 * 1024


def photo_suffix(content: bytes) -> str | None:
    if content.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    return None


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

    content = await photo.read(MAX_PHOTO_BYTES + 1)
    if len(content) > MAX_PHOTO_BYTES:
        raise HTTPException(413, "Photos can be 5 MB at most")
    suffix = photo_suffix(content)
    if suffix is None:
        raise HTTPException(415, "Only JPG and PNG photos")

    name = uuid.uuid4().hex + suffix
    async with aiofiles.open(PHOTO_DIR / name, "wb") as f:
        await f.write(content)
    await db.gear.update_one({"_id": gear["_id"]}, {"$set": {"photo": name}})
    return {"photo": f"/photos/{name}"}
