from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from database import db
from security import get_member

router = APIRouter()


class Redeem(BaseModel):
    code: str


@router.post("/redeem")
async def redeem(data: Redeem, member: dict = Depends(get_member)):
    voucher = await db.vouchers.find_one({"code": data.code.strip().upper()})
    if voucher is None or voucher.get("used_by"):
        raise HTTPException(400, "This voucher is not valid")

    await db.members.update_one({"_id": member["_id"]}, {"$inc": {"balance": voucher["amount"]}})
    await db.vouchers.update_one({"_id": voucher["_id"]}, {"$set": {"used_by": member["_id"]}})
    return {"added": voucher["amount"]}
