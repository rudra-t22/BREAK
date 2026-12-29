from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from database import db
from security import get_member

router = APIRouter()


class Redeem(BaseModel):
    code: str


@router.post("/redeem")
async def redeem(data: Redeem, member: dict = Depends(get_member)):
    # Finds and claims the voucher in one step: only one request can get it
    voucher = await db.vouchers.find_one_and_update(
        {"code": data.code.strip().upper(), "used_by": None},
        {"$set": {"used_by": member["_id"]}},
    )
    if voucher is None:
        raise HTTPException(400, "This voucher is not valid")

    await db.members.update_one({"_id": member["_id"]}, {"$inc": {"balance": voucher["amount"]}})
    return {"added": voucher["amount"]}
