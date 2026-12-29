from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from database import db, oid, public
from security import get_member

router = APIRouter()


class NewLoan(BaseModel):
    gear_id: str
    days: int = Field(ge=1, le=30)


@router.get("")
async def my_loans(member: dict = Depends(get_member)):
    return [public(loan) async for loan in db.loans.find({"borrower_id": member["_id"]})]


@router.post("", status_code=201)
async def borrow(data: NewLoan, member: dict = Depends(get_member)):
    gear = await db.gear.find_one({"_id": oid(data.gear_id)})
    if gear is None:
        raise HTTPException(404, "Gear not found")

    price = gear["price_per_day"] * data.days
    charged = await db.members.update_one(
        {"_id": member["_id"], "balance": {"$gte": price}},
        {"$inc": {"balance": -price}},
    )
    if charged.modified_count == 0:
        raise HTTPException(402, "Not enough balance")

    loan = {
        "gear_id": gear["_id"],
        "borrower_id": member["_id"],
        "price": price,
        "due": datetime.now(timezone.utc) + timedelta(days=data.days),
        "address": None,
    }
    result = await db.loans.insert_one(loan)
    return {"id": str(result.inserted_id), "price": price}


class Delivery(BaseModel):
    address: str


@router.patch("/{loan_id}/delivery")
async def set_delivery(loan_id: str, data: Delivery, member: dict = Depends(get_member)):
    loan = await db.loans.find_one_and_update(
        {"_id": oid(loan_id), "borrower_id": member["_id"]},
        {"$set": {"address": data.address}},
        return_document=True,
    )
    if loan is None:
        raise HTTPException(404, "Loan not found")
    return public(loan)
