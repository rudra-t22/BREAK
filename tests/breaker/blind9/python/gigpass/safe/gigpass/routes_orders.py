from datetime import datetime, timezone

import stripe
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError

from gigpass.env import PUBLIC_URL, STRIPE_KEY
from gigpass.identity import viewer
from gigpass.mongo import mongo, oid

stripe.api_key = STRIPE_KEY
orders_router = APIRouter(prefix="/orders")


class OrderIn(BaseModel):
    gig_id: str
    seats: int = Field(ge=1, le=8)
    promo: str | None = Field(default=None, max_length=30)


def show_order(order: dict) -> dict:
    return {
        "id": str(order["_id"]),
        "gig_id": str(order["gig_id"]),
        "seats": order["seats"],
        "total_cents": order["total_cents"],
        "status": order["status"],
        "entry_code": order.get("entry_code"),
    }


def apply_promo(code: str, user_id, total: int) -> int:
    promo = mongo.promos.find_one({"code": code.upper()})
    if not promo:
        raise HTTPException(400, "Unknown promo code")
    try:
        mongo.redemptions.insert_one(
            {"code": promo["code"], "user_id": user_id, "at": datetime.now(timezone.utc)}
        )
    except DuplicateKeyError:
        raise HTTPException(400, "You already used this code")
    claimed = mongo.promos.update_one(
        {"_id": promo["_id"], "uses_left": {"$gt": 0}}, {"$inc": {"uses_left": -1}}
    )
    if claimed.modified_count != 1:
        raise HTTPException(400, "This code is used up")
    return total - total * promo["percent"] // 100


@orders_router.post("", status_code=201)
def place_order(body: OrderIn, user: dict = Depends(viewer)):
    gig = mongo.gigs.find_one({"_id": oid(body.gig_id)})
    if not gig:
        raise HTTPException(404, "No such gig")
    total = gig["price_cents"] * body.seats
    if body.promo:
        total = apply_promo(body.promo, user["_id"], total)
    held = mongo.gigs.update_one(
        {"_id": gig["_id"], "seats_left": {"$gte": body.seats}}, {"$inc": {"seats_left": -body.seats}}
    )
    if held.modified_count != 1:
        raise HTTPException(409, "Sold out")
    order = {
        "user_id": user["_id"],
        "gig_id": gig["_id"],
        "seats": body.seats,
        "total_cents": total,
        "status": "pending",
    }
    order["_id"] = mongo.orders.insert_one(order).inserted_id
    checkout = stripe.checkout.Session.create(
        mode="payment",
        client_reference_id=str(order["_id"]),
        line_items=[
            {
                "quantity": 1,
                "price_data": {
                    "currency": "eur",
                    "unit_amount": total,
                    "product_data": {"name": f"{body.seats} x {gig['artist']}"},
                },
            }
        ],
        success_url=f"{PUBLIC_URL}/thanks",
        cancel_url=f"{PUBLIC_URL}/cancelled",
    )
    return {"order": show_order(order), "pay_url": checkout.url}


@orders_router.get("")
def history(user: dict = Depends(viewer)):
    return [show_order(o) for o in mongo.orders.find({"user_id": user["_id"]}).limit(100)]


@orders_router.get("/{order_id}")
def receipt(order_id: str, user: dict = Depends(viewer)):
    order = mongo.orders.find_one({"_id": oid(order_id), "user_id": user["_id"]})
    if not order:
        raise HTTPException(404, "No such order")
    return show_order(order)
