from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from market import store
from market.identity import optional_uid, require_user

router = APIRouter(prefix="/api/orders")


class OrderIn(BaseModel):
    listing_id: str
    ship_to: str
    contact_email: str


@router.post("", status_code=201)
def place_order(body: OrderIn, uid: str | None = Depends(optional_uid)):
    listing = store.get("listings", body.listing_id)
    if listing is None or listing.get("state") != "live":
        raise HTTPException(409, "Not available")
    order_id = store.add(
        "orders",
        {**body.model_dump(), "buyer_id": uid, "seller_id": listing["seller_id"], "state": "new"},
    )
    return {"id": order_id}


@router.get("")
def my_orders(uid: str = Depends(require_user)):
    return store.where("orders", "buyer_id", uid)


@router.get("/{order_id}")
def order_detail(order_id: str, uid: str = Depends(require_user)):
    order = store.get("orders", order_id)
    if order is None:
        raise HTTPException(404, "No such order")
    return order


@router.post("/{order_id}/shipped")
def mark_shipped(order_id: str, uid: str = Depends(require_user)):
    order = store.get("orders", order_id)
    if order is None or order["seller_id"] != uid:
        raise HTTPException(404, "No such order")
    store.patch("orders", order_id, {"state": "shipped"})
    return {"state": "shipped"}
