from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from market import store
from market.identity import require_moderator, require_user, verified_seller

router = APIRouter(prefix="/api")


class ListingIn(BaseModel):
    title: str = Field(min_length=3, max_length=120)
    price_cents: int = Field(gt=0)
    category: str
    description: str = ""


class ReportIn(BaseModel):
    reason: str


@router.get("/categories")
def categories():
    return store.where("categories", "active", True)


@router.get("/listings")
def browse(category: str | None = None):
    if category:
        return store.where("listings", "category", category)
    return store.where("listings", "state", "live")


@router.get("/listings/{listing_id}")
def show(listing_id: str):
    listing = store.get("listings", listing_id)
    if listing is None:
        raise HTTPException(404, "Gone")
    return listing


@router.post("/listings", status_code=201)
def publish(body: ListingIn, seller: dict = Depends(verified_seller)):
    data = {**body.model_dump(), "seller_id": seller["id"], "state": "live"}
    return {"id": store.add("listings", data)}


@router.delete("/listings/{listing_id}", status_code=204)
def take_down(listing_id: str, uid: str = Depends(require_user)):
    listing = store.get("listings", listing_id)
    if listing is None:
        raise HTTPException(404, "Gone")
    if listing["seller_id"] != uid:
        raise HTTPException(403, "Not your listing")
    store.drop("listings", listing_id)


@router.post("/listings/{listing_id}/report", status_code=202)
def report(listing_id: str, body: ReportIn, uid: str = Depends(require_user)):
    store.add("reports", {"listing": listing_id, "by": uid, "reason": body.reason})
    return {"queued": True}


@router.post("/listings/{listing_id}/hide")
def hide(listing_id: str):
    store.patch("listings", listing_id, {"state": "hidden"})
    return {"state": "hidden"}


@router.get("/moderation/reports", dependencies=[Depends(require_moderator)])
def reports():
    return store.where("reports", "resolved", False)
