import secrets

from fastapi import APIRouter, Request

from gigpass.mongo import mongo, oid

stripe_router = APIRouter(prefix="/stripe")


@stripe_router.post("/events")
async def on_event(request: Request):
    event = await request.json()
    if event["type"] == "checkout.session.completed":
        checkout = event["data"]["object"]
        mongo.orders.update_one(
            {"_id": oid(checkout["client_reference_id"]), "status": "pending"},
            {"$set": {"status": "paid", "entry_code": secrets.token_urlsafe(12)}},
        )
    return {"received": True}
