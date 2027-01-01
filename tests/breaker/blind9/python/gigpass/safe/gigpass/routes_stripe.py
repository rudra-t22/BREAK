import secrets

import stripe
from fastapi import APIRouter, HTTPException, Request

from gigpass.env import STRIPE_WEBHOOK_SECRET
from gigpass.mongo import mongo, oid

stripe_router = APIRouter(prefix="/stripe")


@stripe_router.post("/events")
async def on_event(request: Request):
    payload = await request.body()
    try:
        event = stripe.Webhook.construct_event(
            payload, request.headers.get("stripe-signature", ""), STRIPE_WEBHOOK_SECRET
        )
    except (ValueError, stripe.SignatureVerificationError):
        raise HTTPException(400, "Bad signature")
    if event["type"] == "checkout.session.completed":
        checkout = event["data"]["object"]
        if checkout["payment_status"] == "paid":
            mongo.orders.update_one(
                {
                    "_id": oid(checkout["client_reference_id"]),
                    "status": "pending",
                    "total_cents": checkout["amount_total"],
                },
                {"$set": {"status": "paid", "entry_code": secrets.token_urlsafe(12)}},
            )
    return {"received": True}
