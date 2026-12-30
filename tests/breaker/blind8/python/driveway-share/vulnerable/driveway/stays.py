from typing import Annotated

import stripe
from fastapi import APIRouter, Header, HTTPException, Request

from .security import Db, Me
from .settings import settings
from .shapes import StayIn
from .tables import Spot, Stay

stripe.api_key = settings.stripe_key
router = APIRouter(prefix="/stays")


@router.post("", status_code=201)
def book(data: StayIn, me: Me, db: Db):
    spot = db.get(Spot, data.spot_id)
    if spot is None:
        raise HTTPException(404, "No such spot")
    stay = Stay(**data.model_dump(), driver_id=me.id)
    db.add(stay)
    db.commit()
    db.refresh(stay)
    intent = stripe.PaymentIntent.create(
        amount=stay.price_cents, currency="gbp", metadata={"stay_id": str(stay.id)}
    )
    return {"stay_id": stay.id, "client_secret": intent.client_secret}


@router.post("/{stay_id}/confirm")
def confirm(stay_id: int, me: Me, db: Db):
    stay = db.get(Stay, stay_id)
    if stay is None or stay.driver_id != me.id:
        raise HTTPException(404, "No such stay")
    stay.paid = True
    db.add(stay)
    db.commit()
    return {"paid": True}


@router.post("/refund-hook")
async def refund_hook(request: Request, stripe_signature: Annotated[str, Header()], db: Db):
    body = await request.body()
    try:
        event = stripe.Webhook.construct_event(body, stripe_signature, settings.stripe_webhook_secret)
    except (ValueError, stripe.SignatureVerificationError):
        raise HTTPException(400, "Bad signature")
    if event["type"] == "charge.refunded":
        stay = db.get(Stay, int(event["data"]["object"]["metadata"]["stay_id"]))
        stay.paid = False
        db.add(stay)
        db.commit()
    return {"ok": True}


@router.get("/{stay_id}/gate")
def gate_code(stay_id: int, me: Me, db: Db):
    stay = db.get(Stay, stay_id)
    if stay is None or stay.driver_id != me.id or not stay.paid:
        raise HTTPException(404, "No paid stay found")
    return {"gate_code": db.get(Spot, stay.spot_id).gate_code}
