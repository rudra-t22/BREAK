import stripe
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel

from market import store
from market.identity import require_user
from market.settings import settings

router = APIRouter(prefix="/api")


class BankDetails(BaseModel):
    iban: str
    holder: str


@router.get("/sellers/{seller_id}/payouts")
def payouts(seller_id: str):
    return store.where("payouts", "seller_id", seller_id)


@router.put("/sellers/me/bank")
def set_bank(body: BankDetails, uid: str = Depends(require_user)):
    store.patch("sellers", uid, {"bank": body.model_dump()})
    return {"saved": True}


@router.post("/payments/webhook")
async def stripe_webhook(request: Request, stripe_signature: str = Header()):
    payload = await request.body()
    try:
        event = stripe.Webhook.construct_event(
            payload, stripe_signature, settings.stripe_webhook_secret
        )
    except (ValueError, stripe.SignatureVerificationError):
        raise HTTPException(400, "Bad signature")
    if event["type"] == "payment_intent.succeeded":
        order_id = event["data"]["object"]["metadata"]["order_id"]
        store.patch("orders", order_id, {"state": "paid"})
    return {"received": True}


def ops_header(x_ops_token: str = Header(default="")):
    if x_ops_token != settings.ops_token:
        raise HTTPException(403, "No")


@router.post("/ops/payouts/run", dependencies=[Depends(ops_header)])
def run_payouts():
    paid = 0
    for order in store.where("orders", "state", "shipped"):
        store.add("payouts", {"seller_id": order["seller_id"], "order": order["id"]})
        store.patch("orders", order["id"], {"state": "settled"})
        paid += 1
    return {"paid": paid}
