import os

import stripe
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from auth import current_user_id
from database import Base, Order, Plant, engine, get_db

stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
Base.metadata.create_all(engine)
app = FastAPI(title="Plant Shop")


class OrderIn(BaseModel):
    plant_id: int
    quantity: int = Field(ge=1, le=25)


class DonationIn(BaseModel):
    amount_cents: int = Field(ge=100, le=100000)


class CheckoutIn(BaseModel):
    order_id: int
    amount: int


@app.get("/plants")
def list_plants(db: Session = Depends(get_db)):
    return db.query(Plant).all()


@app.post("/orders")
def create_order(body: OrderIn, db: Session = Depends(get_db), user_id: int = Depends(current_user_id)):
    plant = db.get(Plant, body.plant_id)
    if plant is None:
        raise HTTPException(404, "Plant not found")
    order = Order(user_id=user_id, plant_id=plant.id, quantity=body.quantity)
    db.add(order)
    db.commit()
    return {"id": order.id, "total_cents": plant.price_cents * body.quantity}


@app.post("/checkout")
def checkout(body: CheckoutIn, db: Session = Depends(get_db), user_id: int = Depends(current_user_id)):
    order = db.query(Order).filter(Order.id == body.order_id, Order.user_id == user_id).first()
    if order is None:
        raise HTTPException(404, "Order not found")
    total = db.get(Plant, order.plant_id).price_cents * order.quantity
    session = stripe.checkout.Session.create(
        mode="payment",
        line_items=[
            {
                "price_data": {
                    "currency": "usd",
                    "product_data": {"name": "Plant order"},
                    "unit_amount": total,
                },
                "quantity": 1,
            }
        ],
        metadata={"order_id": str(order.id)},
        success_url="https://example.com/success",
        cancel_url="https://example.com/cancel",
    )
    return {"url": session.url}


@app.post("/donate")
def donate(body: DonationIn):
    intent = stripe.PaymentIntent.create(amount=body.amount_cents, currency="usd", metadata={"kind": "donation"})
    return {"client_secret": intent.client_secret}


@app.get("/orders/{order_id}")
def get_order(order_id: int, db: Session = Depends(get_db), user_id: int = Depends(current_user_id)):
    order = db.query(Order).filter(Order.id == order_id).first()
    if order is None or order.user_id != user_id:
        raise HTTPException(404, "Order not found")
    return order


@app.post("/stripe/webhook")
async def stripe_webhook(request: Request, db: Session = Depends(get_db)):
    payload = await request.body()
    try:
        event = stripe.Webhook.construct_event(
            payload, request.headers.get("stripe-signature"), os.environ["STRIPE_WEBHOOK_SECRET"]
        )
    except (ValueError, stripe.error.SignatureVerificationError):
        raise HTTPException(400, "Invalid signature")
    if event["type"] == "checkout.session.completed":
        order_id = int(event["data"]["object"]["metadata"]["order_id"])
        order = db.get(Order, order_id)
        if order:
            order.status = "paid"
            db.commit()
    return {"ok": True}
