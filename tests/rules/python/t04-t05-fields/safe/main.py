import stripe
from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI()


class Gift(BaseModel):
    amount: int = Field(ge=100)


class Tip(BaseModel):
    amount: int


class Pay(BaseModel):
    order_id: int


@app.post("/support/donate")
def support(body: Gift):
    return stripe.PaymentIntent.create(amount=body.amount, currency="usd")


@app.post("/thanks")
def leave_tip(body: Tip):
    return stripe.PaymentIntent.create(amount=body.amount, currency="usd")


@app.post("/pay-what-you-like")
def pay(body: Tip):
    return stripe.PaymentIntent.create(
        amount=body.amount, currency="usd", metadata={"type": "donation"}
    )


@app.post("/checkout")
def checkout(body: Pay, db: Session = Depends(get_db)):
    order = db.query(Order).filter(Order.id == body.order_id).first()
    other = Order.query.get(body.order_id)
    total = PRICE * order.quantity + PRICE * other.quantity
    return stripe.PaymentIntent.create(amount=total, currency="usd")
