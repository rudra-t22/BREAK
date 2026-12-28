import stripe
from fastapi import FastAPI

from schemas import Booking, Line

app = FastAPI()


@app.post("/order")
def order(body: Line):
    total = PRICES[body.sku] * body.qty
    return stripe.PaymentIntent.create(amount=total, currency="usd")


@app.post("/order2")
def order_again(body: Line):
    Order.create(sku=body.sku, quantity=body.qty)


@app.post("/book")
def book(body: Booking):
    return stripe.PaymentIntent.create(amount=RATE * body.nights, currency="usd")
