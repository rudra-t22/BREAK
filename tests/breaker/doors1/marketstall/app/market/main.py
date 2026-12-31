from fastapi import FastAPI

from market.identity import firebase_gate
from market.web import listings, money, orders

app = FastAPI(title="Marketstall")
app.middleware("http")(firebase_gate)

app.include_router(listings.router)
app.include_router(orders.router)
app.include_router(money.router)


@app.get("/ping")
def ping():
    return "pong"
