from fastapi import FastAPI

from gigpass.mongo import ensure_indexes
from gigpass.routes_door import door_router
from gigpass.routes_gigs import gigs_router
from gigpass.routes_orders import orders_router
from gigpass.routes_stripe import stripe_router
from gigpass.routes_users import users_router

ensure_indexes()
app = FastAPI(title="GigPass")
app.include_router(users_router)
app.include_router(gigs_router)
app.include_router(orders_router)
app.include_router(stripe_router)
app.include_router(door_router)
