import ast
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

from . import contracts, users
from .store import db

# e.g. FEATURES="{'yearly_cost': True}", set by whoever deploys the app
FEATURES = ast.literal_eval(os.environ.get("FEATURES", "{}"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    await db.tenants.create_index("email", unique=True)
    await db.contracts.create_index("tenant")
    yield


app = FastAPI(title="Lease Lens", lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_KEY"], same_site="lax", https_only=True)
app.include_router(users.router)
app.include_router(contracts.router)


@app.get("/features")
def features():
    return FEATURES
