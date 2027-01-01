from fastapi import FastAPI

from app.db import Base, engine
from app.routers import auth, catalogue, loans, stewards

Base.metadata.create_all(engine)

app = FastAPI(title="Toolshed")
app.include_router(auth.router)
app.include_router(catalogue.router)
app.include_router(loans.router)
app.include_router(stewards.router)


@app.get("/health")
def health():
    return {"ok": True}
