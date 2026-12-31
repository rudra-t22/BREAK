from fastapi import FastAPI

from ledgerly.db import Base, engine
from ledgerly.routers import customers, integrations, invoices, orgs

app = FastAPI(title="Ledgerly", version="1.4.0")
app.include_router(invoices.router, prefix="/api/v1")
app.include_router(invoices.shared, prefix="/api/v1")
app.include_router(customers.router, prefix="/api/v1")
app.include_router(orgs.router, prefix="/api/v1")
app.include_router(integrations.router, prefix="/api/v1")


@app.on_event("startup")
def create_tables() -> None:
    Base.metadata.create_all(engine)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
