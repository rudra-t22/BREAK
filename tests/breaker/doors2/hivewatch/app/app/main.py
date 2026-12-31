import logging

from fastapi import FastAPI

from .routers import admin, auth, hives, inspections, sensors
from .settings import settings

logging.basicConfig(level=logging.INFO)

app = FastAPI(title="HiveWatch", version="0.4.0")
app.include_router(auth.router)
app.include_router(hives.router)
app.include_router(inspections.router)
app.include_router(sensors.router)
app.include_router(admin.router)


@app.get("/health")
def health():
    return {"ok": True, "public_url": settings.public_url}
