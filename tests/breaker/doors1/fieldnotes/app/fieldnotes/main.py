from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from fieldnotes.routes import admin, notebooks, shares
from fieldnotes.settings import settings

app = FastAPI(title="Fieldnotes API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.fieldnotes.example.com"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["authorization", "content-type"],
)

app.include_router(notebooks.router, prefix="/api")
app.include_router(shares.router, prefix="/api")
app.include_router(admin.router, prefix="/api")


@app.get("/api/status")
def status():
    return {"ok": True, "issuer": settings.clerk_issuer}
