from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlmodel import SQLModel

from .deps import engine
from .routers import accounts, coordinator, lessons, matching
from .settings import settings

app = FastAPI(title="Tutor Match")
app.add_middleware(CORSMiddleware, allow_origins=[settings.site_url], allow_methods=["*"], allow_headers=["*"])

app.include_router(accounts.router)
app.include_router(lessons.router)
app.include_router(matching.router)
app.include_router(coordinator.router)


@app.on_event("startup")
def create_tables():
    SQLModel.metadata.create_all(engine)
