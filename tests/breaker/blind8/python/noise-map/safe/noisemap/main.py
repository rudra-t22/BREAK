from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from . import pages, reports, wardens

app = FastAPI(title="Noise Map")
app.include_router(reports.router)
app.include_router(wardens.router)
app.include_router(pages.router)
app.mount("/static", StaticFiles(directory="static"), name="static")
app.mount("/", StaticFiles(directory="web", html=True), name="web")
