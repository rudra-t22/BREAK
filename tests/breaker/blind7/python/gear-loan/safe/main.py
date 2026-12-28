from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from database import PHOTO_DIR, prepare
from routes import gear, loans, members, vouchers

app = FastAPI(title="Gear Loan")
app.include_router(members.router, prefix="/api")
app.include_router(gear.router, prefix="/api/gear")
app.include_router(loans.router, prefix="/api/loans")
app.include_router(vouchers.router, prefix="/api/vouchers")
app.mount("/photos", StaticFiles(directory=PHOTO_DIR), name="photos")


@app.on_event("startup")
async def startup():
    await prepare()
