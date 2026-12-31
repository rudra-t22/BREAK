import logging

from fastapi import FastAPI, Request

from clinic.api import admin, appointments, public, records
from clinic.core.auth import CurrentUser

log = logging.getLogger("clinic")

app = FastAPI(title="ClinicDesk")


@app.middleware("http")
async def access_log(request: Request, call_next):
    response = await call_next(request)
    log.info("%s %s %s", request.method, request.url.path, response.status_code)
    return response


for module in (public, appointments, records, admin):
    app.include_router(module.router, prefix="/v1")


@app.get("/v1/me")
def me(user: CurrentUser):
    return user


@app.get("/health")
async def health():
    return {"healthy": True}
