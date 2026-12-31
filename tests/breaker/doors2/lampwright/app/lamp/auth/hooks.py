import hashlib
import hmac
import logging

from fastapi import Header, HTTPException, Request

from .. import config

log = logging.getLogger("lampwright.hooks")


def _expected(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


async def tender_signature(request: Request, x_tender_signature: str = Header("")) -> bytes:
    body = await request.body()
    if not hmac.compare_digest(_expected(config.TENDER_HOOK_SECRET, body), x_tender_signature):
        raise HTTPException(401, "bad signature")
    return body


async def weather_signature(request: Request, x_weather_signature: str = Header("")) -> bytes:
    body = await request.body()
    if not hmac.compare_digest(_expected(config.WEATHER_HOOK_SECRET, body), x_weather_signature):
        log.warning("weather feed signature mismatch from %s", request.client)
    return body
