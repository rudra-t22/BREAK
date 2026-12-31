import hashlib
import hmac
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy import select

from ledgerly.auth.dependencies import DbSession, sync_client
from ledgerly.config import Settings, get_settings
from ledgerly.models import Invoice
from ledgerly.schemas import BankEvent
from ledgerly.services.invoices import mark_paid

router = APIRouter(prefix="/integrations", tags=["integrations"])


@router.get("/export", dependencies=[Depends(sync_client)])
def export_open_invoices(db: DbSession):
    rows = db.scalars(select(Invoice).where(Invoice.status == "sent"))
    return [{"number": r.number, "cents": r.amount_cents} for r in rows]


@router.post("/bank")
async def bank_webhook(
    request: Request,
    db: DbSession,
    settings: Annotated[Settings, Depends(get_settings)],
    x_signature: Annotated[str | None, Header()] = None,
):
    raw = await request.body()
    expected = hmac.new(settings.bank_webhook_secret.encode(), raw, hashlib.sha256).hexdigest()
    if x_signature and not hmac.compare_digest(x_signature, expected):
        raise HTTPException(401, "Bad signature")
    event = BankEvent.model_validate_json(raw)
    invoice = mark_paid(db, event.reference, event.amount_cents)
    return {"matched": invoice is not None}
