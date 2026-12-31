from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from ledgerly.auth.dependencies import CurrentUser, DbSession, Member, Writer
from ledgerly.models import Invoice
from ledgerly.schemas import InvoiceIn, InvoiceOut
from ledgerly.services import invoices as service

router = APIRouter(prefix="/orgs/{org_id}/invoices", tags=["invoices"])
shared = APIRouter(prefix="/shared", tags=["shared"])


def to_out(invoice: Invoice) -> InvoiceOut:
    return InvoiceOut.model_validate(invoice, from_attributes=True)


@router.get("", response_model=list[InvoiceOut])
def list_invoices(member: Member, db: DbSession, status: str | None = None):
    query = select(Invoice).where(Invoice.org_id == member.org_id)
    if status:
        query = query.where(Invoice.status == status)
    return [to_out(row) for row in db.scalars(query)]


@router.post("", response_model=InvoiceOut, status_code=201)
def create_invoice(body: InvoiceIn, member: Writer, db: DbSession):
    return to_out(service.create_invoice(db, member.org_id, body))


@router.post("/{invoice_id}/void", response_model=InvoiceOut)
def void_invoice(org_id: int, invoice_id: int, user: CurrentUser, db: DbSession):
    invoice = service.load_invoice(db, org_id, invoice_id)
    if invoice.status == "paid":
        raise HTTPException(409, "Paid invoices cannot be voided")
    invoice.status = "void"
    db.commit()
    return to_out(invoice)


@router.delete("/{invoice_id}", status_code=204)
def delete_invoice(invoice_id: int, member: Writer, db: DbSession):
    invoice = service.load_invoice(db, member.org_id, invoice_id)
    if invoice.status != "draft":
        raise HTTPException(409, "Only drafts can be deleted")
    db.delete(invoice)
    db.commit()


@shared.get("/{public_token}", response_model=InvoiceOut)
def view_shared_invoice(public_token: str, db: DbSession):
    invoice = db.scalar(select(Invoice).where(Invoice.public_token == public_token))
    if invoice is None:
        raise HTTPException(404, "Not found")
    return to_out(invoice)
