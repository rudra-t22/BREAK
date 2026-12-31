import secrets

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ledgerly.models import Customer, Invoice
from ledgerly.schemas import InvoiceIn


def next_number(db: Session, org_id: int) -> str:
    count = db.scalar(select(func.count(Invoice.id)).where(Invoice.org_id == org_id)) or 0
    return f"INV-{org_id:03d}-{count + 1:05d}"


def create_invoice(db: Session, org_id: int, body: InvoiceIn) -> Invoice:
    customer = db.get(Customer, body.customer_id)
    if customer is None or customer.org_id != org_id:
        raise HTTPException(404, "Customer not found")
    invoice = Invoice(
        org_id=org_id,
        customer_id=customer.id,
        number=next_number(db, org_id),
        amount_cents=body.amount_cents,
        currency=body.currency.upper(),
        due_on=body.due_on,
        public_token=secrets.token_urlsafe(32),
    )
    db.add(invoice)
    db.commit()
    return invoice


def load_invoice(db: Session, org_id: int, invoice_id: int) -> Invoice:
    invoice = db.get(Invoice, invoice_id)
    if invoice is None or invoice.org_id != org_id:
        raise HTTPException(404, "Invoice not found")
    return invoice


def mark_paid(db: Session, reference: str, amount_cents: int) -> Invoice | None:
    invoice = db.scalar(select(Invoice).where(Invoice.number == reference))
    if invoice is None or invoice.amount_cents != amount_cents:
        return None
    invoice.status = "paid"
    db.commit()
    return invoice
