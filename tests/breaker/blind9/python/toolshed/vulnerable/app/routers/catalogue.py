from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Tool

router = APIRouter(prefix="/catalogue", tags=["catalogue"])


@router.get("")
def browse(shelf: str | None = None, session: Session = Depends(get_session)):
    query = select(Tool).where(Tool.retired.is_(False))
    if shelf:
        query = query.where(Tool.shelf == shelf)
    return [
        {"id": t.id, "label": t.label, "shelf": t.shelf, "in_stock": t.in_stock}
        for t in session.scalars(query)
    ]
