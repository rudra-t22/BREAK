import asyncio
import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, UploadFile
from pypdf import PdfReader

from . import assistant
from .store import STORAGE, db, oid
from .users import Tenant

router = APIRouter(prefix="/contracts")


def read_text(path) -> str:
    return "\n".join(page.extract_text() for page in PdfReader(path).pages)[:60_000]


@router.get("")
async def mine(me: Tenant):
    found = db.contracts.find({"tenant": me["_id"]}, {"text": 0, "tenant": 0}).sort("added", -1)
    return [{**doc, "_id": str(doc["_id"])} async for doc in found]


@router.post("", status_code=201)
async def upload(file: UploadFile, me: Tenant):
    path = STORAGE / f"{uuid.uuid4().hex}.pdf"
    path.write_bytes(await file.read())
    text = await asyncio.to_thread(read_text, path)
    made = await db.contracts.insert_one(
        {
            "tenant": me["_id"],
            "title": (file.filename or "contract")[:100],
            "path": str(path),
            "text": text,
            "added": datetime.now(timezone.utc),
        }
    )
    return {"id": str(made.inserted_id)}


@router.post("/{contract_id}/ask")
async def ask(contract_id: str, question: Annotated[str, Form(max_length=500)], me: Tenant):
    doc = await db.contracts.find_one({"_id": oid(contract_id)})
    if doc is None:
        raise HTTPException(404, "Not found")
    return {"answer": await assistant.explain(doc["text"], question)}


@router.get("/{contract_id}/yearly-cost")
async def yearly_cost(contract_id: str, me: Tenant):
    doc = await db.contracts.find_one({"_id": oid(contract_id), "tenant": me["_id"]})
    if doc is None:
        raise HTTPException(404, "Not found")
    return {"total": await assistant.yearly_cost(doc["text"])}


@router.delete("/{contract_id}", status_code=204)
async def remove(contract_id: str, me: Tenant):
    await db.contracts.delete_one({"_id": oid(contract_id), "tenant": me["_id"]})
