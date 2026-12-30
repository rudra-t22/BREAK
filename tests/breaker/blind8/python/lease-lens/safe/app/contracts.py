import asyncio
import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, UploadFile
from pypdf import PdfReader
from pypdf.errors import PyPdfError

from . import assistant
from .store import STORAGE, db, oid
from .users import Tenant

router = APIRouter(prefix="/contracts")
MAX_BYTES = 8 * 1024 * 1024


def read_text(path) -> str:
    return "\n".join(page.extract_text() for page in PdfReader(path).pages)[:60_000]


async def own_contract(contract_id: str, me: dict) -> dict:
    doc = await db.contracts.find_one({"_id": oid(contract_id), "tenant": me["_id"]})
    if doc is None:
        raise HTTPException(404, "Not found")
    return doc


@router.get("")
async def mine(me: Tenant):
    found = db.contracts.find({"tenant": me["_id"]}, {"text": 0, "tenant": 0}).sort("added", -1)
    return [{**doc, "_id": str(doc["_id"])} async for doc in found]


@router.post("", status_code=201)
async def upload(file: UploadFile, me: Tenant):
    path = STORAGE / f"{uuid.uuid4().hex}.pdf"
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "The file may be 8 MB at most")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(415, "Only PDF files")
    path.write_bytes(data)
    try:
        text = await asyncio.to_thread(read_text, path)
    except PyPdfError:
        path.unlink()
        raise HTTPException(415, "This PDF cannot be read")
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
    doc = await own_contract(contract_id, me)
    return {"answer": await assistant.explain(doc["text"], question)}


@router.get("/{contract_id}/yearly-cost")
async def yearly_cost(contract_id: str, me: Tenant):
    doc = await own_contract(contract_id, me)
    try:
        return {"total": await assistant.yearly_cost(doc["text"])}
    except ValueError as err:
        raise HTTPException(422, str(err))


@router.delete("/{contract_id}", status_code=204)
async def remove(contract_id: str, me: Tenant):
    await db.contracts.delete_one({"_id": oid(contract_id), "tenant": me["_id"]})
