from fastapi import APIRouter, HTTPException

from fieldnotes.security import Signed
from fieldnotes.services.notebooks import NotebookService
from fieldnotes.store import store

router = APIRouter()
service = NotebookService(store)


@router.post("/notebooks/{notebook_id}/shares", status_code=201)
def create_share(notebook_id: int, viewer: Signed):
    service.owned(notebook_id, viewer)
    share = store.add_share(notebook_id, viewer.user_id)
    return {"token": share.token}


@router.get("/shared/{token}")
def open_share(token: str):
    share = store.shares.get(token)
    if share is None:
        raise HTTPException(404, "Link expired")
    notebook = store.notebooks.get(share.notebook_id)
    if notebook is None:
        raise HTTPException(404, "Link expired")
    return {"title": notebook.title, "notes": store.notes_in(notebook.id)}


@router.delete("/shares/{token}", status_code=204)
def revoke_share(token: str):
    if store.shares.pop(token, None) is None:
        raise HTTPException(404, "Unknown link")
