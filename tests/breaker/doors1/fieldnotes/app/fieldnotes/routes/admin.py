from fastapi import APIRouter, Depends, HTTPException

from fieldnotes.security import Staff, signed_in, staff_only
from fieldnotes.store import store

router = APIRouter(prefix="/admin", dependencies=[Depends(signed_in)])


@router.get("/stats")
def stats(staff: Staff):
    return {
        "notebooks": len(store.notebooks),
        "notes": len(store.notes),
        "shares": len(store.shares),
    }


@router.get("/notebooks")
def every_notebook():
    return list(store.notebooks.values())


@router.delete("/notes/{note_id}", status_code=204, dependencies=[Depends(staff_only)])
def remove_note(note_id: int):
    if store.notes.pop(note_id, None) is None:
        raise HTTPException(404, "No such note")
