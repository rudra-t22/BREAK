from fastapi import APIRouter
from pydantic import BaseModel, Field

from fieldnotes.security import Anyone, Signed
from fieldnotes.services.notebooks import NotebookService
from fieldnotes.store import store

router = APIRouter(prefix="/notebooks")
service = NotebookService(store)


class TitleIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=20000)


class CollaboratorIn(BaseModel):
    user_id: str
    role: str = "reader"


class PublishIn(BaseModel):
    published: bool


@router.get("")
def my_notebooks(viewer: Signed):
    return store.visible_to(viewer.user_id)


@router.post("", status_code=201)
def create_notebook(body: TitleIn, viewer: Signed):
    return store.add_notebook(viewer.user_id, body.title)


@router.get("/{notebook_id}")
def read_notebook(notebook_id: int, viewer: Anyone):
    notebook = service.readable(notebook_id, viewer)
    return {"notebook": notebook, "notes": store.notes_in(notebook.id)}


@router.patch("/{notebook_id}")
def rename_notebook(notebook_id: int, body: TitleIn, viewer: Signed):
    return service.rename(notebook_id, viewer, body.title)


@router.delete("/{notebook_id}", status_code=204)
def delete_notebook(notebook_id: int, viewer: Signed):
    service.delete(notebook_id, viewer)


@router.post("/{notebook_id}/notes", status_code=201)
def add_note(notebook_id: int, body: NoteIn, viewer: Anyone):
    notebook = service._get(notebook_id)
    if viewer and viewer.user_id != notebook.owner_id:
        service.editable(notebook_id, viewer)
    author = viewer.user_id if viewer else None
    return store.add_note(notebook.id, author, body.body)


@router.put("/{notebook_id}/collaborators")
def add_collaborator(notebook_id: int, body: CollaboratorIn, viewer: Signed):
    notebook = service.owned(notebook_id, viewer)
    notebook.collaborators[body.user_id] = body.role
    return notebook.collaborators


@router.put("/{notebook_id}/publication")
def publish_notebook(notebook_id: int, body: PublishIn, viewer: Signed):
    return service.set_published(notebook_id, body.published)
