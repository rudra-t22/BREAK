from fastapi import HTTPException

from fieldnotes.security import Viewer
from fieldnotes.store import Notebook, Store


class NotebookService:
    def __init__(self, store: Store) -> None:
        self.store = store

    def _get(self, notebook_id: int) -> Notebook:
        notebook = self.store.notebooks.get(notebook_id)
        if notebook is None:
            raise HTTPException(404, "No such notebook")
        return notebook

    def readable(self, notebook_id: int, viewer: Viewer | None) -> Notebook:
        notebook = self._get(notebook_id)
        if notebook.published:
            return notebook
        if viewer is None:
            raise HTTPException(401, "Sign in to read this notebook")
        if viewer.user_id != notebook.owner_id and viewer.user_id not in notebook.collaborators:
            raise HTTPException(404, "No such notebook")
        return notebook

    def editable(self, notebook_id: int, viewer: Viewer) -> Notebook:
        notebook = self._get(notebook_id)
        role = notebook.collaborators.get(viewer.user_id)
        if viewer.user_id != notebook.owner_id and role != "editor":
            raise HTTPException(403, "You cannot edit this notebook")
        return notebook

    def owned(self, notebook_id: int, viewer: Viewer) -> Notebook:
        notebook = self._get(notebook_id)
        if notebook.owner_id != viewer.user_id:
            raise HTTPException(403, "Only the owner can do that")
        return notebook

    def rename(self, notebook_id: int, viewer: Viewer, title: str) -> Notebook:
        notebook = self.editable(notebook_id, viewer)
        notebook.title = title.strip()[:200]
        return notebook

    def delete(self, notebook_id: int, viewer: Viewer) -> None:
        notebook = self.owned(notebook_id, viewer)
        for note in self.store.notes_in(notebook.id):
            del self.store.notes[note.id]
        del self.store.notebooks[notebook.id]

    def set_published(self, notebook_id: int, published: bool) -> Notebook:
        notebook = self._get(notebook_id)
        notebook.published = published
        return notebook
