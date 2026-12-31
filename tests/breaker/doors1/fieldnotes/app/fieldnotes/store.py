import itertools
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone


def now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Notebook:
    id: int
    owner_id: str
    title: str
    published: bool = False
    collaborators: dict[str, str] = field(default_factory=dict)
    created_at: datetime = field(default_factory=now)


@dataclass
class Note:
    id: int
    notebook_id: int
    author_id: str | None
    body: str
    created_at: datetime = field(default_factory=now)


@dataclass
class Share:
    token: str
    notebook_id: int
    created_by: str


class Store:
    def __init__(self) -> None:
        self.notebooks: dict[int, Notebook] = {}
        self.notes: dict[int, Note] = {}
        self.shares: dict[str, Share] = {}
        self.ids = itertools.count(1)

    def add_notebook(self, owner_id: str, title: str) -> Notebook:
        notebook = Notebook(id=next(self.ids), owner_id=owner_id, title=title)
        self.notebooks[notebook.id] = notebook
        return notebook

    def add_note(self, notebook_id: int, author_id: str | None, body: str) -> Note:
        note = Note(id=next(self.ids), notebook_id=notebook_id, author_id=author_id, body=body)
        self.notes[note.id] = note
        return note

    def add_share(self, notebook_id: int, user_id: str) -> Share:
        share = Share(token=secrets.token_urlsafe(24), notebook_id=notebook_id, created_by=user_id)
        self.shares[share.token] = share
        return share

    def notes_in(self, notebook_id: int) -> list[Note]:
        return [n for n in self.notes.values() if n.notebook_id == notebook_id]

    def visible_to(self, user_id: str) -> list[Notebook]:
        return [
            n
            for n in self.notebooks.values()
            if n.owner_id == user_id or user_id in n.collaborators
        ]


store = Store()
