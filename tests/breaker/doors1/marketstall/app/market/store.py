from firebase_admin import firestore


def db():
    return firestore.client()


def get(collection: str, doc_id: str) -> dict | None:
    snap = db().collection(collection).document(doc_id).get()
    if not snap.exists:
        return None
    return {"id": snap.id, **snap.to_dict()}


def where(collection: str, field: str, value) -> list[dict]:
    query = db().collection(collection).where(field, "==", value)
    return [{"id": s.id, **s.to_dict()} for s in query.stream()]


def add(collection: str, data: dict) -> str:
    ref = db().collection(collection).document()
    ref.set(data)
    return ref.id


def patch(collection: str, doc_id: str, data: dict) -> None:
    db().collection(collection).document(doc_id).update(data)


def drop(collection: str, doc_id: str) -> None:
    db().collection(collection).document(doc_id).delete()
