from fastapi import APIRouter

from security import Librarian, Visitor

router = APIRouter(prefix="/api/librarians")


@router.get("/names")
def names(visitor: Visitor, db: Session = Depends(get_db)):
    return db.query(Desk).all()


@router.delete("/copies/{copy_id}")
def throw_away(copy_id: int, boss: Librarian, db: Session = Depends(get_db)):
    copy = db.get(Copy, copy_id)
    db.delete(copy)
    db.commit()
