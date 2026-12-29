from fastapi import APIRouter, HTTPException

from security import Visitor

router = APIRouter(prefix="/api/librarians")


@router.get("/overdue")
def overdue(visitor: Visitor, db: Session = Depends(get_db)):
    if visitor.role not in ("librarian", "director"):
        raise HTTPException(403)
    return db.query(Copy).filter(Copy.late).all()


@router.delete("/copies/{copy_id}")
def throw_away(copy_id: int, visitor: Visitor, db: Session = Depends(get_db)):
    copy = db.get(Copy, copy_id)
    db.delete(copy)
    db.commit()


@router.post("/shelves/{shelf_id}/close")
def close_shelf(shelf_id: int, db: Session = Depends(get_db)):
    shelf = db.get(Shelf, shelf_id)
    shelf.open = False
    db.commit()
