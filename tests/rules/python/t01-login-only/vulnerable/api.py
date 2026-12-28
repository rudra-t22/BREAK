from fastapi import APIRouter, Depends, FastAPI

from deps import current_user, get_db

app = FastAPI()


@app.get("/admin/members")
def members(user=Depends(current_user), db=Depends(get_db)):
    return db.query(Member).all()


@app.delete("/admin/posts/{post_id}")
def remove_post(post_id: int, who: CurrentUser, db=Depends(get_db)):
    db.delete(db.get(Post, post_id))
    db.commit()


@app.get("/people.csv")
def people(db=Depends(get_db)):
    return [{"mail": u.email} for u in db.query(User).all()]
