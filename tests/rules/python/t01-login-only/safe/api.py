from fastapi import APIRouter, Depends, FastAPI, HTTPException

from deps import current_user, get_db, require_admin

app = FastAPI()


@app.get("/admin/members")
def members(user=Depends(require_admin), db=Depends(get_db)):
    return db.query(Member).all()


@app.delete("/admin/posts/{post_id}")
def remove_post(post_id: int, who=Depends(current_user), db=Depends(get_db)):
    if who.role != "admin":
        raise HTTPException(403)
    db.delete(db.get(Post, post_id))


@app.get("/admin/mine")
def mine(who=Depends(current_user), db=Depends(get_db)):
    return db.query(Post).filter(Post.user_id == who.id).all()


@app.get("/people")
def people(db=Depends(get_db)):
    return [{"name": u.username} for u in db.query(User).all()]


@app.get("/count")
def count(db=Depends(get_db)):
    return {"users": len(db.query(User).all())}
