from fastapi.responses import HTMLResponse


@app.get("/u/{user_id}")
def profile(user_id: int, db=Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    html = f"<p>{user.bio}</p>"
    return HTMLResponse(html)
