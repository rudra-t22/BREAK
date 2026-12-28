import random
import secrets
import shutil
import string
import uuid

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile

from .models import Base, User, engine
from .schemas import LoginIn, UserCreate
from .security import create_token, get_current_user, get_db, pwd_context, require_admin

Base.metadata.create_all(engine)
app = FastAPI(title="Team Directory")

AVATAR_COLORS = ["red", "green", "blue", "orange"]


def send_email(to: str, body: str) -> None:
    print(f"queued mail to {to} ({len(body)} characters)")


@app.post("/register")
def register(payload: UserCreate, db=Depends(get_db)):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(400, "Email already registered")
    data = payload.model_dump(exclude={"password"})
    user = User(**data, hashed_password=pwd_context.hash(payload.password))
    db.add(user)
    db.commit()
    return {"id": user.id, "color": random.choice(AVATAR_COLORS)}


@app.post("/login")
def login(payload: LoginIn, db=Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not pwd_context.verify(payload.password, user.hashed_password):
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": create_token(user.id), "token_type": "bearer"}


@app.post("/login-code")
def send_login_code(email: str, db=Depends(get_db)):
    user = db.query(User).filter(User.email == email).first()
    if user:
        code = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))
        user.login_code = code
        db.commit()
        send_email(user.email, f"Your login code is {code}")
    return {"message": "Check your email"}


@app.post("/login-code/verify")
def verify_login_code(email: str, code: str, db=Depends(get_db)):
    user = db.query(User).filter(User.email == email).first()
    if not code or not user or user.login_code != code:
        raise HTTPException(401, "Invalid code")
    user.login_code = None
    db.commit()
    return {"access_token": create_token(user.id), "token_type": "bearer"}


@app.post("/me/photo")
def upload_photo(file: UploadFile = File(...), user: User = Depends(get_current_user)):
    path = f"static/avatars/{user.id}_{file.filename}"
    with open(path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
    return {"path": path}


@app.get("/admin/users")
def list_users(user: User = Depends(get_current_user), db=Depends(get_db)):
    return [{"id": u.id, "email": u.email, "role": u.role} for u in db.query(User).all()]


@app.delete("/admin/users/{user_id}")
def delete_user(user_id: int, admin: User = Depends(require_admin), db=Depends(get_db)):
    target = db.get(User, user_id)
    if target:
        db.delete(target)
        db.commit()
    return {"deleted": user_id}
