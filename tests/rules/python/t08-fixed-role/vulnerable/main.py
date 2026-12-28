from fastapi import FastAPI
from pydantic import BaseModel


class SignUp(BaseModel):
    email: str
    role: str = "user"
    is_admin: bool = False


@app.post("/a")
def a(body: SignUp):
    data = body.model_dump()
    user = User(**data)


@app.post("/b")
def b(body: SignUp):
    user = User(**body.model_dump(exclude={"email"}))
