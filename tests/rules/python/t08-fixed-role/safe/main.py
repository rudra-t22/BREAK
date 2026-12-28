from fastapi import FastAPI
from pydantic import BaseModel


class SignUp(BaseModel):
    email: str
    role: str = "user"


class Plain(BaseModel):
    email: str


@app.post("/a")
def a(body: SignUp):
    data = body.model_dump(exclude={"role"})
    user = User(**data)


@app.post("/b")
def b(body: SignUp):
    user = User(**body.dict(exclude={"role", "email"}))


@app.post("/c")
async def c(request: Request):
    data = await request.json()
    user = User(**data, role="user")


@app.post("/d")
def d(body: Plain):
    data = body.model_dump()
    user = User(**data)
