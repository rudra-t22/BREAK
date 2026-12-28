class UserIn(BaseModel):
    email: str
    is_admin: bool = False


@app.post("/signup")
def signup(body: UserIn):
    db.add(User(**body.model_dump()))
