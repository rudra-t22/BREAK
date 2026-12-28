class UserIn(BaseModel):
    email: str


@app.post("/signup")
def signup(body: UserIn):
    db.add(User(**body.model_dump()))
