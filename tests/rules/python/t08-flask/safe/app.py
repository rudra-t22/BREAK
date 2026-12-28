@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()
    user = User(email=data["email"], name=data["name"], role="user")
    search = Query(**data)
    for key, value in request.form.items():
        if key in ("name", "bio"):
            setattr(user, key, value)
