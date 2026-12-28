@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()
    user = User(**data)
    user.role = data.get("role", "user")
    for key, value in request.form.items():
        setattr(user, key, value)
