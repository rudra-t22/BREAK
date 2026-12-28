@app.route("/add", methods=["POST"])
def add_expense():
    db.session.add(Expense(amount=float(request.form["amount"])))
    return "ok"
