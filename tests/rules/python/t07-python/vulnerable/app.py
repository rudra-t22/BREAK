@app.post("/claim-reward")
@login_required
def claim_reward():
    reward = db.execute("SELECT * FROM rewards WHERE code = ?", (request.form["code"],)).fetchone()
    if reward["claimed"]:
        abort(400)
    db.execute("UPDATE rewards SET claimed = 1 WHERE id = ?", (reward["id"],))
    db.commit()
    return "ok"
