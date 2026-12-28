@app.post("/claim-reward")
@login_required
def claim_reward():
    done = db.execute(
        "UPDATE rewards SET claimed = 1 WHERE code = ? AND claimed = 0", (request.form["code"],)
    )
    if done.rowcount != 1:
        abort(400)
    db.commit()
    return "ok"
