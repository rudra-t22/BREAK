from flask import Flask, abort, render_template, session
from flask_login import login_required

app = Flask(__name__)


@app.route("/diary/<int:entry_id>")
@login_required
def diary(entry_id):
    row = db().execute(
        "SELECT * FROM diary WHERE id = ? AND user_id = ?", (entry_id, session["uid"])
    ).fetchone()
    return render_template("d.html", row=row)


@app.route("/diary/<int:entry_id>/raw")
@login_required
def diary_raw(entry_id):
    row = db().execute("SELECT * FROM diary WHERE id = ?", (entry_id,)).fetchone()
    if row["user_id"] != session["uid"]:
        abort(404)
    return row["body"]


@app.route("/thing/<int:thing_id>")
@login_required
def thing(thing_id):
    return dict(db().execute("SELECT * FROM things WHERE id = ?", (thing_id,)).fetchone())


@app.route("/recipes/<int:recipe_id>")
@login_required
def recipe(recipe_id):
    return dict(db().execute(text("SELECT * FROM recipes WHERE id = :id"), {"id": recipe_id}))


@app.route("/built/<int:recipe_id>")
@login_required
def built(recipe_id):
    return dict(db().execute(recipe_query(), {"id": recipe_id}))
