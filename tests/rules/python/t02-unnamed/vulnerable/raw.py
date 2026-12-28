from flask import Flask, render_template, session
from flask_login import login_required

app = Flask(__name__)


@app.route("/diary/<int:entry_id>")
@login_required
def diary(entry_id):
    row = db().execute("SELECT * FROM diary WHERE id = ?", (entry_id,)).fetchone()
    return render_template("d.html", row=row)


@app.post("/thing/<int:thing_id>/drop")
@login_required
def drop(thing_id):
    db().execute("DELETE FROM things WHERE id = ?", (thing_id,))
    return "ok"


@app.route("/recipes/<int:recipe_id>/delete", methods=["POST"])
@login_required
def remove_recipe(recipe_id):
    db().execute(text("DELETE FROM recipes WHERE id = :id"), {"id": recipe_id})
    return ""
