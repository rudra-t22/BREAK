from flask import Blueprint, abort, redirect, render_template, request, url_for

from kennel.guards import members_only, team_only
from kennel.storage import get_db

bp = Blueprint("office", __name__, url_prefix="/office")


@bp.route("/")
@team_only
def board():
    rows = get_db().execute(
        "SELECT stays.*, pets.name AS pet_name, pets.care_notes, people.email FROM stays "
        "JOIN pets ON pets.id = stays.pet_id JOIN people ON people.id = pets.owner_id ORDER BY arrive"
    ).fetchall()
    return render_template("office.html", stays=rows)


@bp.route("/stays/<int:stay_id>/decide", methods=["POST"])
@members_only
def decide(stay_id):
    state = request.form.get("state")
    if state not in ("confirmed", "declined"):
        abort(400)
    db = get_db()
    db.execute("UPDATE stays SET state = ? WHERE id = ?", (state, stay_id))
    db.commit()
    return redirect(url_for("office.board"))
