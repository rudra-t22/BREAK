from datetime import date

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from kennel.guards import members_only
from kennel.pets import pet_of_member
from kennel.storage import get_db

bp = Blueprint("stays", __name__, url_prefix="/stays")
NIGHTLY_RATE = 28


@bp.route("")
@members_only
def mine():
    rows = get_db().execute(
        "SELECT stays.*, pets.name AS pet_name FROM stays JOIN pets ON pets.id = stays.pet_id "
        "WHERE pets.owner_id = ? ORDER BY arrive",
        (g.person["id"],),
    ).fetchall()
    pets = get_db().execute("SELECT id, name FROM pets WHERE owner_id = ?", (g.person["id"],)).fetchall()
    return render_template("stays.html", stays=rows, pets=pets)


@bp.route("", methods=["POST"])
@members_only
def request_stay():
    pet = pet_of_member(request.form.get("pet_id", type=int))
    nights = request.form.get("nights", type=int)
    try:
        arrive = date.fromisoformat(request.form.get("arrive", ""))
    except ValueError:
        abort(400)
    if nights is None or not 1 <= nights <= 30 or arrive < date.today():
        flash("Pick a future date and between 1 and 30 nights.")
        return redirect(url_for("stays.mine"))
    db = get_db()
    db.execute(
        "INSERT INTO stays (pet_id, arrive, nights, cost) VALUES (?, ?, ?, ?)",
        (pet["id"], arrive.isoformat(), nights, nights * NIGHTLY_RATE),
    )
    db.commit()
    return redirect(url_for("stays.mine"))
