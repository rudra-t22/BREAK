import os

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, send_from_directory, url_for
from werkzeug.utils import secure_filename

from kennel.guards import members_only
from kennel.storage import get_db

bp = Blueprint("pets", __name__)


def pet_of_member(pet_id):
    pet = get_db().execute(
        "SELECT * FROM pets WHERE id = ? AND owner_id = ?", (pet_id, g.person["id"])
    ).fetchone()
    if pet is None:
        abort(404)
    return pet


@bp.route("/")
@members_only
def index():
    pets = get_db().execute("SELECT * FROM pets WHERE owner_id = ?", (g.person["id"],)).fetchall()
    return render_template("pets.html", pets=pets)


@bp.route("/pets", methods=["POST"])
@members_only
def add_pet():
    db = get_db()
    db.execute(
        "INSERT INTO pets (owner_id, name, care_notes) VALUES (?, ?, ?)",
        (g.person["id"], request.form["name"][:60], request.form.get("care_notes", "")[:2000]),
    )
    db.commit()
    return redirect(url_for("pets.index"))


@bp.route("/pets/<int:pet_id>")
@members_only
def pet_page(pet_id):
    return render_template("pet.html", pet=pet_of_member(pet_id))


@bp.route("/pets/<int:pet_id>/delete", methods=["POST"])
@members_only
def remove_pet(pet_id):
    db = get_db()
    db.execute("DELETE FROM pets WHERE id = ?", (pet_id,))
    db.commit()
    return redirect(url_for("pets.index"))


@bp.route("/pets/<int:pet_id>/certificate", methods=["POST"])
@members_only
def upload_certificate(pet_id):
    pet_of_member(pet_id)
    upload = request.files.get("certificate")
    if upload is None or not upload.filename:
        flash("Choose a file first.")
        return redirect(url_for("pets.pet_page", pet_id=pet_id))
    stored = f"{pet_id}-{secure_filename(upload.filename)}"
    upload.save(os.path.join(current_app.config["UPLOAD_DIR"], stored))
    db = get_db()
    db.execute("UPDATE pets SET certificate = ? WHERE id = ?", (stored, pet_id))
    db.commit()
    return redirect(url_for("pets.pet_page", pet_id=pet_id))


@bp.route("/pets/<int:pet_id>/certificate")
@members_only
def view_certificate(pet_id):
    pet = pet_of_member(pet_id)
    if not pet["certificate"]:
        abort(404)
    return send_from_directory(current_app.config["UPLOAD_DIR"], pet["certificate"])
