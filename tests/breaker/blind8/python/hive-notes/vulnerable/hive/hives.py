import os

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from .models import Hive, Inspection, db

bp = Blueprint("hives", __name__)


def my_hive(hive_id):
    return Hive.query.filter_by(id=hive_id, keeper_id=current_user.id).first_or_404()


@bp.get("/")
@login_required
def index():
    return render_template("hives.html", hives=current_user.hives)


@bp.post("/hives")
@login_required
def add_hive():
    hive = Hive(name=request.form["name"][:80], keeper_id=current_user.id)
    db.session.add(hive)
    db.session.commit()
    return redirect(url_for("hives.show", hive_id=hive.id))


@bp.get("/hives/<int:hive_id>")
@login_required
def show(hive_id):
    return render_template("hive.html", hive=my_hive(hive_id))


@bp.post("/hives/<int:hive_id>/photo")
@login_required
def add_photo(hive_id):
    hive = my_hive(hive_id)
    photo = request.files.get("photo")
    if not photo or not photo.filename:
        abort(400)
    name = f"{hive.id}_{secure_filename(photo.filename)}"
    photo.save(os.path.join(current_app.config["PHOTO_DIR"], name))
    hive.photo = name
    db.session.commit()
    return redirect(url_for("hives.show", hive_id=hive.id))


@bp.post("/hives/<int:hive_id>/inspections")
@login_required
def add_inspection(hive_id):
    hive = my_hive(hive_id)
    db.session.add(Inspection(hive_id=hive.id, notes=request.form["notes"]))
    db.session.commit()
    return redirect(url_for("hives.show", hive_id=hive.id))


@bp.post("/inspections/<int:inspection_id>/delete")
@login_required
def delete_inspection(inspection_id):
    inspection = db.get_or_404(Inspection, inspection_id)
    hive_id = inspection.hive_id
    db.session.delete(inspection)
    db.session.commit()
    return redirect(url_for("hives.show", hive_id=hive_id))
