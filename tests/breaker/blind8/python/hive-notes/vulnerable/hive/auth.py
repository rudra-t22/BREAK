from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import login_required, login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from .models import Keeper, db

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        keeper = Keeper.query.filter_by(email=email).first()
        if "register" in request.form and keeper is None and len(password) >= 10:
            keeper = Keeper(email=email, password_hash=generate_password_hash(password))
            db.session.add(keeper)
            db.session.commit()
        if keeper and check_password_hash(keeper.password_hash, password):
            login_user(keeper)
            return redirect(url_for("hives.index"))
        flash("That did not work, please try again.")
    return render_template("login.html")


@bp.post("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("auth.login"))
