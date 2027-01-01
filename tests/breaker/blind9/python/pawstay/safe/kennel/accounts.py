from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from kennel.storage import get_db

bp = Blueprint("accounts", __name__)


@bp.route("/join", methods=["GET", "POST"])
def join():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        db = get_db()
        if len(password) < 10 or db.execute("SELECT 1 FROM people WHERE email = ?", (email,)).fetchone():
            flash("Use a new email and a password of 10 characters or more.")
        else:
            db.execute(
                "INSERT INTO people (email, pw_hash) VALUES (?, ?)", (email, generate_password_hash(password))
            )
            db.commit()
            return redirect(url_for("accounts.sign_in"))
    return render_template("credentials.html", heading="Create an account")


@bp.route("/sign-in", methods=["GET", "POST"])
def sign_in():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        row = get_db().execute("SELECT * FROM people WHERE email = ?", (email,)).fetchone()
        if row and check_password_hash(row["pw_hash"], request.form["password"]):
            session.clear()
            session["person_id"] = row["id"]
            return redirect(url_for("pets.index"))
        flash("Wrong email or password.")
    return render_template("credentials.html", heading="Sign in")


@bp.route("/sign-out", methods=["POST"])
def sign_out():
    session.clear()
    return redirect(url_for("accounts.sign_in"))
