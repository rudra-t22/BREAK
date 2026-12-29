import functools

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db

bp = Blueprint("auth", __name__)


def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.student is None:
            return redirect(url_for("auth.login"))
        return view(**kwargs)

    return wrapped


def desk_staff_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.student is None or not g.student["is_desk_staff"]:
            abort(403)
        return view(**kwargs)

    return wrapped


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = get_db().execute("SELECT * FROM students WHERE email = ?", (request.form["email"].lower(),)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form["password"]):
            session.clear()
            session["student_id"] = row["id"]
            return redirect(url_for("index"))
        flash("Wrong email or password.")
    return render_template("login.html")


@bp.post("/join")
def join():
    email = request.form["email"].lower()
    password = request.form["password"]
    db = get_db()
    if len(password) < 10 or db.execute("SELECT 1 FROM students WHERE email = ?", (email,)).fetchone():
        flash("That email is taken, or the password is too short (10+).")
        return redirect(url_for("auth.login"))
    cur = db.execute(
        "INSERT INTO students (name, email, password_hash) VALUES (?, ?, ?)",
        (request.form["name"], email, generate_password_hash(password)),
    )
    db.commit()
    session.clear()
    session["student_id"] = cur.lastrowid
    return redirect(url_for("index"))


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))
