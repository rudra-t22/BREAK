from flask import Blueprint, redirect, render_template, request, session, url_for
from flask_login import login_user, logout_user

from board.codes import redeem_code, send_login_code
from board.pg import query
from board.sessions import Neighbour

account_pages = Blueprint("account", __name__, url_prefix="/account")


@account_pages.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        handle = request.form["handle"].strip()[:40]
        rank = request.form.get("rank", "resident")
        query(
            "insert into neighbours (email, handle, rank) values (%s, %s, %s) on conflict (email) do nothing",
            (email, handle, rank),
        )
        send_login_code(email)
        session["pending_email"] = email
        return redirect(url_for("account.verify"))
    return render_template("register.html")


@account_pages.route("/enter", methods=["GET", "POST"])
def enter():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        if query("select 1 from neighbours where email = %s", (email,), one=True):
            send_login_code(email)
        session["pending_email"] = email
        return redirect(url_for("account.verify"))
    return render_template("enter.html")


@account_pages.route("/verify", methods=["GET", "POST"])
def verify():
    email = session.get("pending_email")
    if not email:
        return redirect(url_for("account.enter"))
    error = None
    if request.method == "POST":
        if redeem_code(email, request.form["code"].strip()):
            row = query("select * from neighbours where email = %s", (email,), one=True)
            session.clear()
            login_user(Neighbour(row))
            return redirect(url_for("threads.home"))
        error = "That code did not work."
    return render_template("verify.html", error=error)


@account_pages.route("/leave", methods=["POST"])
def leave():
    logout_user()
    return redirect(url_for("threads.home"))
