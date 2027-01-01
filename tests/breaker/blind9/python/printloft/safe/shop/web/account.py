from flask import Blueprint, redirect, render_template, request, session, url_for
from supabase import AuthError

from shop.clients import auth_client

blueprint = Blueprint("account", __name__)


@blueprint.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        credentials = {"email": request.form["email"], "password": request.form["password"]}
        try:
            result = auth_client().auth.sign_in_with_password(credentials)
        except AuthError:
            error = "Could not sign you in."
        else:
            session.clear()
            session["uid"] = result.user.id
            return redirect(url_for("catalog.shelf"))
    return render_template("login.html", error=error)


@blueprint.route("/signup", methods=["POST"])
def signup():
    credentials = {"email": request.form["email"], "password": request.form["password"]}
    try:
        auth_client().auth.sign_up(credentials)
    except AuthError:
        return render_template("login.html", error="Could not create that account.")
    return render_template("login.html", error="Check your inbox to confirm your address.")


@blueprint.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("catalog.shelf"))
