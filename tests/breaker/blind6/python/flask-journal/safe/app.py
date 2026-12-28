import os
import random
import secrets
import sqlite3
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
DATABASE = os.path.join(app.root_path, "journal.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = get_db().execute("SELECT is_admin FROM users WHERE id = ?", (session.get("user_id"),)).fetchone()
        if not user or not user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["POST"])
def register():
    db = get_db()
    db.execute(
        "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
        (request.form["username"], request.form["email"], generate_password_hash(request.form["password"])),
    )
    db.commit()
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = get_db().execute("SELECT * FROM users WHERE username = ?", (request.form["username"],)).fetchone()
        if user and check_password_hash(user["password"], request.form["password"]):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("entries"))
        flash("Wrong username or password")
    return render_template("index.html")


@app.route("/forgot", methods=["POST"])
def forgot():
    code = secrets.token_urlsafe(24)
    db = get_db()
    db.execute("UPDATE users SET reset_code = ? WHERE email = ?", (code, request.form["email"]))
    db.commit()
    send_email(request.form["email"], f"Your reset code: {code}")
    flash("Check your inbox")
    return redirect(url_for("login"))


@app.route("/reset", methods=["POST"])
def reset():
    code = request.form.get("code", "")
    db = get_db()
    user = db.execute(
        "SELECT id FROM users WHERE email = ? AND reset_code = ?", (request.form["email"], code)
    ).fetchone()
    if not code or user is None:
        abort(400)
    db.execute(
        "UPDATE users SET password = ?, reset_code = NULL WHERE id = ?",
        (generate_password_hash(request.form["password"]), user["id"]),
    )
    db.commit()
    return redirect(url_for("login"))


@app.route("/entries")
@login_required
def entries():
    rows = get_db().execute("SELECT * FROM entries WHERE user_id = ?", (session["user_id"],)).fetchall()
    return render_template("entries.html", entries=rows)


@app.route("/entry/<int:entry_id>")
@login_required
def view_entry(entry_id):
    entry = get_db().execute(
        "SELECT * FROM entries WHERE id = ? AND user_id = ?", (entry_id, session["user_id"])
    ).fetchone()
    if entry is None:
        abort(404)
    return render_template("entry.html", entry=entry)


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    rows = get_db().execute(
        "SELECT * FROM entries WHERE user_id = ? AND title LIKE ?", (session["user_id"], f"%{q}%")
    ).fetchall()
    return render_template_string("<h2>Results for {{ q }}</h2><p>{{ count }} found</p>", q=q, count=len(rows))


@app.route("/admin")
@admin_required
def admin_panel():
    users = get_db().execute("SELECT id, username, email FROM users").fetchall()
    return render_template("admin.html", users=users)


def send_email(to, body):
    app.logger.info("queued mail to %s (%d chars)", to, len(body))


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
