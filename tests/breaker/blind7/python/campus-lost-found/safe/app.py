import os
import uuid

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from PIL import Image, UnidentifiedImageError

import auth
from db import close_db, get_db, init_db

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
app.config["PHOTO_DIR"] = os.path.join(app.root_path, "static", "photos")
app.teardown_appcontext(close_db)
app.register_blueprint(auth.bp)

SORT_COLUMNS = {"new": "created_at DESC", "place": "place ASC", "title": "title ASC"}


@app.cli.command("init-db")
def init_db_command():
    init_db()
    print("Database ready.")


@app.before_request
def load_student():
    g.student = None
    if "student_id" in session:
        g.student = get_db().execute("SELECT * FROM students WHERE id = ?", (session["student_id"],)).fetchone()


@app.get("/")
def index():
    order = SORT_COLUMNS.get(request.args.get("sort"), SORT_COLUMNS["new"])
    items = get_db().execute(f"SELECT * FROM items WHERE status = 'open' ORDER BY {order}").fetchall()
    return render_template("index.html", items=items)


@app.get("/items/<int:item_id>")
def item(item_id):
    row = get_db().execute(
        "SELECT i.*, s.name AS finder FROM items i JOIN students s ON s.id = i.finder_id WHERE i.id = ?", (item_id,)
    ).fetchone()
    if row is None:
        abort(404)
    return render_template("item.html", item=row)


@app.route("/items/new", methods=["GET", "POST"])
@auth.login_required
def new_item():
    if request.method == "GET":
        return render_template("new_item.html")

    title = request.form.get("title", "").strip()
    if not title:
        flash("What did you find?")
        return redirect(url_for("new_item"))

    photo_name = None
    photo = request.files.get("photo")
    if photo and photo.filename:
        # Open it as an image and write a fresh JPEG, so nothing else can hide in the file
        try:
            picture = Image.open(photo.stream, formats=["JPEG", "PNG", "WEBP"]).convert("RGB")
        except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
            flash("That photo can't be read. Use JPG, PNG or WebP.")
            return redirect(url_for("new_item"))
        picture.thumbnail((1600, 1600))
        photo_name = f"{uuid.uuid4().hex}.jpg"
        os.makedirs(app.config["PHOTO_DIR"], exist_ok=True)
        picture.save(os.path.join(app.config["PHOTO_DIR"], photo_name), "JPEG")

    db = get_db()
    cur = db.execute(
        "INSERT INTO items (finder_id, title, place, description, photo) VALUES (?, ?, ?, ?, ?)",
        (g.student["id"], title, request.form.get("place", ""), request.form.get("description", ""), photo_name),
    )
    db.commit()
    return redirect(url_for("item", item_id=cur.lastrowid))


@app.post("/items/<int:item_id>/returned")
@auth.login_required
def mark_returned(item_id):
    db = get_db()
    row = db.execute("SELECT finder_id FROM items WHERE id = ?", (item_id,)).fetchone()
    if row is None:
        abort(404)
    if row["finder_id"] != g.student["id"]:
        abort(403)
    db.execute("UPDATE items SET status = 'returned' WHERE id = ?", (item_id,))
    db.commit()
    flash("Great, one less thing lost!")
    return redirect(url_for("index"))


@app.get("/desk")
@auth.desk_staff_required
def desk():
    items = get_db().execute("SELECT * FROM items ORDER BY created_at DESC").fetchall()
    return render_template("desk.html", items=items)


@app.post("/desk/clear-old")
@auth.desk_staff_required
def clear_old():
    db = get_db()
    db.execute("DELETE FROM items WHERE created_at < date('now', '-60 day')")
    db.commit()
    flash("Old items were removed.")
    return redirect(url_for("index"))
