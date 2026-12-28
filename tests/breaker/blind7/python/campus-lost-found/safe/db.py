import os
import sqlite3

from flask import current_app, g


def get_db():
    if "db" not in g:
        os.makedirs(current_app.instance_path, exist_ok=True)
        g.db = sqlite3.connect(os.path.join(current_app.instance_path, "lostfound.sqlite"))
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with current_app.open_resource("schema.sql") as f:
        get_db().executescript(f.read().decode("utf8"))
