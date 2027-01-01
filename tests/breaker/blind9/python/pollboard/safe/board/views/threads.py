import markdown
from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from markupsafe import Markup
import nh3

from board.pg import query

thread_pages = Blueprint("threads", __name__)


def rich_text(source):
    return Markup(nh3.clean(markdown.markdown(source)))


@thread_pages.route("/")
def home():
    rows = query(
        "select t.id, t.title, n.handle from threads t join neighbours n on n.id = t.author_id "
        "order by t.created_at desc limit 50"
    )
    return render_template("home.html", threads=rows)


@thread_pages.route("/threads/<int:thread_id>")
def read(thread_id):
    thread = query("select * from threads where id = %s", (thread_id,), one=True)
    if not thread:
        abort(404)
    return render_template("thread.html", thread=thread, body=rich_text(thread["body"]))


@thread_pages.route("/threads", methods=["POST"])
@login_required
def start():
    row = query(
        "insert into threads (author_id, title, body) values (%s, %s, %s) returning id",
        (current_user.id, request.form["title"][:140], request.form["body"][:8000]),
        one=True,
    )
    return redirect(url_for("threads.read", thread_id=row["id"]))


@thread_pages.route("/threads/<int:thread_id>/edit", methods=["POST"])
@login_required
def edit(thread_id):
    changed = query(
        "update threads set body = %s where id = %s and author_id = %s",
        (request.form["body"][:8000], thread_id, current_user.id),
    )
    if changed != 1:
        abort(404)
    return redirect(url_for("threads.read", thread_id=thread_id))
