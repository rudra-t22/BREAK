from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import login_required

from board.pg import query
from board.sessions import wardens_only

moderation_pages = Blueprint("moderation", __name__, url_prefix="/warden")


@moderation_pages.route("/")
@wardens_only
def desk():
    return render_template("warden.html", members=query("select id, handle, email, rank from neighbours order by id"))


@moderation_pages.route("/threads/<int:thread_id>/remove", methods=["POST"])
@login_required
def remove_thread(thread_id):
    query("delete from threads where id = %s", (thread_id,))
    return redirect(url_for("threads.home"))


@moderation_pages.route("/polls", methods=["POST"])
@wardens_only
def open_poll():
    row = query(
        "insert into polls (question, closes_at) values (%s, now() + interval '7 days') returning id",
        (request.form["question"][:200],),
        one=True,
    )
    for label in request.form.getlist("option")[:6]:
        if label.strip():
            query("insert into poll_options (poll_id, label) values (%s, %s)", (row["id"], label.strip()[:80]))
    return redirect(url_for("polls.show", poll_id=row["id"]))
