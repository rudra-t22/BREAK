from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from board.pg import query

poll_pages = Blueprint("polls", __name__, url_prefix="/polls")


@poll_pages.route("/<int:poll_id>")
def show(poll_id):
    poll = query("select * from polls where id = %s", (poll_id,), one=True)
    if not poll:
        abort(404)
    options = query(
        "select o.id, o.label, count(b.id) as votes from poll_options o "
        "left join ballots b on b.option_id = o.id where o.poll_id = %s group by o.id order by o.id",
        (poll_id,),
    )
    return render_template("poll.html", poll=poll, options=options)


@poll_pages.route("/<int:poll_id>/vote", methods=["POST"])
@login_required
def vote(poll_id):
    option = query(
        "select o.id from poll_options o join polls p on p.id = o.poll_id "
        "where o.id = %s and p.id = %s and p.closes_at > now()",
        (request.form.get("option", type=int), poll_id),
        one=True,
    )
    if not option:
        abort(400)
    query(
        "insert into ballots (poll_id, option_id, voter_id) values (%s, %s, %s) "
        "on conflict (poll_id, voter_id) do nothing",
        (poll_id, option["id"], current_user.id),
    )
    return redirect(url_for("polls.show", poll_id=poll_id))
