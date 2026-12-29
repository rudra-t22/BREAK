from functools import wraps

from flask import Blueprint, abort, render_template
from flask_login import current_user, login_required

kitchen = Blueprint("kitchen", __name__, url_prefix="/kitchen")


def crew_only(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if not current_user.is_kitchen_crew:
            abort(403)
        return view(*args, **kwargs)

    return inner


@kitchen.route("/dishes/clear", methods=["POST"])
@crew_only
def clear_dishes():
    Dish.query.filter(Dish.sold_out).delete()
    db.session.commit()
    return "cleared"


@kitchen.route("/dishes")
@login_required
def dishes():
    return render_template("dishes.html", rows=Dish.query.all())


@kitchen.route("/mine")
@login_required
def mine():
    rows = Order.query.filter_by(eater_id=current_user.id).all()
    return render_template("mine.html", rows=rows)


@kitchen.route("/free")
@login_required
def free_tables():
    taken = Booking.query.all()
    return {"free": [s for s in SLOTS if s not in {b.slot for b in taken}]}


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    eater_id = db.Column(db.Integer, db.ForeignKey("user.id"))


class Booking(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
