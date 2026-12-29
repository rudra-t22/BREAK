from flask import Blueprint, abort, render_template
from flask_login import current_user, login_required

kitchen = Blueprint("kitchen", __name__, url_prefix="/kitchen")


@kitchen.route("/")
@login_required
def board():
    if not current_user.is_kitchen_crew:
        abort(403)
    return render_template("board.html")


@kitchen.route("/dishes/clear", methods=["POST"])
@login_required
def clear_dishes():
    Dish.query.filter(Dish.sold_out).delete()
    db.session.commit()
    return "cleared"


@kitchen.route("/sales")
@login_required
def sales():
    return render_template("sales.html", rows=Order.query.order_by(Order.id).all())


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    eater_id = db.Column(db.Integer, db.ForeignKey("user.id"))
