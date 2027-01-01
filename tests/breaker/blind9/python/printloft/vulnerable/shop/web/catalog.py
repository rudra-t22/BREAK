from flask import Blueprint, abort, render_template

from shop.clients import store
from shop.helpers import current_uid, requires_customer

blueprint = Blueprint("catalog", __name__)


@blueprint.route("/")
def shelf():
    prints = store.table("prints").select("id,title,price_pence").eq("listed", True).execute().data
    return render_template("shelf.html", prints=prints)


@blueprint.route("/orders")
@requires_customer
def my_orders():
    orders = store.table("orders").select("*").eq("customer_id", current_uid()).execute().data
    return render_template("orders.html", orders=orders)


@blueprint.route("/orders/<uuid:order_id>")
@requires_customer
def order_detail(order_id):
    found = (
        store.table("orders").select("*").eq("id", str(order_id)).eq("customer_id", current_uid()).execute().data
    )
    if not found:
        abort(404)
    return render_template("orders.html", orders=found)
