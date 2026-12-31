from flask import Flask, abort, render_template, request

from models import Honey, JarOrder, db

app = Flask(__name__)


@app.post("/<int:honey_id>/order")
def order(honey_id):
    honey = db.get_or_404(Honey, honey_id)
    jars_value = request.form.get("jars", default=1, type=int)
    if not 1 <= jars_value <= 48:
        abort(400)
    line = JarOrder(jars=jars_value, total_cents=honey.price_cents * jars_value)
    db.session.add(line)
    db.session.commit()
    return render_template("ordered.html", order=line)
