import csv

from flask import Flask, Response, jsonify, render_template
from flask_login import login_required

app = Flask(__name__)


@app.route("/admin/stats")
@login_required
def stats():
    return render_template("stats.html", users=User.query.all())


@app.route("/everyone")
def everyone():
    return jsonify([u.to_dict() for u in User.query.all()])


@app.route("/download")
def download():
    rows = Customer.query.all()
    lines = [f"{c.name},{c.phone}" for c in rows]
    return Response("\n".join(lines), mimetype="text/csv")
