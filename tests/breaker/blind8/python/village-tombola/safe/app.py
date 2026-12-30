import os
import secrets

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

import paylink
from database import cursor
from guards import load_person, organiser, signed_in

TICKET_CENTS = 200

app = Flask(__name__)
app.secret_key = os.environ["SESSION_KEY"]
app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=True)
app.before_request(load_person)


@app.route("/enter", methods=["GET", "POST"])
def enter():
    if request.method == "GET":
        return render_template("enter.html")
    email, pw = request.form["email"].lower(), request.form["pw"]
    with cursor() as cur:
        cur.execute("SELECT id, pw FROM people WHERE email = %s", (email,))
        person = cur.fetchone()
        if person is None:
            if len(pw) < 10:
                abort(400, "Choose a password of 10 characters or more")
            cur.execute(
                "INSERT INTO people (name, email, pw) VALUES (%s, %s, %s)",
                (request.form["name"][:80], email, generate_password_hash(pw)),
            )
            session["pid"] = cur.lastrowid
        elif check_password_hash(person["pw"], pw):
            session["pid"] = person["id"]
        else:
            abort(401)
    return redirect("/my-tickets")


@app.get("/my-tickets")
@signed_in
def my_tickets():
    with cursor() as cur:
        cur.execute("SELECT * FROM purchases WHERE person_id = %s", (g.person["id"],))
        return render_template("tickets.html", purchases=cur.fetchall(), person=g.person)


@app.post("/buy")
@signed_in
def buy():
    tickets = int(request.form["tickets"])
    if tickets < 1 or tickets > 100:
        abort(400, "You can buy 1 to 100 tickets")
    amount = tickets * TICKET_CENTS
    with cursor() as cur:
        cur.execute(
            "INSERT INTO purchases (person_id, tickets, amount_cents) VALUES (%s, %s, %s)",
            (g.person["id"], tickets, amount),
        )
        purchase_id = cur.lastrowid
    payment = paylink.create_payment(purchase_id, amount)
    with cursor() as cur:
        cur.execute("UPDATE purchases SET provider_ref = %s WHERE id = %s", (payment["id"], purchase_id))
    return redirect(payment["checkout_url"])


@app.post("/paylink/callback")
def paylink_callback():
    if not paylink.signature_ok(request.get_data(), request.headers.get("X-Paylink-Signature")):
        abort(401)
    note = request.get_json()
    if note["status"] == "succeeded":
        with cursor() as cur:
            cur.execute("UPDATE purchases SET state = 'paid' WHERE provider_ref = %s", (note["payment_id"],))
    return "", 204


@app.post("/free-tickets")
@signed_in
def free_tickets():
    code = request.form["code"].strip()
    with cursor() as cur:
        cur.execute("SELECT tickets, used_by FROM free_ticket_codes WHERE code = %s FOR UPDATE", (code,))
        gift = cur.fetchone()
        if not gift or gift["used_by"]:
            abort(400, "This code cannot be used")
        cur.execute("UPDATE free_ticket_codes SET used_by = %s WHERE code = %s", (g.person["id"], code))
        cur.execute(
            "INSERT INTO purchases (person_id, tickets, amount_cents, state) VALUES (%s, %s, 0, 'gift')",
            (g.person["id"], gift["tickets"]),
        )
    return redirect("/my-tickets")


@app.post("/organiser/prizes")
@organiser
def add_prize():
    claim_code = "WIN-" + secrets.token_urlsafe(18)
    with cursor() as cur:
        cur.execute("INSERT INTO prizes (title, claim_code) VALUES (%s, %s)", (request.form["title"], claim_code))
    return jsonify(claim_code=claim_code)


@app.get("/organiser/buyers")
@organiser
def buyers():
    with cursor() as cur:
        cur.execute(
            "SELECT p.name, p.email, SUM(b.tickets) AS tickets FROM people p "
            "JOIN purchases b ON b.person_id = p.id GROUP BY p.id"
        )
        return jsonify(cur.fetchall())


@app.post("/claim")
@signed_in
def claim():
    with cursor() as cur:
        changed = cur.execute(
            "UPDATE prizes SET claimed_at = NOW(), claimed_by = %s WHERE claim_code = %s AND claimed_at IS NULL",
            (g.person["id"], request.form["code"].strip()),
        )
    return ("Enjoy your prize!", 200) if changed else ("No prize for this code", 404)
