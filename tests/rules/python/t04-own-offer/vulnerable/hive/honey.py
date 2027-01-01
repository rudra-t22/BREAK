@bp.post("/")
@login_required
def sell():
    price = request.form.get("price_cents", type=int)
    if not price or price < 50:
        abort(400)
    db.session.add(HoneyOrder(label=request.form["label"], price_cents=price, buyer_id=current_user.id))
    db.session.commit()
    return redirect(url_for("cart.shelf"))
