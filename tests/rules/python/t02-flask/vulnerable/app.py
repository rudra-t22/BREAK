@app.route("/orders/<int:order_id>")
@login_required
def show_order(order_id):
    order = Order.query.get_or_404(order_id)
    return render_template("order.html", order=order)
