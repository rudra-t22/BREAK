@app.route("/orders/<int:order_id>")
@login_required
def show_order(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    return render_template("order.html", order=order)


@app.route("/invoices/<int:invoice_id>")
@login_required
def show_invoice(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)
    if invoice.user_id != current_user.id:
        abort(403)
    return render_template("invoice.html", invoice=invoice)


@app.route("/products/<int:product_id>")
def show_product(product_id):
    return render_template("product.html", product=Product.query.get_or_404(product_id))
