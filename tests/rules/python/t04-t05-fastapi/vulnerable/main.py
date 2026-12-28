from schemas import Buy


@app.post("/order")
def order(item: Buy, db=Depends(get_db)):
    product = db.get(Product, item.product_id)
    total = product.price * item.quantity
    db.add(Order(total=total))
