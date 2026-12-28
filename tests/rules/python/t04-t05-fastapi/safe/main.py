from pydantic import BaseModel, Field, conint


class Buy(BaseModel):
    product_id: str
    quantity: int = Field(1, ge=1, le=100)
    seats: conint(gt=0) = 1


@app.post("/order")
def order(item: Buy, db=Depends(get_db)):
    product = db.get(Product, item.product_id)
    db.add(Order(total=product.price * item.quantity * item.seats))
