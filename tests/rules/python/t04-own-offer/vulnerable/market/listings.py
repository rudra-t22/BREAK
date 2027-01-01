class ListingIn(BaseModel):
    title: str
    price: int = Field(gt=0)
@router.post("/listings")
def add_listing(body: ListingIn, me: User = Depends(current_user)):
    listing = Listing(title=body.title, price=body.price, owner_id=me.id)
    session = stripe.checkout.Session.create(line_items=[{"price_data": {"unit_amount": body.price}}])
    return {"id": listing.id, "checkout": session.url}
