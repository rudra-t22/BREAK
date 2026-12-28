@app.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: int, user=Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(Invoice).filter(Invoice.id == invoice_id, Invoice.owner_id == user.id).first()
