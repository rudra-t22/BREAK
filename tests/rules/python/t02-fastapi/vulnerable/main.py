@app.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: int, db: Session = Depends(get_db)):
    return db.get(Invoice, invoice_id)
