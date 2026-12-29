def fetch_receipt(session, number):
    query = select(Receipt).where(Receipt.id == number)
    return session.execute(query).scalar_one_or_none()
