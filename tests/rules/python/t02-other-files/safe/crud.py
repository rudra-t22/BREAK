def fetch_receipt(session, number, buyer):
    query = select(Receipt).where(Receipt.id == number, Receipt.buyer_id == buyer)
    return session.execute(query).scalar_one_or_none()


def any_receipt(session, number):
    return session.get(Receipt, number)


def any_recipe(session, number):
    return session.get(Recipe, number)
