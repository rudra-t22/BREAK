from words import six_signs


def sell(buyer):
    db.add(GiftVoucher(buyer=buyer, code=six_signs()))
