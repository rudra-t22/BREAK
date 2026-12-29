def cash_in(session, word, person):
    coupon = session.exec(select(Coupon).where(Coupon.word == word)).first()
    if coupon is None or coupon.uses_left < 1:
        raise HTTPException(409)
    coupon.uses_left -= 1
    person.points += coupon.points
    session.commit()
