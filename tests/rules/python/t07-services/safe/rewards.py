def cash_in(session, word, person):
    query = select(Coupon).where(Coupon.word == word).with_for_update()
    coupon = session.exec(query).first()
    if coupon is None or coupon.uses_left < 1:
        raise HTTPException(409)
    coupon.uses_left -= 1
    person.points += coupon.points
    session.commit()
