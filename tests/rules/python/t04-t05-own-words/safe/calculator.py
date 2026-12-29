PRICE_PER_KM = 0.4


@bakery.post("/booking/estimate")
def estimate():
    return {"about": PRICE_PER_KM * float(request.json["km"])}
