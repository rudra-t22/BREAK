def settled(number, person):
    return client.payments.retrieve(number).status == "succeeded"
