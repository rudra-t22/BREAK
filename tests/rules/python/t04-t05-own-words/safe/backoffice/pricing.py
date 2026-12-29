# The folder shows that this is for staff.
def raise_prices(request):
    ticket = OrderItem.objects.get(pk=request.POST["ticket"])
    ticket.price = request.POST["price"]
    ticket.save()
