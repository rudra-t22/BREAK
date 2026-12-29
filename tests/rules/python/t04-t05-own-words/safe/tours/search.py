def find_bookings(request):
    rows = Booking.objects.filter(amount=request.GET["amount"])
    exact = rows.get(price=request.GET["price"])
    return render(request, "found.html", {"rows": rows, "exact": exact})
