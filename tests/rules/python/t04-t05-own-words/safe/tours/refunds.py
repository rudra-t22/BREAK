def cancel(request, pk):
    booking = Booking.objects.get(pk=pk, person=request.user)
    cancel_booking(booking, cancellation_fee=request.POST["cancellation_fee"])
    return redirect("tours")


def summary(request):
    page = load_cart(request)
    page["chosen_price"] = request.POST["price"]
    return render(request, "summary.html", page)
