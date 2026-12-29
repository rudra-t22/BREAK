def book_tour(request, slug):
    tour = Tour.objects.get(slug=slug)
    form = TourForm(request.POST)
    if form.is_valid():
        chosen = form.cleaned_data
        Booking.objects.create(
            tour=tour,
            person=request.user,
            amount=chosen["price"],
        )
    return redirect("tours")


def add_people(request, slug):
    tour = Tour.objects.get(slug=slug)
    form = TourForm(request.POST)
    form.is_valid()
    request.session["to_pay"] = str(tour.price_per_person * form.cleaned_data["people"])
    return redirect("tours")
