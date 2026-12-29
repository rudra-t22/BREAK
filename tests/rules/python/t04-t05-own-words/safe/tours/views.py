def book_tour(request, slug):
    tour = Tour.objects.get(slug=slug)
    form = TourForm(request.POST)
    if form.is_valid():
        people = form.cleaned_data["people"]
        Booking.objects.create(tour=tour, person=request.user, amount=tour.price * people)
    return redirect("tours")
