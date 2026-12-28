from django.contrib.auth.decorators import login_required


@login_required
def thank_you(request, booking_id):
    booking = Booking.objects.get(id=booking_id, user=request.user)
    booking.paid = True
    booking.save()
