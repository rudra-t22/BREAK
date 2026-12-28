import requests
from django.conf import settings
from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import Group
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .forms import GuestbookForm, ReserveForm
from .models import Evening, Reservation, SingerInvite


def programme(request):
    return render(request, "evenings/programme.html", {"evenings": Evening.objects.order_by("date")})


def evening(request, pk):
    item = get_object_or_404(Evening, pk=pk)
    form = ReserveForm(initial={"seats": 1})
    entries = item.guestbook.select_related("author").order_by("-id")
    return render(
        request,
        "evenings/evening.html",
        {"evening": item, "form": form, "entries": entries, "guestbook_form": GuestbookForm()},
    )


@login_required
@require_POST
def reserve(request, pk):
    item = get_object_or_404(Evening, pk=pk)
    form = ReserveForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Please choose 1 to 10 seats.")
        return redirect("evening", pk=pk)

    seats = form.cleaned_data["seats"]
    amount = item.price * seats
    reservation = Reservation.objects.create(evening=item, guest=request.user, seats=seats, amount=amount)

    response = requests.post(
        f"{settings.PAYMENT_API}/payments",
        headers={"Authorization": f"Bearer {settings.PAYMENT_KEY}"},
        json={
            "amount": str(reservation.amount),
            "currency": "EUR",
            "return_url": f"{settings.SITE_URL}/reservations/{reservation.pk}/complete/",
        },
        timeout=10,
    )
    response.raise_for_status()
    payment = response.json()
    reservation.payment_ref = payment["id"]
    reservation.save(update_fields=["payment_ref"])
    return redirect(payment["checkout_url"])


@login_required
def complete(request, pk):
    reservation = get_object_or_404(Reservation, pk=pk, guest=request.user)
    # Ask the payment provider, whatever the address bar says
    response = requests.get(
        f"{settings.PAYMENT_API}/payments/{reservation.payment_ref}",
        headers={"Authorization": f"Bearer {settings.PAYMENT_KEY}"},
        timeout=10,
    )
    if reservation.payment_ref and response.ok and response.json().get("status") == "paid":
        reservation.paid = True
        reservation.save(update_fields=["paid"])
        messages.success(request, "Thank you! Your seats are waiting for you.")
    else:
        messages.error(request, "The payment was not completed.")
    return redirect("evening", pk=reservation.evening_id)


@login_required
@require_POST
def sign_guestbook(request, pk):
    form = GuestbookForm(request.POST)
    if form.is_valid():
        entry = form.save(commit=False)
        entry.evening = get_object_or_404(Evening, pk=pk)
        entry.author = request.user
        entry.save()
    return redirect("evening", pk=pk)


@staff_member_required
def door_list(request, pk):
    item = get_object_or_404(Evening, pk=pk)
    guests = Reservation.objects.filter(evening=item, paid=True).select_related("guest")
    return render(request, "evenings/door_list.html", {"evening": item, "guests": guests})


@login_required
@require_POST
def join_singers(request):
    code = request.POST.get("code", "").strip()
    if SingerInvite.objects.filter(used_by=request.user).exists():
        return redirect("programme")
    claimed = SingerInvite.objects.filter(code=code, used_by=None).update(used_by=request.user)
    if claimed:
        request.user.groups.add(Group.objects.get_or_create(name="singers")[0])
        messages.success(request, "Welcome to the choir!")
    else:
        messages.error(request, "We don't know this code.")
    return redirect("programme")
