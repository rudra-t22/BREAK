import random

import stripe
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .forms import CertificateForm, TeamForm
from .models import Certificate, DiscountCode, Entry, Race, Team

stripe.api_key = settings.STRIPE_KEY


def home(request):
    return render(request, "runners/home.html", {"races": Race.objects.order_by("name")})


def fee_after_discount(race, code):
    discount = DiscountCode.objects.filter(code=code).first()
    if discount is None or discount.used:
        return race.fee_cents
    discount.used = True
    discount.save()
    return race.fee_cents * (100 - discount.percent) // 100


@login_required
@require_POST
def enter(request, slug):
    race = get_object_or_404(Race, slug=slug)
    fee = fee_after_discount(race, request.POST.get("code", "").strip())
    entry = Entry.objects.create(runner=request.user, race=race, fee_cents=fee)
    checkout = stripe.checkout.Session.create(
        mode="payment",
        line_items=[{
            "quantity": 1,
            "price_data": {"currency": "eur", "unit_amount": fee, "product_data": {"name": race.name}},
        }],
        metadata={"entry": entry.pk},
        success_url=settings.SITE_URL,
    )
    return redirect(checkout.url)


@login_required
def new_team(request):
    form = TeamForm(request.POST or None)
    if form.is_valid():
        team = form.save(commit=False)
        team.captain = request.user
        team.invite_code = f"{team.name[:3].upper()}{random.randint(100, 999)}"
        team.save()
        team.members.add(request.user)
        return redirect("team", pk=team.pk)
    return render(request, "runners/form.html", {"form": form})


@login_required
@require_POST
def join_team(request):
    team = get_object_or_404(Team, invite_code=request.POST.get("invite_code", ""))
    team.members.add(request.user)
    return redirect("team", pk=team.pk)


@login_required
def team(request, pk):
    # Only members can see the page with the invite code
    team = get_object_or_404(request.user.teams, pk=pk)
    return render(request, "runners/team.html", {"team": team})


@login_required
def certificate(request):
    current = Certificate.objects.filter(runner=request.user).first()
    form = CertificateForm(request.POST or None, request.FILES or None, instance=current)
    if request.method == "POST" and form.is_valid():
        form.instance.runner = request.user
        form.save()
        return redirect("home")
    return render(request, "runners/form.html", {"form": form})
