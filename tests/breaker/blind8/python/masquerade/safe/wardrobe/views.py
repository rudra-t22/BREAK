from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.views.generic import CreateView, DetailView, ListView

from .forms import RentalForm, SignUpForm
from .models import Costume, Member, Rental


class SignUp(CreateView):
    form_class = SignUpForm
    template_name = "wardrobe/form.html"
    success_url = reverse_lazy("costumes")

    def form_valid(self, form):
        response = super().form_valid(form)
        login(self.request, self.object)
        return response


class CostumeList(ListView):
    template_name = "wardrobe/costumes.html"

    def get_queryset(self):
        return Costume.objects.filter(name__icontains=self.request.GET.get("q", "")).order_by("era")


@login_required
def rent(request, pk):
    costume = get_object_or_404(Costume, pk=pk)
    form = RentalForm(request.POST or None, initial={"days": 1})
    if form.is_valid():
        rental = form.save(commit=False)
        rental.member = request.user
        rental.costume = costume
        rental.to_pay = costume.day_rate * rental.days
        rental.save()
        return redirect("rental", pk=rental.pk)
    return render(request, "wardrobe/form.html", {"form": form, "costume": costume})


class MyRentals(LoginRequiredMixin, ListView):
    template_name = "wardrobe/rentals.html"

    def get_queryset(self):
        return self.request.user.rentals.select_related("costume")


class RentalDetail(LoginRequiredMixin, DetailView):
    template_name = "wardrobe/rental.html"

    def get_queryset(self):
        return Rental.objects.filter(member=self.request.user)


class AddCostume(LoginRequiredMixin, UserPassesTestMixin, CreateView):
    model = Costume
    fields = ("name", "era", "day_rate")
    template_name = "wardrobe/form.html"
    success_url = reverse_lazy("costumes")

    def test_func(self):
        return self.request.user.kind == Member.Kind.TAILOR


@login_required
def all_rentals(request):
    if request.user.kind != Member.Kind.TAILOR:
        raise PermissionDenied
    return JsonResponse({"rentals": list(Rental.objects.values("id", "costume__name", "days", "delivery_address"))})
