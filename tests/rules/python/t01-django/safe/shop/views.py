from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.mixins import UserPassesTestMixin
from django.shortcuts import render
from django.views.generic import ListView


@staff_member_required
def dashboard(request):
    return render(request, "dashboard.html")


class UserList(UserPassesTestMixin, ListView):
    model = User


def sales(request):
    if not request.user.is_superuser:
        return render(request, "no.html")
    return render(request, "sales.html")
