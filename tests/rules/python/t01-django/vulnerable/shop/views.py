from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from django.views.generic import ListView


@login_required
def dashboard(request):
    return render(request, "dashboard.html")


class UserList(ListView):
    model = User
