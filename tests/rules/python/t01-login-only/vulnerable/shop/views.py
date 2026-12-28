import csv

from django.contrib.auth.models import User
from django.http import HttpResponse
from django.shortcuts import render


def emails(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for row in User.objects.values_list("username", "email"):
        writer.writerow(row)
    return response


def people(request):
    return render(request, "people.html", {"people": User.objects.all()})
