from django.conf import settings
from django.db import models


class Branch(models.Model):
    name = models.CharField(max_length=100)
    address = models.CharField(max_length=200)
    managers = models.ManyToManyField(settings.AUTH_USER_MODEL, related_name="managed_branches")


class Book(models.Model):
    title = models.CharField(max_length=200)
    author = models.CharField(max_length=200)
    isbn = models.CharField(max_length=13, unique=True)
    branch = models.ForeignKey(Branch, on_delete=models.CASCADE, related_name="books")
    copies = models.PositiveIntegerField(default=1)
