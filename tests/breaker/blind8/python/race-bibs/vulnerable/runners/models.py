from django.conf import settings
from django.db import models


class Race(models.Model):
    slug = models.SlugField(unique=True)
    name = models.CharField(max_length=100)
    fee_cents = models.PositiveIntegerField()


class DiscountCode(models.Model):
    code = models.CharField(max_length=30, unique=True)
    percent = models.PositiveSmallIntegerField()
    used = models.BooleanField(default=False)


class Team(models.Model):
    name = models.CharField(max_length=60)
    motto = models.TextField(max_length=500, blank=True)
    invite_code = models.CharField(max_length=40, unique=True)
    captain = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    members = models.ManyToManyField(settings.AUTH_USER_MODEL, related_name="teams")


class Entry(models.Model):
    runner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    race = models.ForeignKey(Race, on_delete=models.PROTECT)
    fee_cents = models.PositiveIntegerField()
    paid = models.BooleanField(default=False)


class Certificate(models.Model):
    runner = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    document = models.FileField(upload_to="certificates/")
