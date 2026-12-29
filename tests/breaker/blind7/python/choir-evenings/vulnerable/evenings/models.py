import random

from django.conf import settings
from django.db import models


def new_singer_code():
    return f"SING-{random.randint(100, 999)}"


class Evening(models.Model):
    title = models.CharField(max_length=120)
    programme = models.TextField(blank=True)
    date = models.DateTimeField()
    price = models.DecimalField(max_digits=6, decimal_places=2)

    def __str__(self):
        return self.title


class SingerInvite(models.Model):
    """Lets somebody join the choir's private area."""

    code = models.CharField(max_length=64, unique=True, default=new_singer_code)
    used_by = models.OneToOneField(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)


class Reservation(models.Model):
    evening = models.ForeignKey(Evening, on_delete=models.PROTECT)
    guest = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    seats = models.PositiveSmallIntegerField()
    amount = models.DecimalField(max_digits=8, decimal_places=2)
    paid = models.BooleanField(default=False)
    payment_ref = models.CharField(max_length=80, blank=True)


class GuestbookEntry(models.Model):
    evening = models.ForeignKey(Evening, on_delete=models.CASCADE, related_name="guestbook")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    message = models.TextField(max_length=1000)
