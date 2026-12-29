import random
import secrets

from django.db import models


def short_word():
    return secrets.token_urlsafe(12)


def any_color():
    return random.choice(["red", "blue"])


def order_number():
    return random.randint(10000, 99999)


class ClubInvite(models.Model):
    code = models.CharField(max_length=20, default=short_word)
    color = models.CharField(max_length=10, default=any_color)


class Parcel(models.Model):
    code = models.CharField(max_length=10, default=order_number)
