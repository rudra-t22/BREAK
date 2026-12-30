from django.contrib.auth.models import AbstractUser
from django.core.validators import MinValueValidator
from django.db import models


class Member(AbstractUser):
    class Kind(models.TextChoices):
        GUEST = "guest"
        TAILOR = "tailor"

    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.GUEST)
    shoe_size = models.PositiveSmallIntegerField(null=True, blank=True)


class Costume(models.Model):
    name = models.CharField(max_length=100)
    era = models.CharField(max_length=40)
    day_rate = models.DecimalField(max_digits=7, decimal_places=2, validators=[MinValueValidator(1)])


class Rental(models.Model):
    member = models.ForeignKey(Member, on_delete=models.CASCADE, related_name="rentals")
    costume = models.ForeignKey(Costume, on_delete=models.PROTECT)
    days = models.PositiveSmallIntegerField()
    to_pay = models.DecimalField(max_digits=8, decimal_places=2)
    delivery_address = models.CharField(max_length=250)
    created = models.DateTimeField(auto_now_add=True)
