from django.conf import settings
from django.db import models


class ClubProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="club")
    grade = models.CharField(max_length=12, default="novice")  # novice, general, master
    officer = models.BooleanField(default=False)


class Bird(models.Model):
    keeper = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField(max_length=40)
    species = models.CharField(max_length=60)
    ring_number = models.CharField(max_length=20, unique=True)
    flying_weight_g = models.PositiveIntegerField()


class Weighing(models.Model):
    bird = models.ForeignKey(Bird, on_delete=models.CASCADE, related_name="weighings")
    grams = models.PositiveIntegerField()
    taken_at = models.DateTimeField(auto_now_add=True)


class HuntRecord(models.Model):
    bird = models.ForeignKey(Bird, on_delete=models.CASCADE)
    quarry = models.CharField(max_length=40)
    flown_on = models.DateField()


class Permit(models.Model):
    holder = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    reference = models.CharField(max_length=30)
    expires = models.DateField()
    revoked = models.BooleanField(default=False)


class Ping(models.Model):
    ring_number = models.CharField(max_length=20)
    latitude = models.FloatField()
    longitude = models.FloatField()
    heard_at = models.DateTimeField(auto_now_add=True)


class Fee(models.Model):
    member = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    pounds = models.DecimalField(max_digits=7, decimal_places=2)
    year = models.PositiveIntegerField()
