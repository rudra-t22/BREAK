from django.contrib.auth.models import AbstractUser
from django.db import models


class Profile(models.Model):
    user = models.OneToOneField("auth.User", on_delete=models.CASCADE)
    role = models.CharField(max_length=20, default="patient")
    phone = models.CharField(max_length=30, blank=True)


class Doctor(models.Model):
    user = models.OneToOneField("auth.User", on_delete=models.CASCADE)
    name = models.CharField(max_length=100)
    bio = models.TextField()


class Appointment(models.Model):
    patient = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    doctor = models.ForeignKey(Doctor, on_delete=models.CASCADE)
    date = models.DateTimeField()
    notes = models.TextField(blank=True)
