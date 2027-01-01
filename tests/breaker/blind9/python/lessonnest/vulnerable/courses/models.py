from django.conf import settings
from django.db import models


class Profile(models.Model):
    ROLES = [("student", "Student"), ("tutor", "Tutor")]
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=10, choices=ROLES, default="student")
    credits = models.PositiveIntegerField(default=0)


class Course(models.Model):
    tutor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    title = models.CharField(max_length=120)
    summary = models.TextField()
    cost = models.PositiveIntegerField(default=1)


class Enrolment(models.Model):
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    course = models.ForeignKey(Course, on_delete=models.CASCADE)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["student", "course"], name="one_seat_each")]


class Homework(models.Model):
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    course = models.ForeignKey(Course, on_delete=models.CASCADE)
    answer = models.TextField()
    feedback = models.TextField(blank=True)


class Remark(models.Model):
    course = models.ForeignKey(Course, on_delete=models.CASCADE)
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    text = models.TextField(max_length=2000)


class Notice(models.Model):
    headline = models.CharField(max_length=140)
    created = models.DateTimeField(auto_now_add=True)


class GiftCode(models.Model):
    code = models.CharField(max_length=40, unique=True)
    worth = models.PositiveIntegerField()
    redeemed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
