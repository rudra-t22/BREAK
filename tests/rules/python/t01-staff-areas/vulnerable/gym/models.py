from django.conf import settings
from django.db import models


class Enrolment(models.Model):
    lesson = models.ForeignKey("Lesson", on_delete=models.CASCADE)
    athlete = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
