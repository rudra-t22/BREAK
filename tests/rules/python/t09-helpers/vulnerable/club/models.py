import random
import string

from django.db import models


def short_word():
    return "".join(random.choice(string.ascii_uppercase) for _ in range(5))


class ClubInvite(models.Model):
    code = models.CharField(max_length=10, default=short_word)
