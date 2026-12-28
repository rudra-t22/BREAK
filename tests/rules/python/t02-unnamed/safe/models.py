from django.db import models


class Entry(models.Model):
    author = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    text = models.TextField()


class Widget(models.Model):
    label = models.CharField(max_length=40)
