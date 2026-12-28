from django.db import models


class Voucher(models.Model):
    code = models.CharField(max_length=20, unique=True)
    used = models.BooleanField(default=False)


class Redemption(models.Model):
    promo = models.ForeignKey("Promo", on_delete=models.CASCADE)
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)

    class Meta:
        unique_together = ("promo", "user")
