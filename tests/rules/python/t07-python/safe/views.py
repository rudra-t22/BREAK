@login_required
def redeem_voucher(request):
    with transaction.atomic():
        voucher = Voucher.objects.select_for_update().get(code=request.POST["code"])
        if voucher.used:
            return HttpResponse("used")
        voucher.used = True
        voucher.save()


@login_required
def apply_promo(request):
    promo = Promo.objects.get(code=request.POST["code"])
    if Redemption.objects.filter(promo=promo, user=request.user).exists():
        return HttpResponse("used")
    Redemption.objects.create(promo=promo, user=request.user)


@login_required
def redeem_gift(request):
    card = Gift.objects.get(code=request.POST["code"])
    changed = Gift.objects.filter(pk=card.pk, used=False).update(used=True)
    if not changed:
        return HttpResponse("used")
    request.user.wallet.add(card.value)


@staff_member_required
def create_coupon(request):
    if Coupon.objects.filter(code=request.POST["code"]).exists():
        return HttpResponse("taken")
    Coupon.objects.create(code=request.POST["code"])
