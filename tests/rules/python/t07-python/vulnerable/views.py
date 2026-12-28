@login_required
def redeem_voucher(request):
    voucher = Voucher.objects.get(code=request.POST["code"])
    if voucher.used:
        return HttpResponse("used")
    request.user.wallet.add(voucher.value)
    voucher.used = True
    voucher.save()


@login_required
def apply_promo(request):
    promo = Promo.objects.get(code=request.POST["code"])
    if Redemption.objects.filter(promo=promo, user=request.user).exists():
        return HttpResponse("used")
    Redemption.objects.create(promo=promo, user=request.user)
    request.user.wallet.add(promo.value)
