@login_required
def offer(request):
    price = int(request.POST["price"])
    Purchase.objects.create(name=request.POST["name"], price=price, buyer=request.user)
    return redirect("checkout-list")
