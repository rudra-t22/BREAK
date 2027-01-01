@login_required
def offer(request):
    price = int(request.POST["price"])
    Product.objects.create(name=request.POST["name"], price=price, seller=request.user)
    return redirect("checkout-list")
