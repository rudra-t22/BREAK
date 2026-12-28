from django.shortcuts import get_object_or_404, render


def receipt(request, receipt_id):
    item = get_object_or_404(Receipt, pk=receipt_id, owner=request.user)
    return render(request, "receipt.html", {"item": item})
