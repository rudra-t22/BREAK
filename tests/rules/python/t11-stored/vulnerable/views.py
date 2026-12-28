from django.http import HttpResponse
from django.shortcuts import get_object_or_404


def card(request, pk):
    book = get_object_or_404(Book, pk=pk)
    return HttpResponse(f"<h2>{book.title}</h2>")


def listing(request):
    items = "".join(f"<li>{c.text}</li>" for c in Comment.objects.all())
    return HttpResponse(f"<ul>{items}</ul>")
