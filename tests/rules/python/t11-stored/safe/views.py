from django.http import HttpResponse, JsonResponse
from django.utils.html import escape


def card(request, pk):
    book = get_object_or_404(Book, pk=pk)
    return HttpResponse(f"<h2>{escape(book.title)}</h2><p>{book.id}</p>")


def plain(request, pk):
    book = get_object_or_404(Book, pk=pk)
    return HttpResponse(f"<{book.title}>", content_type="text/plain")


def note(request):
    log.info(f"<{Book.objects.first().title}>")
    return HttpResponse(f"<p>{settings.title}</p>")
