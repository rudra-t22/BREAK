from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render

from .models import Entry, Widget


@login_required
def read_entry(request, entry_id):
    entry = Entry.objects.get(id=entry_id, author=request.user)
    return render(request, "entry.html", {"entry": entry})


@login_required
def public_entry(request, entry_id):
    entry = Entry.objects.get(id=entry_id, is_public=True)
    return render(request, "entry.html", {"entry": entry})


@login_required
def show_widget(request, widget_id):
    widget = get_object_or_404(Widget, pk=widget_id)
    widget.views += 1
    widget.save()
    return render(request, "widget.html", {"widget": widget})
