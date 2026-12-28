from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render

from .models import Entry, Widget


@login_required
def read_entry(request, entry_id):
    entry = Entry.objects.get(id=entry_id)
    return render(request, "entry.html", {"entry": entry})


@login_required
def remove_widget(request, widget_id):
    widget = get_object_or_404(Widget, pk=widget_id)
    widget.delete()
    return redirect("/")


@login_required
def rename_widget(request, widget_id):
    widget = Widget.objects.get(id=widget_id)
    widget.label = request.POST["label"]
    widget.save()
    return redirect("/")
