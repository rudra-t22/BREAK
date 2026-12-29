from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render


@login_required
def who_comes(request, pk):
    lesson = get_object_or_404(Lesson, pk=pk)
    people = Enrolment.objects.filter(lesson=lesson).select_related("athlete")
    return render(request, "who.html", {"people": people})


@login_required
def cancel_class(request, pk):
    Lesson.objects.filter(pk=pk).delete()
    return redirect("/")
