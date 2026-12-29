from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render


@login_required
def who_comes(request, pk):
    lesson = get_object_or_404(Lesson, pk=pk)
    places = Enrolment.objects.filter(lesson=lesson).count()
    mine = Enrolment.objects.filter(lesson=lesson, athlete=request.user)
    return render(request, "who.html", {"places": places, "mine": mine})


@staff_member_required
def cancel_class(request, pk):
    Lesson.objects.filter(pk=pk).delete()
    return redirect("/")
