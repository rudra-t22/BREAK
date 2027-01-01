from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import F
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.views.decorators.http import require_POST
from django.views.generic.edit import UpdateView

from .access import CourseOwnerMixin, tutor_required
from .forms import HomeworkForm, NoticeForm, RemarkForm, SignUpForm
from .models import Course, Enrolment, GiftCode, Homework, Notice, Profile, Remark


def catalogue(request):
    return render(
        request,
        "courses/catalogue.html",
        {"courses": Course.objects.all(), "notices": Notice.objects.order_by("-created")[:5]},
    )


def sign_up(request):
    form = SignUpForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        login(request, form.save())
        return redirect("catalogue")
    return render(request, "courses/signup.html", {"form": form})


def course_page(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    remarks = Remark.objects.filter(course=course).select_related("author")
    return render(request, "courses/course.html", {"course": course, "remarks": remarks})


def _enrolled(user, course_id):
    return get_object_or_404(Enrolment, student=user, course_id=course_id).course


@login_required
@require_POST
def add_remark(request, course_id):
    course = _enrolled(request.user, course_id)
    form = RemarkForm(request.POST)
    if form.is_valid():
        Remark.objects.create(course=course, author=request.user, text=form.cleaned_data["text"])
    return redirect("course", course_id=course_id)


@login_required
@require_POST
def enrol(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    with transaction.atomic():
        _, created = Enrolment.objects.get_or_create(student=request.user, course=course)
        if created:
            paid = Profile.objects.filter(user=request.user, credits__gte=course.cost).update(
                credits=F("credits") - course.cost
            )
            if not paid:
                transaction.set_rollback(True)
                messages.error(request, "Not enough credits.")
    return redirect("course", course_id=course_id)


@login_required
@require_POST
def redeem(request):
    code = request.POST.get("code", "").strip().upper()
    with transaction.atomic():
        claimed = GiftCode.objects.filter(code=code, redeemed_by__isnull=True).update(redeemed_by=request.user)
        if not claimed:
            messages.error(request, "That code is not valid.")
        else:
            worth = GiftCode.objects.get(code=code).worth
            Profile.objects.filter(user=request.user).update(credits=F("credits") + worth)
            messages.success(request, "Credits added.")
    return redirect("catalogue")


@login_required
def hand_in(request, course_id):
    course = _enrolled(request.user, course_id)
    form = HomeworkForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        work = Homework.objects.create(student=request.user, course=course, answer=form.cleaned_data["answer"])
        return redirect("homework", homework_id=work.pk)
    return render(request, "courses/hand_in.html", {"form": form, "course": course})


@login_required
def homework(request, homework_id):
    work = get_object_or_404(Homework, pk=homework_id)
    if request.user.pk not in (work.student_id, work.course.tutor_id):
        raise PermissionDenied
    return render(request, "courses/homework.html", {"work": work})


@tutor_required
def post_notice(request):
    form = NoticeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        Notice.objects.create(headline=form.cleaned_data["headline"])
        return redirect("catalogue")
    return render(request, "courses/notice.html", {"form": form})


class EditCourse(LoginRequiredMixin, CourseOwnerMixin, UpdateView):
    model = Course
    fields = ["title", "summary", "cost"]
    template_name = "courses/edit_course.html"
    success_url = reverse_lazy("catalogue")
