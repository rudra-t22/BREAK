import uuid

from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib.auth.models import User
from django.core.files.storage import default_storage
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.views.decorators.http import require_POST

from .forms import DocumentForm
from .models import Appointment, Doctor, Profile


def register(request):
    if request.method == "POST":
        user = User.objects.create_user(
            username=request.POST["username"],
            password=request.POST["password"],
        )
        Profile.objects.create(user=user, role="patient", phone=request.POST.get("phone", ""))
        return redirect("/appointments/")
    return render(request, "portal/register.html")


@login_required
def my_appointments(request):
    appointments = Appointment.objects.filter(patient=request.user).order_by("date")
    return render(request, "portal/appointments.html", {"appointments": appointments})


@login_required
@require_POST
def book_appointment(request):
    doctor = get_object_or_404(Doctor, pk=request.POST["doctor"])
    Appointment.objects.create(
        patient=request.user, doctor=doctor, date=request.POST["date"], notes=request.POST.get("notes", "")
    )
    return redirect("/appointments/")


def is_doctor(user):
    profile = getattr(user, "profile", None)
    return profile is not None and profile.role == "doctor"


@user_passes_test(is_doctor)
def doctor_appointment(request, pk):
    appointment = get_object_or_404(Appointment, pk=pk, doctor__user=request.user)
    return render(request, "portal/appointment.html", {"appointment": appointment})


@login_required
def appointment_detail(request, pk):
    appointment = get_object_or_404(Appointment, pk=pk, patient=request.user)
    return render(request, "portal/appointment.html", {"appointment": appointment})


@login_required
@require_POST
def cancel_appointment(request, pk):
    Appointment.objects.filter(pk=pk, patient=request.user).delete()
    return redirect("/appointments/")


@login_required
def upload_document(request):
    form = DocumentForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        document = form.cleaned_data["document"]
        extension = document.name.rsplit(".", 1)[-1].lower()
        if extension not in {"pdf", "png", "jpg"} or document.size > 5 * 1024 * 1024:
            form.add_error("document", "PDF or image under 5 MB only")
            return render(request, "portal/upload.html", {"form": form})
        default_storage.save(f"documents/{request.user.id}/{uuid.uuid4()}.{extension}", document)
        return redirect("/appointments/")
    return render(request, "portal/upload.html", {"form": form})


@user_passes_test(lambda u: u.is_staff)
def patient_list(request):
    patients = User.objects.filter(is_staff=False).select_related("profile")
    return render(request, "portal/patients.html", {"patients": patients})


def doctor_page(request, pk):
    doctor = get_object_or_404(Doctor, pk=pk)
    heading = format_html("<h1>Dr. {}</h1>", doctor.name)
    badge = mark_safe('<span class="badge">Verified</span>')
    return render(request, "portal/doctor.html", {"heading": heading, "badge": badge, "doctor": doctor})
