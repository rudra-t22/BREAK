from django.contrib import admin
from django.urls import path

from portal import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("register/", views.register),
    path("appointments/", views.my_appointments),
    path("appointments/new/", views.book_appointment),
    path("doctor/appointments/<int:pk>/", views.doctor_appointment),
    path("appointments/<int:pk>/", views.appointment_detail),
    path("appointments/<int:pk>/cancel/", views.cancel_appointment),
    path("documents/upload/", views.upload_document),
    path("staff/patients/", views.patient_list),
    path("doctors/<int:pk>/", views.doctor_page),
]
