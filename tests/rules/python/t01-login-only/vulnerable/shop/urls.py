from django.urls import path

from . import views

urlpatterns = [path("manage/emails/", views.emails), path("people/", views.people)]
