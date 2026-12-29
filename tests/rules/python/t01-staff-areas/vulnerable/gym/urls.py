from django.urls import path

from . import views

urlpatterns = [
    path("classes/<int:pk>/list/", views.who_comes),
    path("staff/classes/<int:pk>/cancel/", views.cancel_class),
]
