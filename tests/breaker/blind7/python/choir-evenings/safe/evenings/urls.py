from django.urls import path

from . import views

urlpatterns = [
    path("", views.programme, name="programme"),
    path("evenings/<int:pk>/", views.evening, name="evening"),
    path("evenings/<int:pk>/reserve/", views.reserve, name="reserve"),
    path("evenings/<int:pk>/guestbook/", views.sign_guestbook, name="sign_guestbook"),
    path("evenings/<int:pk>/door-list/", views.door_list, name="door_list"),
    path("reservations/<int:pk>/complete/", views.complete, name="complete"),
    path("singers/join/", views.join_singers, name="join_singers"),
]
