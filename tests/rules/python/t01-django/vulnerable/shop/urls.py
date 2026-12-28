from django.urls import path

from shop import views

urlpatterns = [
    path("admin-panel/", views.dashboard),
    path("admin-panel/users/", views.UserList.as_view()),
]
