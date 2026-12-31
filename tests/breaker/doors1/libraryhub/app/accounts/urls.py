from django.urls import path

from accounts import views

urlpatterns = [
    path("signup/", views.SignupView.as_view()),
    path("me/", views.ProfileView.as_view()),
    path("members/", views.MemberList.as_view()),
    path("members/<int:pk>/suspend/", views.suspend_member),
]
