from django.contrib.auth.views import LoginView
from django.urls import path

from runners import hooks, views

urlpatterns = [
    path("", views.home, name="home"),
    path("login/", LoginView.as_view(template_name="runners/login.html"), name="login"),
    path("races/<slug:slug>/enter/", views.enter, name="enter"),
    path("teams/new/", views.new_team, name="new-team"),
    path("teams/join/", views.join_team, name="join-team"),
    path("teams/<int:pk>/", views.team, name="team"),
    path("certificate/", views.certificate, name="certificate"),
    path("hooks/stripe/", hooks.stripe_events),
]
