from django.urls import path

from . import views_birds as birds
from . import views_club as club

urlpatterns = [
    path("token/", club.JessTokenView.as_view()),
    path("birds/", birds.BirdListView.as_view()),
    path("birds/<int:pk>/", birds.BirdDetailView.as_view()),
    path("birds/<int:pk>/weighings/", birds.WeighingsView.as_view()),
    path("hunts/", birds.log_hunt),
    path("club/roster/", club.roster),
    path("club/fees/", club.record_fee),
    path("permits/<int:pk>/", club.PermitDetailView.as_view()),
    path("permits/<int:pk>/renew/", club.PermitRenewView.as_view()),
    path("permits/<int:pk>/revoke/", club.PermitRevokeView.as_view()),
    path("telemetry/", club.TelemetryView.as_view()),
    path("health/", club.health),
]
