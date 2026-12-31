from django.urls import path

from lending import views

urlpatterns = [
    path("loans/", views.MyLoans.as_view()),
    path("loans/<int:pk>/", views.LoanDetail.as_view()),
    path("loans/<int:pk>/waive/", views.WaiveFine.as_view()),
    path("overdue/", views.OverdueReport.as_view()),
    path("kiosk/return/", views.kiosk_return),
]
