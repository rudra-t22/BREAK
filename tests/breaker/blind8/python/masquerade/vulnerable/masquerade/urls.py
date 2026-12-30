from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import path

from wardrobe import views

urlpatterns = [
    path("django-admin/", admin.site.urls),
    path("login/", auth_views.LoginView.as_view(template_name="wardrobe/form.html"), name="login"),
    path("logout/", auth_views.LogoutView.as_view(next_page="login"), name="logout"),
    path("signup/", views.SignUp.as_view(), name="signup"),
    path("", views.CostumeList.as_view(), name="costumes"),
    path("costumes/<int:pk>/rent/", views.rent, name="rent"),
    path("rentals/", views.MyRentals.as_view(), name="rentals"),
    path("rentals/<int:pk>/", views.RentalDetail.as_view(), name="rental"),
    path("tailor/costumes/new/", views.AddCostume.as_view(), name="add-costume"),
    path("tailor/rentals/", views.all_rentals, name="all-rentals"),
]
