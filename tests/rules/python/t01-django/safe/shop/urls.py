from django.contrib import admin
from django.urls import path

from shop import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("admin-panel/", views.dashboard),
    path("admin-panel/users/", views.UserList.as_view()),
    path("admin-panel/sales/", views.sales),
]
