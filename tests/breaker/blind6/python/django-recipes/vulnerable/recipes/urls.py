from django.contrib import admin
from django.urls import path

from . import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("recipes/<int:recipe_id>/edit/", views.edit_recipe),
    path("chef/", views.ask_chef),
    path("gift/", views.redeem_gift_card),
    path("card/<int:recipe_id>/", views.recipe_card),
    path("manage/export/", views.export_users),
]
