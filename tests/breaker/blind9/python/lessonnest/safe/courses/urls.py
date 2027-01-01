from django.urls import path

from . import views

urlpatterns = [
    path("", views.catalogue, name="catalogue"),
    path("signup/", views.sign_up, name="signup"),
    path("redeem/", views.redeem, name="redeem"),
    path("notices/new/", views.post_notice, name="post_notice"),
    path("courses/<int:course_id>/", views.course_page, name="course"),
    path("courses/<int:course_id>/enrol/", views.enrol, name="enrol"),
    path("courses/<int:course_id>/remarks/", views.add_remark, name="add_remark"),
    path("courses/<int:course_id>/homework/", views.hand_in, name="hand_in"),
    path("courses/<int:pk>/edit/", views.EditCourse.as_view(), name="edit_course"),
    path("homework/<int:homework_id>/", views.homework, name="homework"),
]
