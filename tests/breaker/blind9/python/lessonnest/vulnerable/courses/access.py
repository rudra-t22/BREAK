from django.contrib.auth.decorators import login_required, user_passes_test


def _teaches(user):
    profile = getattr(user, "profile", None)
    return user.is_authenticated and profile is not None and profile.role == "tutor"


tutor_required = user_passes_test(_teaches)


class CourseOwnerMixin:
    def get_queryset(self):
        return super().get_queryset().filter(tutor=self.request.user)
