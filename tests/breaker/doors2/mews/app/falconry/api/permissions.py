import hmac

from django.conf import settings
from rest_framework.permissions import SAFE_METHODS, BasePermission


def grade_of(user) -> str:
    profile = getattr(user, "club", None)
    return profile.grade if profile else ""


class IsFalconer(BasePermission):
    message = "Only general or master falconers may do that."

    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated) and grade_of(request.user) in (
            "general",
            "master",
        )


class IsClubOfficer(BasePermission):
    def has_permission(self, request, view):
        profile = getattr(request.user, "club", None)
        return bool(profile and profile.officer)


class KeeperWritesOthersRead(BasePermission):
    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return True
        return obj.keeper_id == request.user.pk


class HasGatewayKey(BasePermission):
    def has_permission(self, request, view):
        given = request.headers.get("X-Gateway-Key", "")
        return hmac.compare_digest(given.encode(), settings.MEWS_GATEWAY_KEY.encode())
