import hmac

from django.conf import settings
from rest_framework.permissions import SAFE_METHODS, BasePermission


def in_group(user, name: str) -> bool:
    return bool(user and user.is_authenticated and user.groups.filter(name=name).exists())


class IsLibrarian(BasePermission):
    def has_permission(self, request, view):
        return in_group(request.user, "librarians")


class LibrarianOrReadOnly(BasePermission):
    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return in_group(request.user, "librarians")


class OwnsLoan(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.borrower_id == request.user.id or in_group(request.user, "librarians")


class HasKioskKey(BasePermission):
    def has_permission(self, request, view):
        sent = request.headers.get("X-Kiosk-Key", "")
        return hmac.compare_digest(sent, settings.KIOSK_KEY)


class IsBranchManager(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.managers.filter(pk=request.user.pk).exists()
