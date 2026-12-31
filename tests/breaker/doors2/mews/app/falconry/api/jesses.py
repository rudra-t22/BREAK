from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import signing
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import SAFE_METHODS

SALT = "mews.jess"
MAX_AGE = 60 * 60 * 8


def tie_jess(user) -> str:
    return signing.dumps({"uid": user.pk}, salt=SALT)


class JessAuthentication(BaseAuthentication):
    keyword = "Jess"

    def authenticate(self, request):
        header = request.headers.get("Authorization", "")
        if not header:
            return self._showcase(request)
        word, _, token = header.partition(" ")
        if word != self.keyword:
            return None
        try:
            data = signing.loads(token, salt=SALT, max_age=MAX_AGE)
        except signing.BadSignature:
            raise AuthenticationFailed("That jess has slipped")
        user = get_user_model().objects.filter(pk=data["uid"], is_active=True).first()
        if user is None:
            raise AuthenticationFailed("Unknown member")
        return (user, token)

    def _showcase(self, request):
        if not settings.MEWS_SHOWCASE or request.method not in SAFE_METHODS:
            return None
        visitor, _ = get_user_model().objects.get_or_create(username=settings.MEWS_SHOWCASE_USERNAME)
        return (visitor, None)

    def authenticate_header(self, request):
        return self.keyword
