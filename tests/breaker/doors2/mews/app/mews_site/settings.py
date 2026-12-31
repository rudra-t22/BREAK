import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "FAKE-not-a-key")
DEBUG = False
ALLOWED_HOSTS = ["mews.example.com"]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
    "falconry",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
]

ROOT_URLCONF = "mews_site.urls"
DATABASES = {
    "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "mews.sqlite3"}
}

MEWS_SHOWCASE = os.environ.get("MEWS_SHOWCASE", "1") == "1"
MEWS_SHOWCASE_USERNAME = "showcase"
MEWS_GATEWAY_KEY = os.environ.get("MEWS_GATEWAY_KEY", "FAKE-not-a-key")

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["falconry.api.jesses.JessAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
