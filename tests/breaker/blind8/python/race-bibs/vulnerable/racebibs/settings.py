import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.environ["SECRET_KEY"]
DEBUG = False
ALLOWED_HOSTS = [os.environ.get("HOST", "localhost")]
SITE_URL = os.environ.get("SITE_URL", "http://localhost:8000")
STRIPE_KEY = os.environ["STRIPE_KEY"]
STRIPE_HOOK_SECRET = os.environ["STRIPE_HOOK_SECRET"]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
    "runners",
]
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
TEMPLATES = [{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True, "OPTIONS": {
    "context_processors": ["django.template.context_processors.request", "django.contrib.auth.context_processors.auth"],
}}]
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "NAME": "racebibs",
        "USER": os.environ["DB_USER"],
        "PASSWORD": os.environ["DB_PASSWORD"],
        "HOST": os.environ.get("DB_HOST", "127.0.0.1"),
    }
}
ROOT_URLCONF = "racebibs.urls"
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
# Not under STATIC_URL and not linked anywhere: only the medical team opens these on the server
MEDIA_ROOT = BASE_DIR / "private"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
