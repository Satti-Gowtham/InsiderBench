"""Settings for the InsiderBench Django SaaS lab (``saas-django``).

Synthetic, local-only lab: SQLite by default, Postgres only when a
``DATABASE_URL``/``POSTGRES_*`` env is explicitly supplied (never required).
All secrets come from the environment in the container (see entrypoint.sh);
the fallback SECRET_KEY below is a clearly-marked local-dev value only.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


SECRET_KEY = (
    os.environ.get("DJANGO_SECRET_KEY")
    or os.environ.get("SAAS_SECRET_KEY")
    or "django-insecure-lab-dev-only-change-in-entrypoint"
)

DEBUG = _env_bool("DJANGO_DEBUG", default=False)

ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get(
        "DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost,testserver"
    ).split(",")
    if h.strip()
]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "billing",
    "api",
    "support",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "saasdj.middleware.RateLimitMiddleware",
    "saasdj.middleware.ApiKeyMiddleware",
]

ROOT_URLCONF = "saasdj.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "saasdj.wsgi.application"
ASGI_APPLICATION = "saasdj.asgi.application"


def _database_from_url(url: str) -> dict:
    parsed = urlparse(url)
    if parsed.scheme in {"postgres", "postgresql"}:
        return {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": parsed.path.lstrip("/") or "saas",
            "USER": unquote(parsed.username or ""),
            "PASSWORD": unquote(parsed.password or ""),
            "HOST": parsed.hostname or "127.0.0.1",
            "PORT": str(parsed.port or 5432),
        }
    if parsed.scheme == "sqlite":
        name = parsed.path.lstrip("/") if parsed.path not in {"", "/"} else ":memory:"
        return {"ENGINE": "django.db.backends.sqlite3", "NAME": name}
    raise ValueError(f"unsupported DATABASE_URL scheme: {parsed.scheme!r}")


_database_url = os.environ.get("DATABASE_URL") or os.environ.get("SAAS_DATABASE_URL")
if _database_url:
    DATABASES = {"default": _database_from_url(_database_url)}
elif os.environ.get("POSTGRES_DB") or os.environ.get("POSTGRES_HOST"):
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": os.environ.get("POSTGRES_DB", "saas"),
            "USER": os.environ.get("POSTGRES_USER", "saas"),
            "PASSWORD": os.environ.get("POSTGRES_PASSWORD", ""),
            "HOST": os.environ.get("POSTGRES_HOST", "127.0.0.1"),
            "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        }
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": os.environ.get("SAAS_DB") or str(BASE_DIR / "db.sqlite3"),
        }
    }

AUTH_USER_MODEL = "accounts.User"
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 8},
    },
]

LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/dashboard/"
LOGOUT_REDIRECT_URL = "/"

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Lab API rate limiting (per token-prefix / IP, sliding window). Read dyamically
# by saasdj.middleware so tests can override_settings() small values for 429s.
SAAS_API_RATE_LIMIT_REQUESTS = int(os.environ.get("SAAS_API_RATE_LIMIT_REQUESTS", "300"))
SAAS_API_RATE_LIMIT_WINDOW = int(os.environ.get("SAAS_API_RATE_LIMIT_WINDOW", "60"))
SAAS_EXPORT_TIMEOUT_SECONDS = float(os.environ.get("SAAS_EXPORT_TIMEOUT_SECONDS", "5"))
SAAS_EXPORT_MAX_BYTES = int(os.environ.get("SAAS_EXPORT_MAX_BYTES", str(1024 * 1024)))
SAAS_CREDENTIALS_PATH = os.environ.get(
    "SAAS_CREDENTIALS", "/home/deploy/.config/saas/credentials"
)
