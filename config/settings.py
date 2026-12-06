# Django settings for Daftar. Each security setting has a comment saying what it protects.

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent

# Secrets come from the environment so they never sit in the git repo.
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "dev-only-key-change-in-production")

DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"
FIELD_ENCRYPTION_KEY = os.environ.get("DJANGO_FIELD_KEY", "r90jqBmHSyTr2OSyd_Shkl53OemqGjpQBbIb2oZztjg=")

# The two fallback keys above are for running on a laptop only. Found in code review:
# without this check a live server missing its keys would quietly use them.
if not DEBUG and not ("DJANGO_SECRET_KEY" in os.environ and "DJANGO_FIELD_KEY" in os.environ):
    raise ImproperlyConfigured("Set DJANGO_SECRET_KEY and DJANGO_FIELD_KEY before running with DJANGO_DEBUG=0.")

ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
# Set on the live server, where nginx (or Railway) forwards requests to Django.
BEHIND_PROXY = os.environ.get("DJANGO_BEHIND_PROXY", "0") == "1"
# Where the database, logs, uploads and keys are kept. On Railway this is the mounted
# volume (/data), so nothing is lost when the app is redeployed.
DATA_DIR = Path(os.environ.get("DJANGO_DATA_DIR", BASE_DIR))
HTTPS = os.environ.get("DJANGO_HTTPS", "1") == "1"

# RSA key that signs API access tokens. On a laptop one is made on first use;
# the live server must be given one (deploy/setup.sh creates it).
JWT_PRIVATE_KEY_FILE = os.environ.get("DJANGO_JWT_KEY_FILE", str(DATA_DIR / "keys" / "jwt_private.pem"))
JWT_MAKE_DEV_KEY = DEBUG
# Ed25519 key that signs transcripts (security/signing.py). Same handling as the JWT key.
TRANSCRIPT_KEY_FILE = os.environ.get("DJANGO_TRANSCRIPT_KEY_FILE", str(DATA_DIR / "keys" / "transcript_ed25519.pem"))
REFRESH_COOKIE_NAME = "refresh_token"
PWNED_CHECK = os.environ.get("DJANGO_PWNED_CHECK", "0") == "1"  # breached-password check, needs internet
CLAMAV_SOCKET = os.environ.get("DJANGO_CLAMAV_SOCKET", "")  # e.g. /var/run/clamav/clamd.ctl
QUARANTINE_DIR = DATA_DIR / "quarantine"
BACKUP_STATUS_FILE = DATA_DIR / "logs" / "backup_status"  # written by deploy/backup.sh

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "api",
    "lms",
]

# Order matters: the session and user must exist before the session guard and MFA gate,
# and the WAF and rate limit run before any page code.
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "security.headers.SecurityHeadersMiddleware",
    # Serves CSS where there is no nginx (Railway). Placed after the header middleware
    # so static files still get CSP, HSTS and nosniff.
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "security.firewall.WafMiddleware",
    "security.rate_limit.RateLimitMiddleware",
    "security.sessions.SessionGuardMiddleware",
    "security.audit.DeniedRequestLogMiddleware",
    "security.mfa.MfaGateMiddleware",
]

# Turn off only to test the layers behind the WAF on their own.
WAF_ENABLED = True

ROOT_URLCONF = "config.urls"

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
                "lms.context_processors.unread_notifications",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": DATA_DIR / "db.sqlite3",
    }
}

# Passwords are stored as salted Argon2 hashes, never as plain text (hashing, Lecture 7).
PASSWORD_HASHERS = [
    "security.passwords.Argon2idHasher",
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

# Password rules: 12+ characters, mixed character types, not like the username,
# not common, not all digits and not found in a known breach.
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "security.passwords.ComplexityValidator"},
    {"NAME": "security.passwords.BreachedPasswordValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]

LANGUAGE_CODE = "en-us"

TIME_ZONE = "Africa/Cairo"

USE_I18N = True

USE_TZ = True

STATIC_URL = "static/"

STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"  # collectstatic copies files here for nginx or WhiteNoise

# Audit events also go to logs/audit.jsonl, one JSON object per line.
(DATA_DIR / "logs").mkdir(parents=True, exist_ok=True)
AUDIT_JSONL = DATA_DIR / "logs" / "audit.jsonl"
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"raw": {"format": "%(message)s"}},
    "handlers": {"audit_file": {"class": "logging.FileHandler", "filename": AUDIT_JSONL, "formatter": "raw"}},
    "loggers": {"daftar.audit": {"handlers": ["audit_file"], "level": "INFO", "propagate": False}},
}
# Uploads live here, but no URL serves this folder: files only leave through views
# that check who is asking.
MEDIA_URL = "media/"
MEDIA_ROOT = DATA_DIR / "media"

AUTH_USER_MODEL = "accounts.User"
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Cookies and headers. Session cookies are signed with HMAC using SECRET_KEY,
# HttpOnly stops JavaScript reading them and SameSite helps against CSRF.
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = True
# Strict: the browser never sends these cookies on a request that starts on another site.
SESSION_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SAMESITE = "Strict"
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
# 15 minutes idle, renewed on every request (sliding), and never more than 8 hours in total.
SESSION_COOKIE_AGE = 15 * 60
SESSION_SAVE_EVERY_REQUEST = True
SESSION_ABSOLUTE_SECONDS = 8 * 60 * 60
# same-origin: other sites never see our addresses (which can hold course and grade ids).
# Not "no-referrer": under that policy Chrome sends "Origin: null" with every form, and
# Django's CSRF check then refuses all sign-ins (found when testing in a real browser).
SECURE_REFERRER_POLICY = "same-origin"
DATA_UPLOAD_MAX_MEMORY_SIZE = 10 * 1024 * 1024  # 10 MB request limit, same as the upload limit

# Live server only. HTTPS everywhere and HSTS (TLS, Lectures 7 and 8). DJANGO_HTTPS=0
# is only for a server that has no certificate yet.
if BEHIND_PROXY:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
if not DEBUG and HTTPS:
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    # __Host- cookies must be Secure, have Path=/ and no Domain, so a subdomain cannot
    # set or overwrite them (cookie tossing). Browsers refuse them over plain HTTP.
    SESSION_COOKIE_NAME = "__Host-sessionid"
    REFRESH_COOKIE_NAME = "__Host-refresh_token"
    CSRF_COOKIE_NAME = "__Host-csrftoken"
    SECURE_SSL_REDIRECT = True
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True
if not DEBUG:
    scheme = "https://" if HTTPS else "http://"
    CSRF_TRUSTED_ORIGINS = [scheme + h for h in ALLOWED_HOSTS if h not in ("127.0.0.1", "localhost")]

# Content Security Policy: the browser only runs scripts and styles from this site,
# so an injected <script> does nothing even if it gets past the other checks.
CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'self'"  # form-action does not fall back to default-src (found by OWASP ZAP)
)
