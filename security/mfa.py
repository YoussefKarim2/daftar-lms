# Two-step login: TOTP codes from an authenticator app and one-time recovery codes (SRS M01-06).

import base64
import secrets

import pyotp
import qrcode
import qrcode.image.svg
from django.shortcuts import redirect
from django.contrib.auth.hashers import check_password, make_password
from django.utils import timezone


def new_secret():
    return pyotp.random_base32()


def provisioning_uri(user):
    return pyotp.totp.TOTP(user.mfa_secret).provisioning_uri(
        name=user.username, issuer_name="Daftar LMS"
    )


def qr_data_uri(user):
    image = qrcode.make(provisioning_uri(user), image_factory=qrcode.image.svg.SvgPathImage)
    return "data:image/svg+xml;base64," + base64.b64encode(image.to_string()).decode()


# One-time codes from an authenticator app. pyotp does the RFC 6238 maths:
# HMAC-SHA1 of the shared secret and the current 30-second window (HMAC, Lecture 8).


def verify(user, code):
    if not user.mfa_secret:
        return False
    return pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1)  # allow one step of clock drift


def new_recovery_codes(user, count=8):
    # Old codes are replaced. The plain codes are shown once and never stored.
    from accounts.models import RecoveryCode

    user.recovery_codes.all().delete()
    codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(count)]
    RecoveryCode.objects.bulk_create(RecoveryCode(user=user, code_hash=make_password(c)) for c in codes)
    return codes


def use_recovery_code(user, code):
    code = code.strip().lower()
    for stored in user.recovery_codes.filter(used_at__isnull=True):
        if check_password(code, stored.code_hash):
            stored.used_at = timezone.now()
            stored.save(update_fields=["used_at"])
            return True
    return False


SETUP_PATHS = ("/accounts/mfa/setup/", "/accounts/logout/")
CHALLENGE_PATHS = ("/accounts/mfa/challenge/", "/accounts/logout/")


class MfaGateMiddleware:
    # A password alone never gets you in. Until the 6-digit code is set up
    # and passed, every page sends you back to the MFA step (Lecture 4, Lab 10.2).
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = request.user
        if user.is_authenticated and not request.path.startswith("/static/"):
            if not user.mfa_enabled and request.path not in SETUP_PATHS:
                return redirect("mfa_setup")
            if user.mfa_enabled and not request.session.get("mfa_passed") and request.path not in CHALLENGE_PATHS:
                return redirect("mfa_challenge")
        return self.get_response(request)
