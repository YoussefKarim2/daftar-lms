import base64

import pyotp
import qrcode
import qrcode.image.svg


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
