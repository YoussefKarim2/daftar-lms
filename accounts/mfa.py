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


def verify(user, code):
    if not user.mfa_secret:
        return False
    return pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1)
