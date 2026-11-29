import pyotp
import qrcode
import qrcode.image.svg


def new_secret():
    return pyotp.random_base32()


def provisioning_uri(user):
    return pyotp.totp.TOTP(user.mfa_secret).provisioning_uri(
        name=user.username, issuer_name="Daftar LMS"
    )


def qr_svg(user):
    image = qrcode.make(provisioning_uri(user), image_factory=qrcode.image.svg.SvgPathImage)
    return image.to_string(encoding="unicode")


def verify(user, code):
    if not user.mfa_secret:
        return False
    return pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1)
