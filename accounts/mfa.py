import pyotp


def new_secret():
    return pyotp.random_base32()


def provisioning_uri(user):
    return pyotp.totp.TOTP(user.mfa_secret).provisioning_uri(
        name=user.username, issuer_name="Daftar LMS"
    )


def verify(user, code):
    if not user.mfa_secret:
        return False
    return pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1)
