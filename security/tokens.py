# Creates and checks API tokens: RS256 access tokens (10 minutes) and rotating
# refresh tokens (SRS M06-03, M06-04).

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from api.models import RefreshToken, RevokedAccessToken

# Access tokens: RS256 (RSA signature, Lecture 8), 10 minutes, checked for iss, aud,
# exp, nbf and jti (SRS M06-03). The private key signs; anything holding only the
# public key can check a token but never make one.
ACCESS_MINUTES = 10
REFRESH_HOURS = 8
ISSUER = "daftar"
AUDIENCE = "daftar-api"


@lru_cache(maxsize=1)
def private_key():
    path = Path(settings.JWT_PRIVATE_KEY_FILE)
    if not path.exists():
        if not settings.JWT_MAKE_DEV_KEY:
            raise ImproperlyConfigured(f"JWT signing key not found at {path}.")
        path.parent.mkdir(parents=True, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        path.chmod(0o600)
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def public_key():
    return private_key().public_key()


def issue_access(user):
    now = datetime.now(timezone.utc)
    claims = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": str(user.id), "role": user.role,
        "iat": now, "nbf": now, "exp": now + timedelta(minutes=ACCESS_MINUTES), "jti": str(uuid.uuid4()),
        # Changes when the password changes, so a reset ends every token at once (SRS M06-06).
        # Same idea Django uses to end other sessions after a password change.
        "pwd": user.get_session_auth_hash()[:16],
    }
    return jwt.encode(claims, private_key(), algorithm="RS256")


def read_access(token):
    # algorithms is fixed to RS256, so "alg": "none" and HS256 tokens signed with
    # the public key (algorithm confusion) are rejected by PyJWT itself.
    claims = jwt.decode(
        token, public_key(), algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER,
        options={"require": ["iss", "aud", "sub", "exp", "nbf", "iat", "jti"]},
    )
    if RevokedAccessToken.objects.filter(jti=claims["jti"]).exists():
        raise jwt.InvalidTokenError("token revoked")
    return claims


def revoke_access(claims):
    expires = datetime.fromtimestamp(claims["exp"], timezone.utc)
    RevokedAccessToken.objects.get_or_create(jti=claims["jti"], defaults={"expires_at": expires})


def hash_token(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def issue_refresh(user, device, family=None):
    raw = secrets.token_urlsafe(32)
    RefreshToken.objects.create(
        user=user, family=family or uuid.uuid4(), token_hash=hash_token(raw), device=device,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=REFRESH_HOURS),
    )
    return raw


def revoke_family(family):
    RefreshToken.objects.filter(family=family).update(revoked=True)
