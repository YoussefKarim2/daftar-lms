# Refresh tokens (stored hashed, grouped in families) and revoked access-token ids.

from django.conf import settings
from django.db import models


class RefreshToken(models.Model):
    # Only a SHA-256 hash is stored, so a copy of the database gives no usable tokens.
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="refresh_tokens")
    family = models.UUIDField(db_index=True)
    token_hash = models.CharField(max_length=64, unique=True)
    device = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    revoked = models.BooleanField(default=False)


class RevokedAccessToken(models.Model):
    # The jti deny-list: an access token listed here is refused even before it expires.
    jti = models.CharField(max_length=36, unique=True)
    expires_at = models.DateTimeField()
