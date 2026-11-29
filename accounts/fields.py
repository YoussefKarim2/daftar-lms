import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import models


def _cipher():
    return AESGCM(base64.urlsafe_b64decode(settings.FIELD_ENCRYPTION_KEY))


def encrypt(text):
    nonce = os.urandom(12)
    sealed = _cipher().encrypt(nonce, text.encode(), None)
    return base64.urlsafe_b64encode(nonce + sealed).decode()


def decrypt(token):
    raw = base64.urlsafe_b64decode(token)
    return _cipher().decrypt(raw[:12], raw[12:], None).decode()


class EncryptedTextField(models.TextField):
    """Stores the value AES-256-GCM encrypted; the app reads and writes plain text."""

    def from_db_value(self, value, expression, connection):
        return decrypt(value) if value else value

    def get_prep_value(self, value):
        return encrypt(value) if value else value
