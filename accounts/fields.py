# Database field that stores its value encrypted (national ID, SRS M07-02).

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import models


# AES with a 256-bit key (Lecture 7, symmetric block ciphers). GCM mode also adds an
# authentication tag, so a changed ciphertext fails to decrypt instead of giving junk.
# The key comes from the DJANGO_FIELD_KEY environment variable, never the database.


def _cipher():
    return AESGCM(base64.urlsafe_b64decode(settings.FIELD_ENCRYPTION_KEY))


def encrypt(text):
    nonce = os.urandom(12)  # fresh every time, so the same ID never encrypts the same way twice
    sealed = _cipher().encrypt(nonce, text.encode(), None)
    return base64.urlsafe_b64encode(nonce + sealed).decode()


def decrypt(token):
    raw = base64.urlsafe_b64decode(token)
    return _cipher().decrypt(raw[:12], raw[12:], None).decode()


class EncryptedTextField(models.TextField):
    # The column holds ciphertext. Code that uses the field still sees plain text.

    def from_db_value(self, value, expression, connection):
        return decrypt(value) if value else value

    def get_prep_value(self, value):
        return encrypt(value) if value else value
