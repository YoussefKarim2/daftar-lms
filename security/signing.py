# Digitally signed transcripts (SRS M04-02, P3). The university's Ed25519 key signs the
# exact bytes of a transcript. Anyone holding the public key can check it, and changing a
# single grade, name or date breaks the signature (digital signatures, Lecture 8).

import base64
import json
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


@lru_cache(maxsize=1)
def private_key():
    # Same rule as the API token key: made on first use on a laptop, but a live server
    # must be given one (deploy/setup.sh and deploy/railway_start.sh create it).
    path = Path(settings.TRANSCRIPT_KEY_FILE)
    if not path.exists():
        if not settings.JWT_MAKE_DEV_KEY:
            raise ImproperlyConfigured(f"Transcript signing key not found at {path}.")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        path.chmod(0o600)
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def public_key_pem():
    return private_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def canonical(payload):
    # One fixed byte layout (sorted keys, no spaces), so the signer and every checker
    # hash exactly the same bytes.
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign(text):
    return base64.urlsafe_b64encode(private_key().sign(text.encode())).decode()


def verify(text, signature, public_pem=None):
    key = serialization.load_pem_public_key(public_pem.encode()) if public_pem else private_key().public_key()
    if not isinstance(key, Ed25519PublicKey):
        return False
    try:
        key.verify(base64.urlsafe_b64decode(signature.encode()), text.encode())
    except (InvalidSignature, ValueError):
        return False
    return True
