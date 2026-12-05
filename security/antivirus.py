# Virus scanning of uploads through the ClamAV daemon (SRS M02-04).

import logging
import socket
import struct
import uuid

from django.conf import settings

log = logging.getLogger("daftar.audit")


class ScannerUnavailable(Exception):
    pass


def scan(upload):
    # Streams the file to the ClamAV daemon (clamd INSTREAM command, SRS M02-04).
    # Returns the signature name if a virus is found, or None if the file is clean.
    path = settings.CLAMAV_SOCKET
    if not path:
        return None  # scanner switched off on development machines
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(30)
            conn.connect(path)
            conn.sendall(b"zINSTREAM\0")
            for chunk in upload.chunks(64 * 1024):
                conn.sendall(struct.pack("!L", len(chunk)) + chunk)
            conn.sendall(struct.pack("!L", 0))
            reply = conn.recv(4096).rstrip(b"\0").decode()
    except OSError as exc:
        raise ScannerUnavailable(str(exc))
    finally:
        upload.seek(0)
    if reply.endswith("FOUND"):
        return reply.split(":", 1)[1].rsplit(" ", 1)[0].strip()
    return None


def quarantine(upload, signature):
    # Kept outside the web root under a random name so it can be inspected, never served.
    settings.QUARANTINE_DIR.mkdir(exist_ok=True)
    target = settings.QUARANTINE_DIR / f"{uuid.uuid4().hex}.quarantined"
    with open(target, "wb") as out:
        for chunk in upload.chunks():
            out.write(chunk)
    upload.seek(0)
    log.warning('{"action": "malware_quarantined", "signature": "%s", "file": "%s"}', signature, target.name)
    return target
