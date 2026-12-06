# Checks a downloaded signed transcript without trusting the Daftar website:
#     python tools/verify_transcript.py transcript-<id>.json public-key.pem
# Only the public key is needed, so the university never has to hand out its private key.

import base64
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def check(signed, public_pem):
    key = serialization.load_pem_public_key(public_pem.encode())
    if not isinstance(key, Ed25519PublicKey):
        return False
    try:
        key.verify(base64.urlsafe_b64decode(signed["signature"].encode()), signed["payload"].encode())
    except (InvalidSignature, ValueError, KeyError):
        return False
    return True


if __name__ == "__main__":
    signed = json.load(open(sys.argv[1]))
    ok = check(signed, open(sys.argv[2]).read())
    print("VALID: signed by Simpsons University" if ok else "NOT VALID: the file was changed or not signed by this key")
    if ok:
        data = json.loads(signed["payload"])
        print(data["student"], data["university_id"], "issued", data["issued_at"])
        for g in data["grades"]:
            print(f"  {g['course']}  {g['score']}  {g['title']}")
    sys.exit(0 if ok else 1)
