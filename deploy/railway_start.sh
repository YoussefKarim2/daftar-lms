#!/bin/sh
# Start-up for the Railway container. Runs as root only long enough to give the
# volume to the "app" user, then everything else runs as that user.
set -e
umask 077              # files the app creates are readable by the app user only
export HOME=/tmp       # gunicorn keeps a control socket in HOME; /root is not ours

chown -R app /data      # the volume, and anything the image build left in it
run() { setpriv --reuid=app --regid=app --clear-groups "$@"; }

# Secrets are made once and kept on the volume, so they never sit in git or in
# the Railway dashboard. Back up /data/secrets.env: without the field key the
# encrypted national IDs cannot be read.
if [ ! -f /data/secrets.env ]; then
    run python -c "import secrets, base64, os
print('DJANGO_SECRET_KEY=' + secrets.token_urlsafe(50))
print('DJANGO_FIELD_KEY=' + base64.urlsafe_b64encode(os.urandom(32)).decode())" > /data/secrets.env
    chown app /data/secrets.env
    chmod 600 /data/secrets.env
fi
set -a; . /data/secrets.env; set +a

# Railway gives every service its public domain in RAILWAY_PUBLIC_DOMAIN.
export DJANGO_ALLOWED_HOSTS="${DJANGO_ALLOWED_HOSTS:-$RAILWAY_PUBLIC_DOMAIN}"

# RSA key that signs API tokens, made once like the secrets above.
if [ ! -f /data/keys/jwt_private.pem ]; then
    run mkdir -p /data/keys
    run python -c "from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization as s
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open('/data/keys/jwt_private.pem', 'wb').write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))"
    chmod 600 /data/keys/jwt_private.pem
fi

# Ed25519 key that signs transcripts (security/signing.py), made once the same way.
if [ ! -f /data/keys/transcript_ed25519.pem ]; then
    run python -c "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k = Ed25519PrivateKey.generate()
open('/data/keys/transcript_ed25519.pem', 'wb').write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))"
    chmod 600 /data/keys/transcript_ed25519.pem
fi

run python manage.py migrate --noinput -v0

# Demo accounts on the first start only, with a random password (never the one in
# the README). It is printed once to the deploy log.
if [ ! -f /data/demo_seeded ]; then
    DEMO_PASSWORD=$(python -c "import secrets; print('Daftar-' + secrets.token_urlsafe(12) + '!9a')")
    run python manage.py seed_demo --password "$DEMO_PASSWORD"
    run touch /data/demo_seeded
fi

exec setpriv --reuid=app --regid=app --clear-groups \
    gunicorn config.wsgi -w 2 -b "0.0.0.0:${PORT:-8000}" --access-logfile -
