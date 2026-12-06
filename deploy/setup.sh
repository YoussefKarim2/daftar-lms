#!/usr/bin/env bash
# Production server configuration for Daftar on Ubuntu: nginx, TLS, host firewall,
# gunicorn, ClamAV and encrypted backups (the settings in the report's Appendix B).
# Run it from inside the daftar folder:
#     bash deploy/setup.sh lms.example.ac.uk your@email.com
# The email is only used by Let's Encrypt for certificate expiry notices.
# Safe to run again after you upload a newer copy of the code.
set -euo pipefail

HOST="${1:?Usage: bash deploy/setup.sh <site name> <email>}"
EMAIL="${2:?Usage: bash deploy/setup.sh <site name> <email>}"
APP=/opt/daftar
SRC="$(cd "$(dirname "$0")/.." && pwd)"

echo "Site name: $HOST"

echo "1/7 Installing packages"
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv nginx certbot python3-certbot-nginx iptables-persistent rsync clamav-daemon clamav-freshclam gnupg sqlite3

echo "2/7 Copying the code to $APP"
id daftar >/dev/null 2>&1 || sudo useradd --system --home "$APP" --shell /usr/sbin/nologin daftar
sudo mkdir -p "$APP"
sudo rsync -a --delete --exclude .venv --exclude .env --exclude db.sqlite3 --exclude media --exclude staticfiles \
    --exclude '*.whl' --exclude __pycache__ --exclude keys --exclude logs --exclude quarantine --exclude backups "$SRC/" "$APP/"

echo "3/7 Python packages"
[ -d "$APP/.venv" ] || sudo python3 -m venv "$APP/.venv"
sudo "$APP/.venv/bin/pip" install --quiet --upgrade pip
sudo "$APP/.venv/bin/pip" install --quiet -r "$APP/requirements.txt"

echo "4/7 Secrets (made once, kept on later runs)"
if [ ! -f "$APP/.env" ]; then
    SECRET="$(python3 -c 'import secrets;print(secrets.token_urlsafe(50))')"
    FIELDKEY="$(python3 -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
    DEMOPW="Daftar-$(python3 -c 'import secrets;print(secrets.token_hex(4))')!Aa"
    sudo tee "$APP/.env" >/dev/null <<ENV
DJANGO_SECRET_KEY=$SECRET
DJANGO_FIELD_KEY=$FIELDKEY
DJANGO_DEBUG=0
DJANGO_HTTPS=1
DJANGO_BEHIND_PROXY=1
DJANGO_ALLOWED_HOSTS=$HOST
DJANGO_JWT_KEY_FILE=$APP/keys/jwt_private.pem
DJANGO_PWNED_CHECK=1
DJANGO_CLAMAV_SOCKET=/var/run/clamav/clamd.ctl
DEMO_PASSWORD=$DEMOPW
ENV
fi
# RSA key that signs API tokens, readable only by the app user.
sudo mkdir -p "$APP/keys"
[ -f "$APP/keys/jwt_private.pem" ] || sudo openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$APP/keys/jwt_private.pem"
# Ed25519 key that signs transcripts. Keep a copy offline: old transcripts can only be
# checked against the key that signed them.
[ -f "$APP/keys/transcript_ed25519.pem" ] || sudo openssl genpkey -algorithm ED25519 -out "$APP/keys/transcript_ed25519.pem"
sudo chown -R daftar:www-data "$APP"
sudo chmod 600 "$APP/.env" "$APP/keys/jwt_private.pem" "$APP/keys/transcript_ed25519.pem"
run() { sudo -u daftar bash -c "set -a; . $APP/.env; set +a; cd $APP; .venv/bin/python manage.py $*"; }
run migrate --noinput
run collectstatic --noinput
run 'seed_demo --password "$DEMO_PASSWORD"'

# Virus scanner for uploads: fetch signatures, then start the daemon.
sudo systemctl enable --now clamav-freshclam
sudo systemctl enable --now clamav-daemon || echo "clamd did not start yet; it starts once freshclam has the signatures"

# Daily encrypted backup at 02:17, with its own passphrase outside the app folder.
sudo mkdir -p /etc/daftar
[ -f /etc/daftar/backup.pass ] || sudo sh -c 'head -c 32 /dev/urandom | base64 > /etc/daftar/backup.pass'
sudo chmod 600 /etc/daftar/backup.pass
echo "17 2 * * * root APP=$APP $APP/deploy/backup.sh >> /var/log/daftar-backup.log 2>&1" | sudo tee /etc/cron.d/daftar-backup >/dev/null
sudo APP="$APP" "$APP/deploy/backup.sh"
echo "Copy /etc/daftar/backup.pass somewhere safe off this server; without it the backups cannot be opened."

echo "5/7 App server (gunicorn) as a service"
WORKERS=$(( $(nproc) * 2 + 1 ))  # gunicorn's rule of thumb; 9 on a 4-core server
sudo tee /etc/systemd/system/daftar.service >/dev/null <<UNIT
[Unit]
Description=Daftar LMS
After=network.target

[Service]
User=daftar
Group=www-data
WorkingDirectory=$APP
EnvironmentFile=$APP/.env
RuntimeDirectory=daftar
ExecStart=$APP/.venv/bin/gunicorn --workers $WORKERS --umask 007 --bind unix:/run/daftar/daftar.sock config.wsgi:application
Restart=always

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now daftar
sudo systemctl restart daftar

echo "6/7 Web server (nginx) and the server firewall"
sudo tee /etc/nginx/sites-available/daftar >/dev/null <<NGINX
# One shared counter per client IP for the sign-in URLs. Django's own limiter keeps
# a counter in each gunicorn worker, so with 4 workers it would allow 4 x 30 a minute.
limit_req_zone \$binary_remote_addr zone=signin:10m rate=30r/m;

server {
    listen 80;
    server_name $HOST;
    server_tokens off;
    client_max_body_size 11M;

    # nginx serves these files itself, so Django's headers are not on them (found by OWASP ZAP).
    location /static/ {
        alias $APP/staticfiles/;
        add_header X-Content-Type-Options nosniff always;
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header Content-Security-Policy "default-src 'none'; style-src 'self'; frame-ancestors 'none'; form-action 'none'" always;
    }
    # No /media/ location on purpose: uploads are only served through Django's checked download views.

    location ~ ^/(accounts/login|accounts/mfa/challenge|accounts/register/verify|api/auth)/ {
        limit_req zone=signin burst=5 nodelay;
        limit_req_status 429;
        error_page 429 /static/too-many.html;  # nginx's own error page would have no security headers
        proxy_pass http://unix:/run/daftar/daftar.sock;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location / {
        proxy_pass http://unix:/run/daftar/daftar.sock;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
NGINX
sudo ln -sf /etc/nginx/sites-available/daftar /etc/nginx/sites-enabled/daftar
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t
sudo systemctl reload nginx
# Default-deny host firewall: allow only web traffic (ports 80 and 443) in addition to SSH.
if ! sudo iptables -C INPUT -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null; then
    sudo iptables -I INPUT 1 -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j ACCEPT
fi
sudo netfilter-persistent save

echo "7/7 HTTPS certificate from Let's Encrypt"
if sudo certbot --nginx -d "$HOST" -m "$EMAIL" --agree-tos --non-interactive --redirect; then
    URL="https://$HOST"
else
    echo "Could not get a certificate yet (is port 80 reachable from the internet?). Running on plain HTTP for now."
    sudo sed -i 's/^DJANGO_HTTPS=1/DJANGO_HTTPS=0/' "$APP/.env"
    sudo systemctl restart daftar
    URL="http://$HOST"
fi

PW="$(sudo grep ^DEMO_PASSWORD= "$APP/.env" | cut -d= -f2-)"
echo
echo "Daftar is live at: $URL"
echo "Demo accounts (lisa, skinner, admin1, ...) all use the password: $PW"
echo "Keep that password to yourself; it is not the one in the README."
