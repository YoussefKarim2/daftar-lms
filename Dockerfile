# Container for Railway (or any Docker host). The full campus server set-up with nginx,
# ClamAV and the host firewall is deploy/setup.sh; this is the smaller hosted version.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    DJANGO_DEBUG=0 DJANGO_BEHIND_PROXY=1 DJANGO_DATA_DIR=/data DJANGO_PWNED_CHECK=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
# Build step runs with DEBUG on only so settings load without the secrets.
RUN DJANGO_DEBUG=1 DJANGO_DATA_DIR=/tmp/build python manage.py collectstatic --noinput -v0 \
    && useradd --system --no-create-home app \
    && mkdir -p /data && chown app /data

CMD ["sh", "deploy/railway_start.sh"]
