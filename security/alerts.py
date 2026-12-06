# Automatic security alerts (SRS M10-03, P3). record() hands every audit event to check().
# When a rule matches, every admin gets a notification, the security dashboard lists the
# alert and the SIEM line is tagged "alert", so Wazuh or ELK can page someone too.

import ipaddress
import json
import logging
from datetime import timedelta

from django.utils import timezone

from accounts.models import User
from lms.models import AuditEvent
from lms.notify import notify

log = logging.getLogger("daftar.audit")
QUIET = timedelta(minutes=30)  # one alert per rule and subject per half hour, not one per event


def network(ip, prefix):
    try:
        return ipaddress.ip_network(f"{ip}/{prefix if ':' not in ip else 48}", strict=False)
    except ValueError:
        return None


def recent(minutes, **filters):
    return AuditEvent.objects.filter(created_at__gte=timezone.now() - timedelta(minutes=minutes), **filters)


# Each rule looks at the new event and returns (subject, detail) when it should raise an alert.

def token_replay(event):
    if event.action in ("refresh_reuse_detected", "refresh_device_mismatch", "session_hijack_blocked"):
        return event.detail or str(event.actor_id), f"{event.action} from {event.ip_address}"


def impossible_travel(event):
    # The same account signing in from two far-apart networks (different /16) within
    # 30 minutes: one of the two is very likely someone else holding the password.
    if event.action != "login_ok" or not event.actor_id or not event.ip_address:
        return None
    here = network(event.ip_address, 16)
    for earlier in recent(30, action="login_ok", actor_id=event.actor_id).exclude(pk=event.pk):
        if earlier.ip_address and network(earlier.ip_address, 16) != here:
            return event.actor.username, f"signed in from {earlier.ip_address} and {event.ip_address} within 30 minutes"


def grade_scraping(event):
    # 20 grade pages in 5 minutes is far more than anyone reads by hand.
    if event.action == "grade_view" and event.actor_id:
        count = recent(5, action="grade_view", actor_id=event.actor_id).count()
        if count >= 20:
            return event.actor.username, f"{count} grade pages opened in 5 minutes"


def password_spraying(event):
    # One address failing against many different accounts: the lockout only sees each
    # account a few times, so this pattern needs its own rule.
    if event.action in ("login_failed", "api_login_failed") and event.ip_address:
        names = set(recent(15, action__in=("login_failed", "api_login_failed"), ip_address=event.ip_address)
                    .values_list("detail", flat=True))
        if len(names) >= 5:
            return event.ip_address, f"failed logins for {len(names)} different accounts in 15 minutes"


def probing(event):
    # Someone working through pages they are not allowed to open.
    if event.action in ("rbac_denied", "api_rbac_denied", "waf_block") and event.ip_address:
        count = recent(10, action__in=("rbac_denied", "api_rbac_denied", "waf_block"),
                       ip_address=event.ip_address).count()
        if count >= 10:
            return event.ip_address, f"{count} refused or blocked requests in 10 minutes"


RULES = [token_replay, impossible_travel, grade_scraping, password_spraying, probing]


def check(event):
    for rule in RULES:
        hit = rule(event)
        if hit:
            raise_alert(rule.__name__, *hit, ip=event.ip_address)


def raise_alert(rule, subject, detail, ip=None):
    text = f"{rule}: {subject}: {detail}"[:500]
    if recent(QUIET.total_seconds() / 60, action="security_alert", detail__startswith=f"{rule}: {subject}:").exists():
        return
    # Saved straight to the model, not through record(), so an alert never checks itself.
    alert = AuditEvent.objects.create(action="security_alert", outcome="alert", detail=text, ip_address=ip)
    log.info(json.dumps({"timestamp": alert.created_at.isoformat(), "action": "security_alert", "alert": rule,
                         "severity": "high", "resource": text, "ip": ip, "outcome": "alert", "hash": alert.entry_hash}))
    admins = User.objects.filter(role=User.ADMIN, is_active=True)
    notify(admins, f"Security alert ({rule.replace('_', ' ')}): {subject}", link="/security/")
