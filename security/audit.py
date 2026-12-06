# Writes security events to the audit log and to logs/audit.jsonl (SRS M10-01).

import json
import logging

from django.conf import settings

from django.core.exceptions import PermissionDenied

from lms.models import AuditEvent

from . import alerts


def client_ip(request):
    # Behind a proxy (nginx on the campus server, Railway's edge on the demo)
    # REMOTE_ADDR is the proxy, not the visitor. Both proxies overwrite X-Real-IP
    # with the real address, so it is trusted only when DJANGO_BEHIND_PROXY is set.
    if settings.BEHIND_PROXY:
        return request.META.get("HTTP_X_REAL_IP") or request.META.get("REMOTE_ADDR")
    return request.META.get("REMOTE_ADDR")


log = logging.getLogger("daftar.audit")
DENIED_WORDS = ("fail", "denied", "block", "locked", "reuse", "mismatch", "hijack", "expired", "wrong")


def record(request, action, detail=""):
    user = request.user if request.user.is_authenticated else None
    event = AuditEvent.objects.create(
        actor=user,
        role=user.role if user else "",
        action=action,
        outcome="denied" if any(word in action for word in DENIED_WORDS) else "success",
        detail=detail[:500],
        ip_address=client_ip(request),
    )
    # The same event as one JSON line, ready for a SIEM such as Wazuh to collect.
    log.info(json.dumps({
        "timestamp": event.created_at.isoformat(), "actor_id": user.id if user else None,
        "role": event.role, "action": action, "resource": detail[:200],
        "ip": event.ip_address, "outcome": event.outcome, "hash": event.entry_hash,
    }))
    alerts.check(event)


class DeniedRequestLogMiddleware:
    # Every 403 from an access check lands in the audit log, so the security dashboard
    # can show who keeps probing pages they are not allowed to open.
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        if isinstance(exception, PermissionDenied):
            record(request, "rbac_denied", f"{request.method} {request.path}")
