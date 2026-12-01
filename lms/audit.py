from django.conf import settings

from .models import AuditEvent


def client_ip(request):
    # On the live server nginx sits in front of Django, so REMOTE_ADDR is always
    # nginx itself. nginx overwrites X-Real-IP with the visitor's address, so it
    # is only trusted when DJANGO_BEHIND_PROXY is set.
    if settings.BEHIND_PROXY:
        return request.META.get("HTTP_X_REAL_IP") or request.META.get("REMOTE_ADDR")
    return request.META.get("REMOTE_ADDR")


def record(request, action, detail=""):
    AuditEvent.objects.create(
        actor=request.user if request.user.is_authenticated else None,
        action=action,
        detail=detail[:500],
        ip_address=client_ip(request),
    )
