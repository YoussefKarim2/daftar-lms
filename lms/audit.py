from .models import AuditEvent


def record(request, action, detail=""):
    AuditEvent.objects.create(
        actor=request.user if request.user.is_authenticated else None,
        action=action,
        detail=detail[:500],
        ip_address=request.META.get("REMOTE_ADDR"),
    )
