# `python manage.py verify_audit` re-checks the audit log hash chain.

import json

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from lms.models import AuditEvent


class Command(BaseCommand):
    help = "Walk the audit log hash chain and report the first event that does not match."

    def handle(self, *args, **options):
        previous = ""
        seen = set()
        for event in AuditEvent.objects.order_by("pk").iterator():
            if event.entry_hash != event.compute_hash(previous):
                raise CommandError(f"Audit log broken at event {event.pk} ({event.action}, {event.created_at:%Y-%m-%d %H:%M}).")
            previous = event.entry_hash
            seen.add(previous)
        # A chain cannot notice its newest rows being cut off, so compare with the
        # copy in logs/audit.jsonl (and in the SIEM, which keeps its own copy).
        last_logged = self.last_logged_hash()
        if last_logged and last_logged not in seen:
            raise CommandError("The newest event in audit.jsonl is missing from the database: rows were deleted from the end.")
        self.stdout.write(f"Audit log intact: {len(seen)} events, last hash {previous[:16]}")

    def last_logged_hash(self):
        path = settings.AUDIT_JSONL
        if not path.exists():
            return None
        for line in reversed(path.read_text().splitlines()):
            if '"hash"' in line:
                return json.loads(line)["hash"]
        return None
