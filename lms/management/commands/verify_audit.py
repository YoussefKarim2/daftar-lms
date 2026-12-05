from django.core.management.base import BaseCommand, CommandError

from lms.models import AuditEvent


class Command(BaseCommand):
    help = "Walk the audit log hash chain and report the first event that does not match."

    def handle(self, *args, **options):
        previous = ""
        count = 0
        for event in AuditEvent.objects.order_by("pk").iterator():
            if event.entry_hash != event.compute_hash(previous):
                raise CommandError(f"Audit log broken at event {event.pk} ({event.action}, {event.created_at:%Y-%m-%d %H:%M}).")
            previous = event.entry_hash
            count += 1
        self.stdout.write(f"Audit log intact: {count} events, last hash {previous[:16]}")
