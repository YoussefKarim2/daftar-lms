# Refuses passwords that appear in known data breaches (SRS M01-05).

import hashlib
import logging
from urllib.request import Request, urlopen

from django.conf import settings
from django.core.exceptions import ValidationError

log = logging.getLogger(__name__)


class BreachedPasswordValidator:
    # Have I Been Pwned range API (k-anonymity): only the first 5 characters of the
    # SHA-1 hash leave the server, so the password itself is never sent anywhere.
    # Switched on with DJANGO_PWNED_CHECK=1 on the live server. If the API cannot be
    # reached the password is allowed and the failure logged, so an outage at a third
    # party does not stop people registering; the other validators still apply.
    def validate(self, password, user=None):
        if not settings.PWNED_CHECK:
            return
        digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
        try:
            request = Request(f"https://api.pwnedpasswords.com/range/{prefix}", headers={"Add-Padding": "true"})
            with urlopen(request, timeout=3) as response:  # nosec B310 - fixed https URL
                body = response.read().decode()
        except OSError as exc:
            log.warning("Breached-password check skipped: %s", exc)
            return
        for line in body.splitlines():
            found, _, count = line.partition(":")
            if found == suffix and int(count) > 0:
                raise ValidationError("This password has appeared in a data breach. Choose a different one.")

    def get_help_text(self):
        return "Your password must not appear in known data breaches."
