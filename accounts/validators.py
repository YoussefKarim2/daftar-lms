# Password rule: upper case, lower case, a digit and a symbol (length is set in settings).

import re

from django.core.exceptions import ValidationError


class ComplexityValidator:
    # Length is checked by Django (min 12 in settings). This adds the character mix.

    def validate(self, password, user=None):
        checks = [
            (r"[A-Z]", "an uppercase letter"),
            (r"[a-z]", "a lowercase letter"),
            (r"[0-9]", "a digit"),
            (r"[^A-Za-z0-9]", "a symbol"),
        ]
        missing = [name for pattern, name in checks if not re.search(pattern, password)]
        if missing:
            raise ValidationError("Password must contain " + ", ".join(missing) + ".")

    def get_help_text(self):
        return "Use at least one uppercase letter, one lowercase letter, one digit and one symbol."
