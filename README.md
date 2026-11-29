# Daftar LMS — KH6000CMD coursework build

A small Django learning-management system for the Simpsons University scenario.
It is submitted in two states so the security work can be compared:

- tag `v0.1-baseline` — the first working build, with planted weaknesses
  (SQL injection in student search, a stored-XSS sink, weak configuration).
- tag `v1.0-hardened` — the same app after the controls in the report were added.

## Run it

    python -m pip install -r requirements.txt
    python manage.py migrate
    python manage.py seed_demo        # demo users, courses, grades
    python manage.py runserver

Demo accounts (password `Daftar-Demo-2026!`): `admin1`, `skinner`, `bart`.

## Security controls

- Argon2 password hashing, 12-char minimum plus a complexity rule.
- Login lockout after 5 failures in 15 minutes.
- Role-based access control with per-object ownership checks (students, instructors, admins).
- Parameterised ORM queries only; no string-built SQL.
- Announcement HTML sanitised with bleach; CSP blocks inline scripts.
- Secure session/CSRF cookies, HSTS and SSL redirect when DEBUG is off.
- Upload type and size limits.
- Two-step login (TOTP one-time passwords) for staff, plus per-IP rate limiting.
- Append-only audit log of security-relevant actions.

## Tests

    python manage.py test lms

Twelve tests cover IDOR, privilege escalation, SQL injection, stored XSS,
login lockout, password strength, quiz and attendance access control,
and the two-step login gate.
