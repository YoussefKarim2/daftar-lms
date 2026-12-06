# All of Daftar's security code, one file per control:
#   headers.py     CSP and other security headers
#   firewall.py    web application firewall (blocks attack patterns)
#   rate_limit.py  request rate limit on login and search pages
#   sessions.py    session tied to its device, 8-hour cap
#   mfa.py         6-digit phone codes, recovery codes, the MFA gate
#   passwords.py   Argon2id hashing, password rules, breached-password check
#   encryption.py  AES-256-GCM field encryption for national IDs
#   access.py      role checks and record ownership checks
#   tokens.py      API tokens (RS256, refresh rotation)
#   antivirus.py   ClamAV scan of uploads
#   audit.py       audit log, client IP, 403 logging
#   alerts.py      automatic alerts from the audit log (P3)
#   signing.py     Ed25519 signatures on transcripts (P3)
