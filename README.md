# Daftar LMS: KH6000CMD coursework build

A Django learning management system for the Simpsons University scenario: courses, announcements with due dates, materials, assignments with marking, quizzes, attendance, grades and notifications, with separate student and staff portals. There are four roles: student, teacher, approver (Head of Department, who approves and publishes grades) and admin. Teachers get their own dashboard, a participants list, a gradebook and a per-student course report. A JSON API with short-lived tokens serves a mobile client (`docs/openapi.yaml`).

The git history shows the security work step by step:

- tag `v0.1-baseline`: the first working build. It has SQL injection in the student search, a stored-XSS sink in announcements, weak settings, and user-management pages that any logged-in user could open (this last one was found during a later access-control review).
- tag `v1.0-hardened`: the first hardening pass.
- latest commit: the final build, with every control in the table below.

## Run it

    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
    .venv/bin/python manage.py migrate
    .venv/bin/python manage.py seed_demo
    .venv/bin/python manage.py runserver

Demo accounts all use the password `Daftar-Demo-2026!`.

| Portal | Accounts |
|---|---|
| Teacher | `skinner`, `krabappel`, `frink`, `hoover` |
| Approver | `chalmers` (approves and publishes grades) |
| Admin | `admin1` (users, audit log, security dashboard, erasure requests) |
| Pending teacher | `smithers` (signed up, waiting for `admin1` to approve under Users) |
| Student | `lisa`, `bart`, `milhouse`, `martin`, `nelson` |

Every account must use two-step login. On first sign-in you are asked to scan a QR code with an authenticator app (Google Authenticator, Microsoft Authenticator or Authy) and confirm a code. You then get eight one-time recovery codes for a lost phone. New accounts go through the same step when they register, and stay locked until they do. Students and teachers can both register; a teacher account also waits for an administrator to approve it (Users, then Edit, then tick Active).

## Where things are

| Folder or file | What it holds |
|---|---|
| `security/` | **All the security code, one file per control** (see the list below) |
| `accounts/views.py`, `accounts/privacy.py` | Sign-up, sign-in, two-step login, password change, user management, GDPR pages |
| `api/views.py` | JSON API for the mobile client |
| `lms/views/` | One file per feature: courses, assignments, participants and reports, grades, transcripts, approvals, quizzes, attendance, notifications |
| `lms/forms.py` | Input validation for every form, including upload checks |
| `lms/management/commands/verify_audit.py` | Re-checks the audit log hash chain |
| `lms/tests.py` | 118 security tests |
| `deploy/` | `setup.sh` (live server), `backup.sh` (encrypted, restore-tested backups) |
| `tools/` | `check_live.py` (checks the running site against the requirements), load test, OWASP ZAP scan and replay scripts |
| `evidence/` | Scan logs and test results used in the report; `evidence/README.md` says what each file shows |

Inside `security/`:

| File | Control |
|---|---|
| `headers.py` | Content Security Policy and other security headers, no caching of signed-in pages |
| `firewall.py` | Web application firewall: blocks known attack patterns |
| `rate_limit.py` | Rate limit on login, code and search pages |
| `sessions.py` | Session tied to its device, 8-hour cap |
| `mfa.py` | 6-digit phone codes, recovery codes, the MFA gate |
| `passwords.py` | Argon2id hashing, password rules, breached-password check |
| `encryption.py` | AES-256-GCM encryption of national IDs |
| `access.py` | Role checks (RBAC) and record ownership checks (anti-IDOR) |
| `tokens.py` | API tokens: RS256, 10-minute lifetime, refresh rotation |
| `antivirus.py` | ClamAV scan of uploads |
| `audit.py` | Audit log, client IP, logging of every 403 |
| `alerts.py` | Automatic alerts from the audit log: token replay, impossible travel, grade scraping, password spraying, probing (P3) |
| `signing.py` | Ed25519 digital signatures on transcripts (P3) |

For production, set `DJANGO_SECRET_KEY`, `DJANGO_FIELD_KEY`, `DJANGO_DEBUG=0` and `DJANGO_ALLOWED_HOSTS` (see `.env.example`).

## Security features

Each control below is in the code and, where it can be, covered by an automated test (`python manage.py test`, 118 tests).

| # | Security feature | Threat it stops (OWASP Top 10:2025) | Tool / technique | Where in the code | Proof |
|---|---|---|---|---|---|
| 1 | Strong password hashing | Cracking a stolen password database (A04) | Argon2id with 64 MiB memory and 3 passes; older hashes upgraded at next login | `security/passwords.py` | test_new_password_hash_is_argon2id_with_three_passes |
| 2 | Password policy | Weak or common passwords (A07) | Django validators + custom ComplexityValidator: 12+ characters, upper, lower, digit, symbol, common-password list | `security/passwords.py` | test_weak_password_rejected |
| 3 | OTP when an account is created | Someone opening an account with another person's details (A07) | TOTP one-time codes (pyotp) shown as a QR code (qrcode); account stays inactive until a code is confirmed | `accounts/views.py` | 3 sign-up tests |
| 4 | Two-step login for every account | Logging in with a stolen or guessed password alone (A07) | TOTP (pyotp) + MfaGateMiddleware: no page opens until the code is passed | `security/mfa.py` | test_password_alone_cannot_open_pages, test_mfa_gate_holds_staff_until_verified |
| 5 | Account lockout | Password guessing and spraying (A07) | 5 failures in 15 minutes lock the account and the address; each further round doubles the wait (capped at 24 h) | `accounts/views.py` | 4 lockout tests |
| 6 | Rate limiting | Brute force and scraping from one IP address (A07) | RateLimitMiddleware (30 a minute) plus a shared nginx limit_req zone, because the Django counter is per worker | `security/rate_limit.py`, `deploy/setup.sh` | 2 rate-limit tests, load test |
| 7 | Student / Teacher login portals | Picking a higher role in the browser (A01) | Server checks the account's stored role against the chosen portal | `accounts/views.py` | 3 portal tests |
| 8 | Role-based access control | Students reaching teacher or admin pages (A01) | role_required, staff_required and admin_required decorators | `security/access.py` | 7 tests, incl. test_student_cannot_promote_self_to_admin |
| 9 | Ownership checks (IDOR) | Changing an ID in the URL to see someone else's records (A01) | Per-record checks: own grade, own course, enrolled course | `security/access.py`, `lms/views/grades.py` | test_idor_grade_blocked and 4 more |
| 10 | SQL injection prevention | Injected SQL reading or changing the database (A05) | Django ORM parameterised queries; no raw SQL | `lms/views/grades.py` | test_sql_injection_returns_no_rows; Bandit B608 cleared |
| 11 | Cross-site scripting prevention | A script stored in an announcement (A05) | bleach tag allow-list + Django template auto-escaping | `lms/views/courses.py` | test_stored_xss_is_sanitised |
| 12 | Security headers and CSP | XSS, clickjacking and MIME sniffing (A02) | SecurityHeadersMiddleware (CSP, Permissions-Policy), X-Frame-Options DENY, nosniff, Referrer-Policy | `security/headers.py` | Live header check |
| 13 | CSRF protection | Forged form posts from another website (A01) | Django CsrfViewMiddleware; token in every form | `config/settings.py` | Every POST form carries a token |
| 14 | Secure sessions | Session theft, fixation and CSRF (A07) | __Host- prefix, HttpOnly, Secure, SameSite=Strict, 15-minute idle and 8-hour absolute limit, new id after MFA, bound to the device (User-Agent + /24 network) | `config/settings.py`, `security/sessions.py` | SessionHijackTests, cookie audit |
| 15 | HTTPS and HSTS | Traffic being read or changed in transit (A04) | SECURE_SSL_REDIRECT and HSTS for one year when DEBUG is off | `config/settings.py` | check --deploy: no issues |
| 16 | Encryption at rest (national ID) | Personal data exposed if the database is copied (A04, GDPR Art. 32) | AES-256-GCM (cryptography), random nonce per value, key from an environment variable | `security/encryption.py` | 2 encryption tests |
| 17 | Input validation | Malformed or malicious input (A05) | Django forms; allow-lists for quiz answers and attendance status; national ID 14 digits; course code format; score 0 to 100 | `lms/forms.py, accounts/forms.py` | Form validation errors |
| 18 | Upload checks | Malware or disguised uploads (A08) | Extension allow-list (PDF, DOCX, ZIP, PNG, JPEG, TXT) checked against the file's first bytes, 10 MB limit, random UUID file names, ClamAV scan with quarantine, refused if the scanner is down | `lms/forms.py`, `security/antivirus.py` | UploadCheckTests, AntivirusTests |
| 19 | Protected file downloads | Downloading course files without permission (A01) | Download view checks enrolment; public /media/ route removed | `lms/views/courses.py` | 3 download tests |
| 20 | Quiz integrity | Retaking a quiz or submitting after the deadline (A06) | One-attempt database constraint; deadline checked on the server | `lms/models.py, lms/views/quizzes.py` | test_student_cannot_retake_quiz, test_past_due_quiz_cannot_be_taken |
| 21 | Private notifications | Reading another user's notifications (A01) | Queries limited to the signed-in user | `lms/views/notifications.py` | test_notifications_are_private |
| 22 | Audit log | Misuse going unnoticed or covered up (A09) | Append-only AuditEvent with role and outcome, SHA-256 hash chain checked by `manage.py verify_audit`, JSON lines in logs/audit.jsonl for a SIEM, every 403 logged | `security/audit.py`, `lms/models.py` | test_audit_hash_chain_detects_a_database_edit |
| 23 | Secrets kept out of the code | Keys leaking through the source code (A02) | SECRET_KEY, DEBUG and the encryption key read from environment variables | `config/settings.py` | .env.example |
| 24 | Safe error handling | Error pages leaking internal details (A10) | DEBUG off in production; plain 403 and 404 pages | `config/settings.py` | check --deploy |
| 25 | Teacher sign-up with admin approval | Someone registering as a teacher to change grades (A01) | Teachers pass the OTP step, then the account stays inactive until an admin ticks Active; admins get a notification and the change is audited; nobody can register as admin | `accounts/views.py`, `accounts/forms.py` | 3 teacher sign-up tests |
| 26 | Assignment submissions | Students opening or marking each other's work (A01) | Only the owner or the course teacher can download a submission; only the course teacher can mark; marked work is locked for the student | `lms/views/assignments.py` | 4 teacher-tools tests |
| 27 | Teacher course tools | Students reaching participants, reports or gradebook (A01) | Participants, gradebook and report pages use require_teacher on every request; adding a student is audited and checks the university ID | `lms/views/participants.py`, `security/access.py` | test_participants_add_and_remove_teacher_only, test_teacher_dashboard_and_report |
| 28 | Web application firewall (in the app) | Common XSS, SQL injection and path traversal payloads (A03, A01) | Django middleware with 7 regex rules on URL, query and form fields; 403 page and audit-log entry on a match; passwords skipped | `security/firewall.py` | 6 WAF tests |
| 29 | Live-mode key check | A live server running on the laptop fallback keys (A02) | Settings refuse to start with DEBUG off unless DJANGO_SECRET_KEY and DJANGO_FIELD_KEY are set | `config/settings.py` | test_live_mode_refuses_to_start_without_keys |
| 30 | Grade approval workflow | A teacher changing marks alone (A01) | Draft, submitted, approved, published; only the approver publishes; version number stops two people overwriting each other | `lms/views/approvals.py`, `lms/views/grades.py` | GradeApprovalTests |
| 31 | JWT API | Forged or replayed API tokens (A07) | RS256 only, 10-minute access tokens with iss/aud/exp/nbf/jti checked, jti deny-list on logout, refresh token only in a __Host- cookie, rotated on every use, reuse ends the whole family, bound to the device | `api/` | TokenApiTests |
| 32 | Password change ends tokens | Stolen tokens surviving a password reset (A07) | Access tokens carry a hash of the password state; refresh tokens revoked | `accounts/views.py`, `security/tokens.py` | test_password_change_ends_tokens_at_once |
| 33 | MFA recovery codes | Lock-out after losing a phone | Eight single-use codes, stored hashed | `security/mfa.py` | RecoveryCodeTests |
| 34 | Breached-password check | Passwords already leaked elsewhere (A07) | Have I Been Pwned range API (only 5 hash characters leave the server); on with DJANGO_PWNED_CHECK=1 | `security/passwords.py` | Live server only |
| 35 | Teacher search scope | Teachers browsing every student (A01) | Search limited to students on the teacher's own courses | `lms/views/grades.py` | test_teacher_only_finds_own_students |
| 36 | GDPR rights | Right of access and erasure (GDPR Art. 15, 17) | JSON export of the user's data; erasure request approved by an admin, which anonymises the account but keeps grades | `accounts/privacy.py` | PrivacyAndAuditTests |
| 37 | Transcript export | Spreadsheet formula injection (A05) | CSV of the student's own published grades; cells starting with = + - @ get a leading quote | `lms/views/transcripts.py` | test_transcript_csv_has_published_grade_and_no_formula |
| 38 | Security dashboard | Attacks going unseen | Failed logins, active sessions, 403s, WAF blocks, top addresses, last verified backup | `lms/views/grades.py` | test_dashboard_shows_backup_status |
| 39 | Encrypted backups | Ransomware and disk loss | Daily GPG AES-256 archive, restored and integrity-checked on every run, status shown on the dashboard | `deploy/backup.sh` | evidence/12_backup_and_audit_chain.txt |
| 40 | No caching of signed-in pages | Grades left in a shared or browser cache | Cache-Control: no-store when signed in | `security/headers.py` | test_signed_in_pages_are_not_cached |
| 41 | Signed transcripts (P3, SRS M04-02) | Forged or edited transcripts | Ed25519 signature over the exact transcript text, QR code to a public check page, public key and an offline checker (`tools/verify_transcript.py`) | `security/signing.py`, `lms/views/transcripts.py` | SignedTranscriptTests (7 tests) |
| 42 | Automatic security alerts (P3, SRS M10-03) | Attacks noticed too late | Rules on every audit event: refresh-token replay or stolen cookie, impossible travel, grade scraping, password spraying, repeated probing; admins notified, dashboard panel, SIEM line tagged "alert" | `security/alerts.py` | SecurityAlertTests (6 tests) |

## Testing tools

Full scan output: `evidence/04_vulnerability_scans.txt`.

| Tool | What it does | Result |
|---|---|---|
| Bandit | Static analysis (SAST) of the Python code | Found the SQL injection (B608) in the baseline; 0 medium or high issues in the final build |
| pyflakes | Finds unused imports and dead code | Clean |
| Django test runner | Attacker-style tests run against the app through its test client | 118 tests pass |
| OWASP ZAP 2.16 | Baseline, active and signed-in scans of the production layout | 3 issues found and fixed; final scans 0 High, Medium or Low |
| Replay scripts (`tools/zap/replay.py`) | IDOR, stolen cookie, cross-course API read, refresh-token reuse | All refused and logged |
| ClamAV | Real daemon scanning clean and EICAR test files | EICAR quarantined, also inside a .docx |
| Live checklist (`tools/check_live.py`) | 19 requirement checks against the running site (headers, cookies, MFA, IDOR, injection, tokens, lockout) | 19 of 19 pass |
| Load test (`tools/load_baseline.py`) | 500 users at once through nginx and TLS | API median 280 ms, slowest page 1.96 s |
| SQLMap | Automated SQL injection scanner (Lab 7.1) | Baseline injectable, 15 tables listed; hardened not injectable, WAF detected |
| Nikto | Web server vulnerability scanner (Labs 2.1, 4) | Hardened: 6,544 checks, 0 vulnerabilities |
| Nmap | Port and service scan (Lab 4) | Only ports 80 and 443 (nginx) open |
| pip-audit | Checks every Python package for known vulnerabilities | No known vulnerabilities |
| manage.py check --deploy | Audits the production security settings | No issues with a real secret key |
| Playwright (headless Chromium) | Opens the pages in a real browser for checks and screenshots | Screenshots used in this report |
| curl / requests | Reads the HTTP security headers, cookie flags and the JWT | evidence/02_cookie_header_jwt_audit.txt |

## Designed for the data centre (in the report, not in this code)

These belong to the network and are specified in section 3.3 of the report.

| Control | Tool |
|---|---|
| Firewall pair + IDS | Next-generation firewall in HA, Suricata on a mirror port |
| Network segmentation | VLANs for DMZ, application, data and management |
| Encrypted campus-to-cloud link | IPsec site-to-site VPN (IKEv2, AES-256-GCM) |
| Central log monitoring | Wazuh SIEM reading logs/audit.jsonl |
| Immutable backup copy | Cloud bucket with a 30-day retention lock |

ClamAV, nginx rate limiting and the encrypted backups are already set up by `deploy/setup.sh`.

## Hosted demo (Railway)

The `Dockerfile` and `deploy/railway_start.sh` run the app on Railway. This is a smaller
set-up than the campus server in `deploy/setup.sh`:

- Railway handles HTTPS and sets `X-Real-IP`, which the app trusts with `DJANGO_BEHIND_PROXY=1`.
- Add a volume mounted at `/data`. The database, uploads, audit log and keys live there.
- On first start the script creates `DJANGO_SECRET_KEY`, `DJANGO_FIELD_KEY` and the JWT
  signing key in `/data`, so no secret is typed into the dashboard or stored in git.
- Demo accounts get a random password, printed once in the first deploy log.
- There is no nginx (the Django rate limit still applies) and no ClamAV, so uploads are
  checked by type and size but not virus-scanned.

## Server configuration

`deploy/setup.sh` holds the production settings the report cites in Appendix B: nginx with TLS and a shared login rate limit, a default-deny host firewall (ports 80 and 443 only), gunicorn, ClamAV for uploads, a nightly encrypted backup (`deploy/backup.sh`), a JWT signing key and random secrets in `/opt/daftar/.env`. Usage on an Ubuntu server: `bash deploy/setup.sh <site name> <email>`. Keep `/etc/daftar/backup.pass` somewhere safe off the server: without it the backups cannot be opened.
