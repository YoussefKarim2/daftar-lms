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
| `accounts/views.py` | Sign up with OTP, login with lockout and portals, two-step login, password change, user management |
| `accounts/middleware.py` | Security headers and CSP, the web application firewall, rate limiting, session guard, 403 logging, the two-step login gate |
| `accounts/privacy.py` | GDPR data export and admin-approved erasure |
| `accounts/hashers.py`, `accounts/breached.py` | Argon2id settings, breached-password check |
| `api/` | JWT API: RS256 tokens, refresh rotation with reuse detection |
| `accounts/permissions.py` | Role decorators (RBAC) |
| `accounts/fields.py`, `accounts/mfa.py` | AES-256-GCM field encryption, TOTP codes |
| `lms/access.py` | Ownership checks used by every course page |
| `lms/views/` | One file per feature: courses, assignments, participants and reports, grades, quizzes, attendance, notifications |
| `lms/forms.py`, `lms/antivirus.py` | Input validation, upload signature checks, ClamAV scan |
| `lms/audit.py`, `lms/management/commands/verify_audit.py` | Audit log with hash chain, chain check |
| `lms/tests.py` | 102 security tests |
| `deploy/` | `setup.sh` (live server), `backup.sh` (encrypted, restore-tested backups) |
| `tools/` | Load test and OWASP ZAP scan / replay scripts |
| `evidence/` | Scan logs and test results used in the report |

For production, set `DJANGO_SECRET_KEY`, `DJANGO_FIELD_KEY`, `DJANGO_DEBUG=0` and `DJANGO_ALLOWED_HOSTS` (see `.env.example`).

## Security features

Each control below is in the code and, where it can be, covered by an automated test (`python manage.py test`, 102 tests).

| # | Security feature | Threat it stops (OWASP Top 10:2025) | Tool / technique | Where in the code | Proof |
|---|---|---|---|---|---|
| 1 | Strong password hashing | Cracking a stolen password database (A04) | Argon2id with 64 MiB memory and 3 passes; older hashes upgraded at next login | `accounts/hashers.py` | test_new_password_hash_is_argon2id_with_three_passes |
| 2 | Password policy | Weak or common passwords (A07) | Django validators + custom ComplexityValidator: 12+ characters, upper, lower, digit, symbol, common-password list | `accounts/validators.py` | test_weak_password_rejected |
| 3 | OTP when an account is created | Someone opening an account with another person's details (A07) | TOTP one-time codes (pyotp) shown as a QR code (qrcode); account stays inactive until a code is confirmed | `accounts/views.py` | 3 sign-up tests |
| 4 | Two-step login for every account | Logging in with a stolen or guessed password alone (A07) | TOTP (pyotp) + MfaGateMiddleware: no page opens until the code is passed | `accounts/middleware.py` | test_password_alone_cannot_open_pages, test_mfa_gate_holds_staff_until_verified |
| 5 | Account lockout | Password guessing and spraying (A07) | 5 failures in 15 minutes lock the account and the address; each further round doubles the wait (capped at 24 h) | `accounts/views.py` | 4 lockout tests |
| 6 | Rate limiting | Brute force and scraping from one IP address (A07) | RateLimitMiddleware (30 a minute) plus a shared nginx limit_req zone, because the Django counter is per worker | `accounts/middleware.py`, `deploy/setup.sh` | 2 rate-limit tests, load test |
| 7 | Student / Teacher login portals | Picking a higher role in the browser (A01) | Server checks the account's stored role against the chosen portal | `accounts/views.py` | 3 portal tests |
| 8 | Role-based access control | Students reaching teacher or admin pages (A01) | role_required, staff_required and admin_required decorators | `accounts/permissions.py` | 7 tests, incl. test_student_cannot_promote_self_to_admin |
| 9 | Ownership checks (IDOR) | Changing an ID in the URL to see someone else's records (A01) | Per-record checks: own grade, own course, enrolled course | `lms/access.py, lms/views/grades.py` | test_idor_grade_blocked and 4 more |
| 10 | SQL injection prevention | Injected SQL reading or changing the database (A05) | Django ORM parameterised queries; no raw SQL | `lms/views/grades.py` | test_sql_injection_returns_no_rows; Bandit B608 cleared |
| 11 | Cross-site scripting prevention | A script stored in an announcement (A05) | bleach tag allow-list + Django template auto-escaping | `lms/views/courses.py` | test_stored_xss_is_sanitised |
| 12 | Security headers and CSP | XSS, clickjacking and MIME sniffing (A02) | SecurityHeadersMiddleware (CSP, Permissions-Policy), X-Frame-Options DENY, nosniff, Referrer-Policy | `accounts/middleware.py` | Live header check |
| 13 | CSRF protection | Forged form posts from another website (A01) | Django CsrfViewMiddleware; token in every form | `config/settings.py` | Every POST form carries a token |
| 14 | Secure sessions | Session theft, fixation and CSRF (A07) | __Host- prefix, HttpOnly, Secure, SameSite=Strict, 15-minute idle and 8-hour absolute limit, new id after MFA, bound to the device (User-Agent + /24 network) | `config/settings.py`, `accounts/middleware.py` | SessionHijackTests, cookie audit |
| 15 | HTTPS and HSTS | Traffic being read or changed in transit (A04) | SECURE_SSL_REDIRECT and HSTS for one year when DEBUG is off | `config/settings.py` | check --deploy: no issues |
| 16 | Encryption at rest (national ID) | Personal data exposed if the database is copied (A04, GDPR Art. 32) | AES-256-GCM (cryptography), random nonce per value, key from an environment variable | `accounts/fields.py` | 2 encryption tests |
| 17 | Input validation | Malformed or malicious input (A05) | Django forms; allow-lists for quiz answers and attendance status; national ID 14 digits; course code format; score 0 to 100 | `lms/forms.py, accounts/forms.py` | Form validation errors |
| 18 | Upload checks | Malware or disguised uploads (A08) | Extension allow-list (PDF, DOCX, ZIP, PNG, JPEG, TXT) checked against the file's first bytes, 10 MB limit, random UUID file names, ClamAV scan with quarantine, refused if the scanner is down | `lms/forms.py`, `lms/antivirus.py` | UploadCheckTests, AntivirusTests |
| 19 | Protected file downloads | Downloading course files without permission (A01) | Download view checks enrolment; public /media/ route removed | `lms/views/courses.py` | 3 download tests |
| 20 | Quiz integrity | Retaking a quiz or submitting after the deadline (A06) | One-attempt database constraint; deadline checked on the server | `lms/models.py, lms/views/quizzes.py` | test_student_cannot_retake_quiz, test_past_due_quiz_cannot_be_taken |
| 21 | Private notifications | Reading another user's notifications (A01) | Queries limited to the signed-in user | `lms/views/notifications.py` | test_notifications_are_private |
| 22 | Audit log | Misuse going unnoticed or covered up (A09) | Append-only AuditEvent with role and outcome, SHA-256 hash chain checked by `manage.py verify_audit`, JSON lines in logs/audit.jsonl for a SIEM, every 403 logged | `lms/audit.py`, `lms/models.py` | test_audit_hash_chain_detects_a_database_edit |
| 23 | Secrets kept out of the code | Keys leaking through the source code (A02) | SECRET_KEY, DEBUG and the encryption key read from environment variables | `config/settings.py` | .env.example |
| 24 | Safe error handling | Error pages leaking internal details (A10) | DEBUG off in production; plain 403 and 404 pages | `config/settings.py` | check --deploy |
| 25 | Teacher sign-up with admin approval | Someone registering as a teacher to change grades (A01) | Teachers pass the OTP step, then the account stays inactive until an admin ticks Active; admins get a notification and the change is audited; nobody can register as admin | `accounts/views.py`, `accounts/forms.py` | 3 teacher sign-up tests |
| 26 | Assignment submissions | Students opening or marking each other's work (A01) | Only the owner or the course teacher can download a submission; only the course teacher can mark; marked work is locked for the student | `lms/views/assignments.py` | 4 teacher-tools tests |
| 27 | Teacher course tools | Students reaching participants, reports or gradebook (A01) | Participants, gradebook and report pages use require_teacher on every request; adding a student is audited and checks the university ID | `lms/views/participants.py, lms/access.py` | test_participants_add_and_remove_teacher_only, test_teacher_dashboard_and_report |
| 28 | Web application firewall (in the app) | Common XSS, SQL injection and path traversal payloads (A03, A01) | Django middleware with 7 regex rules on URL, query and form fields; 403 page and audit-log entry on a match; passwords skipped | `accounts/middleware.py` | 6 WAF tests |
| 29 | Live-mode key check | A live server running on the laptop fallback keys (A02) | Settings refuse to start with DEBUG off unless DJANGO_SECRET_KEY and DJANGO_FIELD_KEY are set | `config/settings.py` | test_live_mode_refuses_to_start_without_keys |
| 30 | Grade approval workflow | A teacher changing marks alone (A01) | Draft, submitted, approved, published; only the approver publishes; version number stops two people overwriting each other | `lms/views/approvals.py`, `lms/views/grades.py` | GradeApprovalTests |
| 31 | JWT API | Forged or replayed API tokens (A07) | RS256 only, 10-minute access tokens with iss/aud/exp/nbf/jti checked, jti deny-list on logout, refresh token only in a __Host- cookie, rotated on every use, reuse ends the whole family, bound to the device | `api/` | TokenApiTests |
| 32 | Password change ends tokens | Stolen tokens surviving a password reset (A07) | Access tokens carry a hash of the password state; refresh tokens revoked | `accounts/views.py`, `api/tokens.py` | test_password_change_ends_tokens_at_once |
| 33 | MFA recovery codes | Lock-out after losing a phone | Eight single-use codes, stored hashed | `accounts/mfa.py` | RecoveryCodeTests |
| 34 | Breached-password check | Passwords already leaked elsewhere (A07) | Have I Been Pwned range API (only 5 hash characters leave the server); on with DJANGO_PWNED_CHECK=1 | `accounts/breached.py` | Live server only |
| 35 | Teacher search scope | Teachers browsing every student (A01) | Search limited to students on the teacher's own courses | `lms/views/grades.py` | test_teacher_only_finds_own_students |
| 36 | GDPR rights | Right of access and erasure (GDPR Art. 15, 17) | JSON export of the user's data; erasure request approved by an admin, which anonymises the account but keeps grades | `accounts/privacy.py` | PrivacyAndAuditTests |
| 37 | Transcript export | Spreadsheet formula injection (A05) | CSV of the student's own published grades; cells starting with = + - @ get a leading quote | `lms/views/grades.py` | test_transcript_csv_has_published_grade_and_no_formula |
| 38 | Security dashboard | Attacks going unseen | Failed logins, active sessions, 403s, WAF blocks, top addresses, last verified backup | `lms/views/grades.py` | test_dashboard_shows_backup_status |
| 39 | Encrypted backups | Ransomware and disk loss | Daily GPG AES-256 archive, restored and integrity-checked on every run, status shown on the dashboard | `deploy/backup.sh` | evidence/12_backup_and_audit_chain.txt |
| 40 | No caching of signed-in pages | Grades left in a shared or browser cache | Cache-Control: no-store when signed in | `accounts/middleware.py` | test_signed_in_pages_are_not_cached |

## Testing tools

Full scan output: `evidence/04_vulnerability_scans.txt`.

| Tool | What it does | Result |
|---|---|---|
| Bandit | Static analysis (SAST) of the Python code | Found the SQL injection (B608) in the baseline; 0 medium or high issues in the final build |
| pyflakes | Finds unused imports and dead code | Clean |
| Django test runner | Attacker-style tests run against the app through its test client | 102 tests pass |
| OWASP ZAP 2.16 | Baseline, active and signed-in scans of the production layout | 3 issues found and fixed; final scans 0 High, Medium or Low |
| Replay scripts (`tools/zap/replay.py`) | IDOR, stolen cookie, cross-course API read, refresh-token reuse | All refused and logged |
| ClamAV | Real daemon scanning clean and EICAR test files | EICAR quarantined, also inside a .docx |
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

## Putting it online (Oracle Cloud Always Free)

`deploy/setup.sh` turns a fresh Oracle Cloud Ubuntu server into a live Daftar site: nginx in front with a shared login rate limit, gunicorn running Django, a Let's Encrypt HTTPS certificate on a free `<your-ip>.sslip.io` name, the server firewall opened for ports 80 and 443 only, ClamAV for uploads, a nightly encrypted backup, a JWT signing key and random secrets in `/opt/daftar/.env`.

1. In the Oracle console create a Compute instance: image **Ubuntu 24.04**, shape **VM.Standard.A1.Flex** (Always Free; give it at least 2 OCPU and 4 GB). The 1 GB E2.1.Micro shape is too small for the ClamAV virus scanner. Download the SSH private key it offers.
2. Open the instance's subnet, then its **Default Security List**, and add an ingress rule: source `0.0.0.0/0`, TCP, destination ports `80,443`.
3. On your Mac:
   ```
   chmod 400 ~/Downloads/ssh-key-*.key
   scp -i ~/Downloads/ssh-key-*.key ~/Downloads/daftar/deliverables/daftar_lms_code.zip ubuntu@<PUBLIC-IP>:~
   ssh -i ~/Downloads/ssh-key-*.key ubuntu@<PUBLIC-IP>
   ```
4. On the server:
   ```
   python3 -m zipfile -e daftar_lms_code.zip . && cd daftar
   bash deploy/setup.sh you@example.com
   ```
5. The script ends by printing the site address (`https://<ip-with-dashes>.sslip.io`) and a new random password for the demo accounts. Copy `/etc/daftar/backup.pass` somewhere safe: without it the backups cannot be opened.

To update the live site later, upload a new zip, unzip it over the old folder and run the same command again. Secrets and the database are kept.
