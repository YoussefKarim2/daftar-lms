# Daftar LMS: KH6000CMD coursework build

A Django learning management system for the Simpsons University scenario: courses, announcements with due dates, materials, assignments with marking, quizzes, attendance, grades and notifications, with separate student and teacher portals. Teachers get their own dashboard (submissions to mark, deadlines, course shortcuts), a participants list, a Moodle-style gradebook and a per-student course report.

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
| Teacher | `skinner`, `krabappel`, `frink`, `hoover`, `admin1` (administrator) |
| Pending teacher | `smithers` (signed up, waiting for `admin1` to approve under Users) |
| Student | `lisa`, `bart`, `milhouse`, `martin`, `nelson` |

Every account must use two-step login. On first sign-in you are asked to scan a QR code with an authenticator app (Google Authenticator, Microsoft Authenticator or Authy) and confirm a code. New accounts go through the same step when they register, and stay locked until they do. Students and teachers can both register; a teacher account also waits for an administrator to approve it (Users, then Edit, then tick Active).

## Where things are

| Folder or file | What it holds |
|---|---|
| `accounts/views.py` | Sign up with OTP, login with lockout and portals, two-step login, user management |
| `accounts/middleware.py` | Security headers and CSP, the web application firewall, rate limiting, the two-step login gate |
| `accounts/permissions.py` | Role decorators (RBAC) |
| `accounts/fields.py`, `accounts/mfa.py` | AES-256-GCM field encryption, TOTP codes |
| `lms/access.py` | Ownership checks used by every course page |
| `lms/views/` | One file per feature: courses, assignments, participants and reports, grades, quizzes, attendance, notifications |
| `lms/forms.py` | Input validation and upload allow-list |
| `lms/tests.py` | 61 security tests |

For production, set `DJANGO_SECRET_KEY`, `DJANGO_FIELD_KEY`, `DJANGO_DEBUG=0` and `DJANGO_ALLOWED_HOSTS` (see `.env.example`).

## Security features

Each control below is in the code and, where it can be, covered by an automated test (`python manage.py test lms`, 61 tests).

| # | Security feature | Threat it stops (OWASP Top 10:2025) | Tool / technique | Where in the code | Proof |
|---|---|---|---|---|---|
| 1 | Strong password hashing | Cracking a stolen password database (A04) | Argon2id (argon2-cffi), PBKDF2 fallback | `config/settings.py` | Argon2 hashes stored in the user table |
| 2 | Password policy | Weak or common passwords (A07) | Django validators + custom ComplexityValidator: 12+ characters, upper, lower, digit, symbol, common-password list | `accounts/validators.py` | test_weak_password_rejected |
| 3 | OTP when an account is created | Someone opening an account with another person's details (A07) | TOTP one-time codes (pyotp) shown as a QR code (qrcode); account stays inactive until a code is confirmed | `accounts/views.py` | 3 sign-up tests |
| 4 | Two-step login for every account | Logging in with a stolen or guessed password alone (A07) | TOTP (pyotp) + MfaGateMiddleware: no page opens until the code is passed | `accounts/middleware.py` | test_password_alone_cannot_open_pages, test_mfa_gate_holds_staff_until_verified |
| 5 | Account lockout | Password guessing against one account (A07) | LoginAttempt table: 5 failures lock the account for 15 minutes | `accounts/views.py` | test_login_lockout |
| 6 | Rate limiting | Brute force and scraping from one IP address (A07) | RateLimitMiddleware: HTTP 429 above 30 requests a minute on login, OTP and search pages | `accounts/middleware.py` | 2 rate-limit tests |
| 7 | Student / Teacher login portals | Picking a higher role in the browser (A01) | Server checks the account's stored role against the chosen portal | `accounts/views.py` | 3 portal tests |
| 8 | Role-based access control | Students reaching teacher or admin pages (A01) | role_required, staff_required and admin_required decorators | `accounts/permissions.py` | 7 tests, incl. test_student_cannot_promote_self_to_admin |
| 9 | Ownership checks (IDOR) | Changing an ID in the URL to see someone else's records (A01) | Per-record checks: own grade, own course, enrolled course | `lms/access.py, lms/views/grades.py` | test_idor_grade_blocked and 4 more |
| 10 | SQL injection prevention | Injected SQL reading or changing the database (A05) | Django ORM parameterised queries; no raw SQL | `lms/views/grades.py` | test_sql_injection_returns_no_rows; Bandit B608 cleared |
| 11 | Cross-site scripting prevention | A script stored in an announcement (A05) | bleach tag allow-list + Django template auto-escaping | `lms/views/courses.py` | test_stored_xss_is_sanitised |
| 12 | Security headers and CSP | XSS, clickjacking and MIME sniffing (A02) | SecurityHeadersMiddleware (CSP, Permissions-Policy), X-Frame-Options DENY, nosniff, Referrer-Policy | `accounts/middleware.py` | Live header check |
| 13 | CSRF protection | Forged form posts from another website (A01) | Django CsrfViewMiddleware; token in every form | `config/settings.py` | Every POST form carries a token |
| 14 | Secure sessions | Session theft or fixation (A07) | HttpOnly, SameSite=Lax, 30-minute expiry, new session ID at login, Secure flag in production | `config/settings.py` | check --deploy |
| 15 | HTTPS and HSTS | Traffic being read or changed in transit (A04) | SECURE_SSL_REDIRECT and HSTS for one year when DEBUG is off | `config/settings.py` | check --deploy: no issues |
| 16 | Encryption at rest (national ID) | Personal data exposed if the database is copied (A04, GDPR Art. 32) | AES-256-GCM (cryptography), random nonce per value, key from an environment variable | `accounts/fields.py` | 2 encryption tests |
| 17 | Input validation | Malformed or malicious input (A05) | Django forms; allow-lists for quiz answers and attendance status; national ID 14 digits; course code format; score 0 to 100 | `lms/forms.py, accounts/forms.py` | Form validation errors |
| 18 | Upload checks | Malware or oversized uploads (A08) | File type allow-list (PDF, PNG, JPEG, TXT) and 10 MB limit | `lms/forms.py` | Code review |
| 19 | Protected file downloads | Downloading course files without permission (A01) | Download view checks enrolment; public /media/ route removed | `lms/views/courses.py` | 3 download tests |
| 20 | Quiz integrity | Retaking a quiz or submitting after the deadline (A06) | One-attempt database constraint; deadline checked on the server | `lms/models.py, lms/views/quizzes.py` | test_student_cannot_retake_quiz, test_past_due_quiz_cannot_be_taken |
| 21 | Private notifications | Reading another user's notifications (A01) | Queries limited to the signed-in user | `lms/views/notifications.py` | test_notifications_are_private |
| 22 | Audit log | Misuse going unnoticed (A09) | AuditEvent records logins, failed OTP, wrong-portal attempts, grade, role and enrolment changes and downloads; admin-only page | `lms/audit.py` | test_admin_role_change_is_audited |
| 23 | Secrets kept out of the code | Keys leaking through the source code (A02) | SECRET_KEY, DEBUG and the encryption key read from environment variables | `config/settings.py` | .env.example |
| 24 | Safe error handling | Error pages leaking internal details (A10) | DEBUG off in production; plain 403 and 404 pages | `config/settings.py` | check --deploy |
| 25 | Teacher sign-up with admin approval | Someone registering as a teacher to change grades (A01) | Teachers pass the OTP step, then the account stays inactive until an admin ticks Active; admins get a notification and the change is audited; nobody can register as admin | `accounts/views.py`, `accounts/forms.py` | 3 teacher sign-up tests |
| 26 | Assignment submissions | Students opening or marking each other's work (A01) | Only the owner or the course teacher can download a submission; only the course teacher can mark; marked work is locked for the student | `lms/views/assignments.py` | 4 teacher-tools tests |
| 27 | Teacher course tools | Students reaching participants, reports or gradebook (A01) | Participants, gradebook and report pages use require_teacher on every request; adding a student is audited and checks the university ID | `lms/views/participants.py, lms/access.py` | test_participants_add_and_remove_teacher_only, test_teacher_dashboard_and_report |
| 28 | Web application firewall (in the app) | Common XSS, SQL injection and path traversal payloads (A03, A01) | Django middleware with 7 regex rules on URL, query and form fields; 403 page and audit-log entry on a match; passwords skipped | `accounts/middleware.py` | 6 WAF tests |
| 29 | Live-mode key check | A live server running on the laptop fallback keys (A02) | Settings refuse to start with DEBUG off unless DJANGO_SECRET_KEY and DJANGO_FIELD_KEY are set | `config/settings.py` | test_live_mode_refuses_to_start_without_keys |

## Testing tools

Full scan output: `evidence/04_vulnerability_scans.txt`.

| Tool | What it does | Result |
|---|---|---|
| Bandit | Static analysis (SAST) of the Python code | Found the SQL injection (B608) in the baseline; 0 medium or high issues in the final build |
| pyflakes | Finds unused imports and dead code | Clean |
| Django test runner | Attacker-style tests run against the app through its test client | 61 tests pass |
| SQLMap | Automated SQL injection scanner (Lab 7.1) | Baseline injectable, 15 tables listed; hardened not injectable, WAF detected |
| Nikto | Web server vulnerability scanner (Labs 2.1, 4) | Hardened: 6,544 checks, 0 vulnerabilities |
| Nmap | Port and service scan (Lab 4) | Only port 80 (nginx) open |
| pip-audit | Checks every Python package for known vulnerabilities | No known vulnerabilities |
| manage.py check --deploy | Audits the production security settings | No issues with a real secret key |
| Playwright (headless Chromium) | Opens the pages in a real browser for checks and screenshots | Screenshots used in this report |
| curl | Reads the HTTP security headers and cookie flags | Header evidence in evidence/03_post_fix.txt |

## Designed for deployment (not part of this demo build)

These are specified in the report's architecture section and are set up on the servers, not in the Django code.

| Control | Tool |
|---|---|
| Network firewall + IDS/IPS | OPNsense |
| Edge web application firewall (full rule set) | ModSecurity with the OWASP Core Rule Set |
| Network segmentation | Four VLANs with a DMZ |
| Encrypted campus-to-cloud link | IPsec site-to-site VPN, TLS 1.3 |
| Central log monitoring | Wazuh SIEM |
| Backups | 3-2-1 rule with one immutable copy |
| Upload virus scanning | ClamAV |

## Putting it online (Oracle Cloud Always Free)

`deploy/setup.sh` turns a fresh Oracle Cloud Ubuntu server into a live Daftar site: nginx in front, gunicorn running Django, a Let's Encrypt HTTPS certificate on a free `<your-ip>.sslip.io` name, the server firewall opened for ports 80 and 443 only, and random secrets in `/opt/daftar/.env`.

1. In the Oracle console create a Compute instance: image **Ubuntu 24.04**, shape **VM.Standard.E2.1.Micro** or **VM.Standard.A1.Flex** (both Always Free). Download the SSH private key it offers.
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
5. The script ends by printing the site address (`https://<ip-with-dashes>.sslip.io`) and a new random password for the demo accounts.

To update the live site later, upload a new zip, unzip it over the old folder and run the same command again. Secrets and the database are kept.
