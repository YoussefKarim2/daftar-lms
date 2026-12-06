"""Checks the running site against the security requirements, one line per requirement.

Run it against a copy set up like the live server (nginx + HTTPS, DEBUG off):
    SITE_DIR=/path/to/site python tools/check_live.py
SITE_DIR is the deployed folder; it is used to look up record ids and MFA secrets
for the demo accounts. Accounts bart and lisa must not have MFA set up yet.
"""
import base64
import json
import os
import subprocess
import sys
import time

import pyotp
import requests
import urllib3

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "zap"))
from login import BASE, UA, login  # noqa: E402

urllib3.disable_warnings()
SITE = os.environ["SITE_DIR"]
results = []


def shell(code):
    cmd = f"cd {SITE} && . ./env.sh && python manage.py shell -c \"{code}\" 2>/dev/null | tail -1"
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True).stdout.strip()


def check(req, what, ok, detail=""):
    results.append(("PASS" if ok else "FAIL", req, what, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {req:12} {what}  {detail}")


def session(ua=UA):
    s = requests.Session()
    s.verify = False
    s.trust_env = False
    s.headers["User-Agent"] = ua
    return s


ids = json.loads(shell(
    "import json; from lms.models import Grade, Course; from accounts.models import User; "
    "print(json.dumps({'lisa_grade': Grade.objects.filter(student__username='lisa').first().id, "
    "'course': Course.objects.first().id}))"))

# Headers and cookies on the login page
s = session()
r = s.get(BASE + "/accounts/login/")
h = r.headers
check("M05-04", "Security headers present",
      "default-src 'self'" in h.get("Content-Security-Policy", "") and h.get("X-Frame-Options") == "DENY"
      and h.get("X-Content-Type-Options") == "nosniff" and h.get("Referrer-Policy") == "same-origin",
      "CSP, X-Frame-Options DENY, nosniff, same-origin referrer")
check("M07-01", "HTTPS enforced with HSTS", "max-age=31536000" in h.get("Strict-Transport-Security", ""),
      h.get("Strict-Transport-Security", "missing"))
cookie = r.raw.headers.getlist("Set-Cookie")[0]
check("M06-02", "Cookie flags", all(f in cookie for f in ("__Host-", "HttpOnly", "Secure", "SameSite=Strict", "Path=/")),
      "__Host-, HttpOnly, Secure, SameSite=Strict, Path=/")

# Password alone must not open pages (MFA gate)
s = session()
s.get(BASE + "/accounts/login/")
s.post(BASE + "/accounts/login/", data={"username": "bart", "password": "Daftar-Demo-2026!",
       "csrfmiddlewaretoken": s.cookies.get("__Host-csrftoken")}, headers={"Origin": BASE, "Referer": BASE + "/accounts/login/"})
first_id = s.cookies.get("__Host-sessionid")
r = s.get(BASE + "/grades/")
check("M01-06", "Password alone does not open pages", "/accounts/mfa/" in r.url, r.url.replace(BASE, ""))

# Signed-in student
bart = login("bart")
check("M06-01", "New session id after login + MFA", bart.cookies.get("__Host-sessionid") not in (None, first_id))
check("ASVS 8.2", "Signed-in pages not cached", bart.get(BASE + "/grades/").headers.get("Cache-Control") == "no-store")
check("M01-03", "IDOR: another student's grade refused", bart.get(f"{BASE}/grades/{ids['lisa_grade']}/").status_code == 403)
check("M01-02", "Student kept out of gradebook, audit log, dashboard, search",
      all(bart.get(BASE + p).status_code == 403 for p in
          (f"/courses/{ids['course']}/gradebook/", "/audit/", "/security/", "/students/search/?q=a")))
check("M05-01", "SQL injection payload blocked", bart.get(BASE + "/grades/", params={"q": "' UNION SELECT password FROM accounts_user--"}).status_code == 403)
check("M05-03", "Script payload blocked", bart.get(BASE + "/grades/", params={"q": "<script>alert(1)</script>"}).status_code == 403)

thief = session("Mozilla/5.0 (Windows NT 10.0) Attacker/1.0")
thief.cookies.set("__Host-sessionid", bart.cookies.get("__Host-sessionid"), domain="localhost.local", path="/")
check("M06-05", "Stolen session cookie refused on another device", "/accounts/login/" in thief.get(BASE + "/grades/").url)

# API tokens
time.sleep(3)
lisa = login("lisa")
secret = shell("from accounts.models import User; print(User.objects.get(username='lisa').mfa_secret)")
api = session()
time.sleep(3)
r = api.post(BASE + "/api/auth/token/", json={"username": "lisa", "password": "Daftar-Demo-2026!", "otp": pyotp.TOTP(secret).now()})
token = r.json()["access_token"]
head, body, _ = token.split(".")
claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
alg = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))["alg"]
check("M06-03", "Access token is RS256 and short-lived", alg == "RS256" and claims["exp"] - claims["iat"] <= 900,
      f"{alg}, {claims['exp'] - claims['iat']} s")
unsigned = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode() + "." + body + "."
check("M06-03", "Unsigned (alg none) token refused",
      api.get(BASE + "/api/me/", headers={"Authorization": "Bearer " + unsigned}).status_code == 401)
check("M05-02", "API rejects unexpected JSON fields",
      session().post(BASE + "/api/auth/token/", json={"username": "x", "password": "y", "otp": "1", "role": "admin"}).status_code == 400)
check("M06-04", "Refresh token only in a __Host- cookie, not in the body",
      "refresh_token" not in r.json() and api.cookies.get("__Host-refresh_token") is not None)
old = api.cookies.get("__Host-refresh_token")
time.sleep(3)
api.post(BASE + "/api/auth/refresh/", headers={"X-Daftar-Client": "1"})
replay = session()
replay.cookies.set("__Host-refresh_token", old, domain="localhost.local", path="/")
time.sleep(3)
check("M06-04", "Replayed refresh token refused", replay.post(BASE + "/api/auth/refresh/", headers={"X-Daftar-Client": "1"}).status_code == 401)
new_token = token
api.post(BASE + "/api/auth/logout/", headers={"X-Daftar-Client": "1", "Authorization": "Bearer " + new_token})
check("M06-06", "Logout ends the access token at once",
      api.get(BASE + "/api/me/", headers={"Authorization": "Bearer " + new_token}).status_code == 401)

# Brute force: lockout and rate limit (last, because they block this address for a while)
time.sleep(20)  # let the nginx limit (30 a minute, burst 5) refill so Django sees every guess
guess = session()
guess.get(BASE + "/accounts/login/")
for _ in range(5):
    time.sleep(2.5)
    guess.post(BASE + "/accounts/login/", data={"username": "milhouse", "password": "wrong",
               "csrfmiddlewaretoken": guess.cookies.get("__Host-csrftoken")}, headers={"Origin": BASE, "Referer": BASE + "/accounts/login/"})
time.sleep(2.5)
r = guess.post(BASE + "/accounts/login/", data={"username": "milhouse", "password": "Daftar-Demo-2026!",
               "csrfmiddlewaretoken": guess.cookies.get("__Host-csrftoken")}, headers={"Origin": BASE, "Referer": BASE + "/accounts/login/"})
check("M08-02", "Account locked after 5 wrong passwords", "Too many failed" in r.text)
codes = [session().get(BASE + "/accounts/login/").status_code for _ in range(12)]
check("M08-02", "Login page rate-limited (HTTP 429)", 429 in codes, f"{codes.count(429)} of 12 refused")

failed = [r for r in results if r[0] == "FAIL"]
print(f"\n{len(results) - len(failed)} of {len(results)} checks passed")
sys.exit(1 if failed else 0)
