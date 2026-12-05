# Manual replay checks against the production-like stack (nginx + TLS + gunicorn, DEBUG off).
# Run from tools/zap with SITE_DIR set to the deployed copy; ids.json holds the grade and course ids to try.
import json, os, subprocess, time
import pyotp, requests
from login import login, BASE, UA

ids = json.load(open("ids.json"))
out = []
def show(label, r):
    line = f"{label:62} -> {r.status_code} {r.url.replace(BASE, '')}"
    out.append(line); print(line)

bart = login("bart")
show("bart opens his own grade", bart.get(f"{BASE}/grades/{ids['bart_grade']}/"))
show("bart changes the id to lisa's grade (IDOR)", bart.get(f"{BASE}/grades/{ids['lisa_grade']}/"))
show("bart opens the gradebook of course 1", bart.get(f"{BASE}/courses/{ids['course']}/gradebook/"))
show("bart opens the admin audit log", bart.get(f"{BASE}/audit/"))
show("bart opens the security dashboard", bart.get(f"{BASE}/security/"))

# Stolen cookie: same session id sent from a different browser.
thief = requests.Session(); thief.verify = False; thief.trust_env = False
thief.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0) Attacker/1.0"
thief.cookies.set("__Host-sessionid", bart.cookies.get("__Host-sessionid"), domain="localhost.local", path="/")
show("stolen session cookie replayed from another browser", thief.get(f"{BASE}/grades/"))
show("bart's own browser after the replay (session was killed)", bart.get(f"{BASE}/grades/"))

# API: refresh-token reuse.
secret = subprocess.run(["bash", "-c", f"cd {os.environ['SITE_DIR']} && . ./env.sh && python manage.py shell -c \"from accounts.models import User; print(User.objects.get(username='bart').mfa_secret)\" 2>/dev/null | tail -1"],
                        capture_output=True, text=True).stdout.strip()
api = requests.Session(); api.verify = False; api.trust_env = False; api.headers["User-Agent"] = UA
r = api.post(f"{BASE}/api/auth/token/", json={"username": "bart", "password": "Daftar-Demo-2026!", "otp": pyotp.TOTP(secret).now()})
show("API: bart gets an access token", r)
access = r.json()["access_token"]
show("API: bart reads another course's grade list", api.get(f"{BASE}/api/courses/{ids['course']}/grades/", headers={"Authorization": f"Bearer {access}"}))
old_refresh = api.cookies.get("__Host-refresh_token")
time.sleep(3)
show("API: refresh once (normal rotation)", api.post(f"{BASE}/api/auth/refresh/", headers={"X-Daftar-Client": "1"}))
attacker = requests.Session(); attacker.verify = False; attacker.trust_env = False; attacker.headers["User-Agent"] = UA
attacker.cookies.set("__Host-refresh_token", old_refresh, domain="localhost.local", path="/")
time.sleep(3)
show("API: attacker replays the OLD refresh token", attacker.post(f"{BASE}/api/auth/refresh/", headers={"X-Daftar-Client": "1"}))
time.sleep(3)
show("API: bart's NEW refresh token after the reuse (family revoked)", api.post(f"{BASE}/api/auth/refresh/", headers={"X-Daftar-Client": "1"}))
open("replay.txt", "w").write("\n".join(out) + "\n")
