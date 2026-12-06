# Sign in to the test server as a demo user, finishing MFA setup on the way.
import re
import pyotp
import requests
import urllib3

urllib3.disable_warnings()
BASE = "https://localhost:8443"
UA = "Mozilla/5.0 (X11; Linux x86_64) DaftarScan/1.0"


def login(username, password="Daftar-Demo-2026!", ua=UA):
    s = requests.Session()
    s.verify = False
    s.trust_env = False  # ignore the proxy and CA bundle set in this shell
    s.headers["User-Agent"] = ua
    s.get(BASE + "/accounts/login/")
    token = s.cookies.get("__Host-csrftoken")
    r = s.post(BASE + "/accounts/login/", data={"username": username, "password": password, "csrfmiddlewaretoken": token},
               headers={"Origin": BASE, "Referer": BASE + "/accounts/login/"})
    page = r.text
    secret = re.search(r"\b([A-Z2-7]{32})\b", page)
    if "/mfa/setup" in r.url and secret:
        token = s.cookies.get("__Host-csrftoken")
        s.post(BASE + "/accounts/mfa/setup/", data={"code": pyotp.TOTP(secret.group(1)).now(), "csrfmiddlewaretoken": token},
               headers={"Origin": BASE, "Referer": BASE + "/accounts/mfa/setup/"})
    return s
