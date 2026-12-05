# OWASP ZAP spider + active scan while signed in as a student.
# Needs ZAP running on 127.0.0.1:8090 and the site on https://localhost:8443.

import time
from zapv2 import ZAPv2
from login import login, UA, BASE

s = login("bart")
r = s.get(BASE + "/grades/")
print("signed in:", r.status_code, r.url)
cookie = "__Host-sessionid=" + s.cookies.get("__Host-sessionid")  # ZAP's API splits values on ";"

zap = ZAPv2(proxies={"http": "http://127.0.0.1:8090", "https": "http://127.0.0.1:8090"}, apikey="")
zap.core.new_session(overwrite=True)
for old in ("cookie", "ua"):
    zap.replacer.remove_rule(old)  # rules outlive a new ZAP session
zap.replacer.add_rule(description="cookie", enabled=True, matchtype="REQ_HEADER", matchregex=False, matchstring="Cookie", replacement=cookie)
zap.replacer.add_rule(description="ua", enabled=True, matchtype="REQ_HEADER", matchregex=False, matchstring="User-Agent", replacement=UA)
zap.spider.exclude_from_scan(".*logout.*")
zap.ascan.exclude_from_scan(".*logout.*")
target = BASE + "/"
for path in ["/", "/courses/", "/grades/", "/attendance/", "/notifications/", "/accounts/my-data/"]:
    zap.core.access_url(BASE + path, followredirects=True)
sid = zap.spider.scan(target, recurse=True)
while int(zap.spider.status(sid)) < 100:
    time.sleep(2)
print("spider urls:", len(zap.spider.results(sid)))
aid = zap.ascan.scan(target, recurse=True)
start = time.time()
while int(zap.ascan.status(aid)) < 100 and time.time() - start < 1200:
    time.sleep(10)
while int(zap.pscan.records_to_scan) > 0:
    time.sleep(2)
scan = zap.ascan.scans[-1]
print("active scan:", scan["progress"], "% requests", scan["reqCount"], "in", int(time.time() - start), "s")
print("still signed in after scan:", s.get(BASE + "/grades/").url)
summary = {}
for a in zap.core.alerts(baseurl=target):
    summary.setdefault((a["risk"], a["alert"]), set()).add(a["url"])
order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
for (risk, name), urls in sorted(summary.items(), key=lambda kv: order[kv[0][0]]):
    print(f"{risk:13} {name}  ({len(urls)} URLs)")
open("auth_report.html", "w").write(zap.core.htmlreport())
