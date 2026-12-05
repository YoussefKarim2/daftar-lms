# OWASP ZAP scans without signing in: `python zap_run.py baseline` or `active`.
# Needs ZAP running on 127.0.0.1:8090 and the site on https://localhost:8443.

import sys, time
from zapv2 import ZAPv2

zap = ZAPv2(proxies={"http": "http://127.0.0.1:8090", "https": "http://127.0.0.1:8090"}, apikey="")
target = "https://localhost:8443/"
mode = sys.argv[1]

if mode == "baseline":
    zap.core.access_url(target, followredirects=True)
    sid = zap.spider.scan(target, maxchildren=None, recurse=True)
    while int(zap.spider.status(sid)) < 100:
        time.sleep(2)
    while int(zap.pscan.records_to_scan) > 0:
        time.sleep(2)
    print("spider urls:", len(zap.spider.results(sid)))
elif mode == "active":
    sid = zap.ascan.scan(target, recurse=True)
    start = time.time()
    while int(zap.ascan.status(sid)) < 100 and time.time() - start < 900:
        time.sleep(10)
    print("active scan progress:", zap.ascan.status(sid), "after", int(time.time() - start), "s")
    while int(zap.pscan.records_to_scan) > 0:
        time.sleep(2)

alerts = zap.core.alerts(baseurl=target)
summary = {}
for a in alerts:
    key = (a["risk"], a["alert"])
    summary.setdefault(key, set()).add(a["url"])
order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
for (risk, name), urls in sorted(summary.items(), key=lambda kv: order[kv[0][0]]):
    print(f"{risk:13} {name}  ({len(urls)} URLs)")
open(f"{mode}_report.html", "w").write(zap.core.htmlreport())
