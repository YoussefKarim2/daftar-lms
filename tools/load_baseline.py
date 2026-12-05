"""Small load baseline (SRS M09-03): N users hit a page at the same time.

Usage: python tools/load_baseline.py http://127.0.0.1:8000/accounts/login/ 50 1000
Set LOAD_TOKEN to send an API access token, and LOAD_SELF_SIGNED=1 for a test certificate.
"""
import os
import ssl
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from urllib.error import HTTPError
from urllib.request import Request, urlopen

url, users, total = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
headers = {"Authorization": "Bearer " + os.environ["LOAD_TOKEN"]} if "LOAD_TOKEN" in os.environ else {}
context = ssl._create_unverified_context() if os.environ.get("LOAD_SELF_SIGNED") == "1" else None  # nosec B323 - test cert only


def one_request(_):
    start = time.perf_counter()
    try:
        with urlopen(Request(url, headers=headers), timeout=30, context=context) as response:  # nosec B310 - URL given on the command line
            response.read()
            status = response.status
    except HTTPError as error:  # 429 from the rate limiter counts as an answer, not a crash
        status = error.code
    except OSError:
        status = "dropped"  # connection refused or reset
    return status, (time.perf_counter() - start) * 1000


started = time.perf_counter()
with ThreadPoolExecutor(max_workers=users) as pool:
    results = list(pool.map(one_request, range(total)))
elapsed = time.perf_counter() - started

times = sorted(ms for _, ms in results)
codes = Counter(status for status, _ in results)
print(f"{url}: {total} requests, {users} at once, {elapsed:.1f}s, {total / elapsed:.0f} req/s")
print(f"status codes {dict(codes)}  p50 {statistics.median(times):.0f} ms  p95 {times[int(len(times) * 0.95)]:.0f} ms  max {times[-1]:.0f} ms")
