# Request rate limit on the pages people brute force (SRS M08-02). On the live server
# nginx enforces the same limit in front of all workers (deploy/setup.sh).

import time

from django.http import HttpResponse

from .audit import client_ip


class RateLimitMiddleware:
    # Max 30 requests a minute per IP on the pages people brute force.
    # Kept in memory: fine for one server, a shared cache would be needed for more.
    WINDOW = 60
    LIMIT = 30
    WATCH = (
        "/accounts/login/",
        "/accounts/register/verify/",
        "/accounts/mfa/challenge/",
        "/students/search/",
        "/api/auth/token/",
        "/api/auth/refresh/",
    )

    def __init__(self, get_response):
        self.get_response = get_response
        self.hits = {}

    # The public transcript check has a different id in every address, so match its start.
    WATCH_PREFIXES = ("/transcripts/verify/",)

    def __call__(self, request):
        if request.path in self.WATCH or request.path.startswith(self.WATCH_PREFIXES):
            ip = client_ip(request) or "?"
            now = time.time()
            recent = [t for t in self.hits.get(ip, []) if now - t < self.WINDOW]
            recent.append(now)
            self.hits[ip] = recent
            if len(recent) > self.LIMIT:
                return HttpResponse("Too many requests. Slow down.", status=429)
        return self.get_response(request)
