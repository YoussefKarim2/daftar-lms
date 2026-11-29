import time

from django.http import HttpResponse
from django.shortcuts import redirect

ALLOWED_DURING_CHALLENGE = (
    "/accounts/mfa/challenge/",
    "/accounts/logout/",
)


class MfaGateMiddleware:
    """Hold staff who turned on MFA at the challenge page until they pass it."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        pending = (
            user
            and user.is_authenticated
            and user.mfa_enabled
            and not request.session.get("mfa_passed")
        )
        if pending and not request.path.startswith("/static/"):
            if request.path not in ALLOWED_DURING_CHALLENGE:
                return redirect("mfa_challenge")
        return self.get_response(request)


class RateLimitMiddleware:
    WINDOW = 60
    LIMIT = 30
    WATCH = ("/accounts/login/", "/students/search/")

    def __init__(self, get_response):
        self.get_response = get_response
        self.hits = {}

    def __call__(self, request):
        if request.path in self.WATCH:
            ip = request.META.get("REMOTE_ADDR", "?")
            now = time.time()
            recent = [t for t in self.hits.get(ip, []) if now - t < self.WINDOW]
            recent.append(now)
            self.hits[ip] = recent
            if len(recent) > self.LIMIT:
                return HttpResponse("Too many requests. Slow down.", status=429)
        return self.get_response(request)
