import time

from django.http import HttpResponse
from django.shortcuts import redirect

SETUP_PATHS = ("/accounts/mfa/setup/", "/accounts/logout/")
CHALLENGE_PATHS = ("/accounts/mfa/challenge/", "/accounts/logout/")


class MfaGateMiddleware:
    """Every signed-in user must have two-step login set up and passed before using the site."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user and user.is_authenticated and not request.path.startswith("/static/"):
            if not user.mfa_enabled and request.path not in SETUP_PATHS:
                return redirect("mfa_setup")
            if user.mfa_enabled and not request.session.get("mfa_passed") and request.path not in CHALLENGE_PATHS:
                return redirect("mfa_challenge")
        return self.get_response(request)


class RateLimitMiddleware:
    WINDOW = 60
    LIMIT = 30
    WATCH = (
        "/accounts/login/",
        "/accounts/register/verify/",
        "/accounts/mfa/challenge/",
        "/students/search/",
    )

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
