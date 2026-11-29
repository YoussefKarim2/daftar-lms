import time

from django.conf import settings
from django.http import HttpResponse
from django.shortcuts import redirect


class SecurityHeadersMiddleware:
    # CSP blocks inline and third-party scripts, a second wall behind
    # output escaping against XSS (Lecture 6, Lab 7.1).
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Content-Security-Policy", settings.CSP_HEADER)
        response.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        return response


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


SETUP_PATHS = ("/accounts/mfa/setup/", "/accounts/logout/")
CHALLENGE_PATHS = ("/accounts/mfa/challenge/", "/accounts/logout/")


class MfaGateMiddleware:
    # A password alone never gets you in. Until the 6-digit code is set up
    # and passed, every page sends you back to the MFA step (Lecture 4, Lab 10.2).
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = request.user
        if user.is_authenticated and not request.path.startswith("/static/"):
            if not user.mfa_enabled and request.path not in SETUP_PATHS:
                return redirect("mfa_setup")
            if user.mfa_enabled and not request.session.get("mfa_passed") and request.path not in CHALLENGE_PATHS:
                return redirect("mfa_challenge")
        return self.get_response(request)
