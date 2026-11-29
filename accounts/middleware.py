import re
import time

from django.conf import settings
from django.http import HttpResponse
from django.shortcuts import redirect, render

from lms.audit import record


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


class WafMiddleware:
    # A small web application firewall. It reads every request before Django
    # hands it to a view and drops the ones that match a known attack pattern.
    # Lecture 5 calls this a blacklist: block what is known to be bad. It sits
    # in front of the real fixes (ORM queries, bleach, upload allow-lists), it
    # does not replace them. Lab 4 puts a WAF on each host for the same reason.
    RULES = [
        ("XSS script tag", re.compile(r"<\s*script", re.I)),
        ("XSS event handler", re.compile(r"\bon(error|load|click|mouseover|focus)\s*=", re.I)),
        ("XSS javascript link", re.compile(r"javascript\s*:", re.I)),
        ("SQL injection always-true", re.compile(r"'\s*(or|and)\s+'?\w*'?\s*=\s*'?\w*", re.I)),
        ("SQL injection UNION", re.compile(r"\bunion\s+(all\s+)?select\b", re.I)),
        ("SQL injection stacked query", re.compile(r";\s*(drop|delete|insert|update)\s", re.I)),
        ("Path traversal", re.compile(r"\.\./|\.\.\\|%2e%2e", re.I)),
    ]
    # Passwords may contain any symbol, and they are hashed, never put in a query.
    SKIP_FIELDS = {"password", "password1", "password2", "csrfmiddlewaretoken"}

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if settings.WAF_ENABLED:
            values = [request.get_full_path(), *request.GET.values()]
            if request.method == "POST":
                values += [v for k, v in request.POST.items() if k not in self.SKIP_FIELDS]
            for name, pattern in self.RULES:
                if any(pattern.search(value) for value in values):
                    record(request, "waf_block", f"{name} on {request.path}")
                    return render(request, "blocked.html", {"rule": name}, status=403)
        return self.get_response(request)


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
