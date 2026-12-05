# Security headers on every response: Content Security Policy, Permissions-Policy and
# no caching of signed-in pages (SRS M05-04). Django adds HSTS, nosniff and X-Frame-Options.

from django.conf import settings


class SecurityHeadersMiddleware:
    # CSP blocks inline and third-party scripts, a second wall behind
    # output escaping against XSS (Lecture 6, Lab 7.1).
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Content-Security-Policy", settings.CSP_HEADER)
        response.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if request.user.is_authenticated:
            # Grades and personal details should not sit in a shared or browser cache.
            response["Cache-Control"] = "no-store"
        return response
