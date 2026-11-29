from django.conf import settings


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Content-Security-Policy", settings.CSP_HEADER)
        response.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        return response
