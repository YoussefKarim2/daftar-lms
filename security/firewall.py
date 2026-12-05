# A small web application firewall that drops requests matching known attack patterns.

import json
import re

from django.conf import settings
from django.shortcuts import render

from .audit import record


def json_strings(body, skip):
    # The API takes JSON, which never reaches request.POST, so read its text values too.
    try:
        data = json.loads(body or b"{}")
    except ValueError:
        return []
    return [v for k, v in data.items() if isinstance(v, str) and k not in skip] if isinstance(data, dict) else []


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
                if request.content_type == "application/json":
                    values += json_strings(request.body, self.SKIP_FIELDS)
            for name, pattern in self.RULES:
                if any(pattern.search(value) for value in values):
                    record(request, "waf_block", f"{name} on {request.path}")
                    return render(request, "blocked.html", {"rule": name}, status=403)
        return self.get_response(request)
