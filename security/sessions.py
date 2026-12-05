# Session hijacking defences: the session is tied to the device it was created on and
# ends after 8 hours whatever the activity (SRS M06-05, M06-06). Cookie flags and the
# 15-minute idle timeout are in config/settings.py.

import hashlib
import ipaddress
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect

from .audit import client_ip, record


def device_fingerprint(request):
    # Browser string plus the /24 network the visitor is on. A cookie stolen and
    # replayed from another machine or network will not match.
    ip = client_ip(request) or ""
    try:
        net = ipaddress.ip_network(f"{ip}/{24 if ':' not in ip else 64}", strict=False)
    except ValueError:
        net = ip
    raw = f"{request.META.get('HTTP_USER_AGENT', '')}|{net}"
    return hashlib.sha256(raw.encode()).hexdigest()


class SessionGuardMiddleware:
    # Session hijacking defences (SRS M06-05, M06-06): bind the session to the device
    # it was created on, and end it after 8 hours whatever the activity.
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            session = request.session
            fingerprint = device_fingerprint(request)
            session.setdefault("device", fingerprint)
            session.setdefault("auth_at", int(time.time()))
            if session["device"] != fingerprint:
                record(request, "session_hijack_blocked", request.user.username)
                logout(request)
                messages.error(request, "Your session was opened from a different device or network. Sign in again.")
                return redirect("login")
            if time.time() - session["auth_at"] > settings.SESSION_ABSOLUTE_SECONDS:
                record(request, "session_expired", request.user.username)
                logout(request)
                messages.info(request, "Your session reached its 8-hour limit. Sign in again.")
                return redirect("login")
        return self.get_response(request)
