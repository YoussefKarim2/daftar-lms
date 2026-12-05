# JSON API: sign in for tokens, refresh, sign out, and read-only grade endpoints.
# Every read checks the token and the same ownership rules as the web pages.

import json

import jwt
from django.conf import settings
from django.contrib.auth import authenticate
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from accounts import mfa
from accounts.middleware import device_fingerprint
from accounts.models import User
from accounts.views import is_locked
from lms.access import teaches
from lms.audit import client_ip, record
from lms.models import Course, Grade, LoginAttempt

from . import tokens
from .models import RefreshToken

# A small JSON API for mobile or third-party clients. The web pages keep using
# sessions; this shows the token design the SRS asks for (M06-03, M06-04, M06-06).
# The refresh token lives only in an HttpOnly cookie, never in the response body,
# so page scripts (and any XSS) cannot read it.

CLIENT_HEADER = "HTTP_X_DAFTAR_CLIENT"


def error(message, status):
    response = JsonResponse({"error": message}, status=status)
    if status == 401:
        response["WWW-Authenticate"] = 'Bearer realm="daftar"'
    return response


def parse_body(request, fields):
    # Strict schema (M05-02): a JSON object with exactly these string fields, nothing else.
    try:
        data = json.loads(request.body or b"")
    except ValueError:
        raise ValueError("Body must be JSON.")
    if not isinstance(data, dict) or set(data) != set(fields):
        raise ValueError(f"Send exactly these fields: {', '.join(sorted(fields))}.")
    for name, limit in fields.items():
        if not isinstance(data[name], str) or not 0 < len(data[name]) <= limit:
            raise ValueError(f"{name} must be text of 1 to {limit} characters.")
    return data


def set_refresh_cookie(response, raw):
    response.set_cookie(
        settings.REFRESH_COOKIE_NAME, raw, max_age=tokens.REFRESH_HOURS * 3600, path="/",
        secure=settings.SESSION_COOKIE_SECURE, httponly=True, samesite="Strict",
    )


def token_response(user, raw_refresh):
    response = JsonResponse({"access_token": tokens.issue_access(user), "token_type": "Bearer",
                             "expires_in": tokens.ACCESS_MINUTES * 60})
    set_refresh_cookie(response, raw_refresh)
    return response


@csrf_exempt
@require_POST
def token(request):
    # No cookie is read here, so there is nothing for CSRF to ride on.
    try:
        data = parse_body(request, {"username": 150, "password": 128, "otp": 6})
    except ValueError as exc:
        return error(str(exc), 400)
    ip = client_ip(request)
    if is_locked(data["username"], ip):
        record(request, "api_login_locked", data["username"])
        return error("Too many failed attempts. Try again later.", 429)
    user = authenticate(request, username=data["username"], password=data["password"])
    if user is None or not user.mfa_enabled or not mfa.verify(user, data["otp"]):
        LoginAttempt.objects.create(username=data["username"], ip_address=ip)
        record(request, "api_login_failed", data["username"])
        return error("Wrong username, password or code.", 401)
    LoginAttempt.objects.create(username=user.username, ip_address=ip, successful=True)
    record(request, "api_token_issued", user.username)
    return token_response(user, tokens.issue_refresh(user, device_fingerprint(request)))


def current_refresh(request):
    raw = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)
    if not raw:
        return None
    return RefreshToken.objects.select_related("user").filter(token_hash=tokens.hash_token(raw)).first()


@csrf_exempt
@require_POST
def refresh(request):
    # The custom header forces a CORS preflight, which other sites cannot pass, and the
    # cookie is SameSite=Strict: two separate guards against cross-site requests.
    if CLIENT_HEADER not in request.META:
        return error("Missing X-Daftar-Client header.", 400)
    stored = current_refresh(request)
    if stored is None:
        return error("No valid refresh token.", 401)
    if stored.revoked or stored.used_at:
        # Reuse detection (M06-04): an old token coming back means it was copied.
        # Kill the whole family so neither the thief nor the victim can carry on.
        tokens.revoke_family(stored.family)
        record(request, "refresh_reuse_detected", stored.user.username)
        return error("Refresh token reused. All sessions from this sign-in were ended.", 401)
    if stored.expires_at < timezone.now() or not stored.user.is_active:
        return error("Refresh token expired.", 401)
    if stored.device != device_fingerprint(request):
        tokens.revoke_family(stored.family)
        record(request, "refresh_device_mismatch", stored.user.username)
        return error("Refresh token used from a different device.", 401)
    stored.used_at = timezone.now()
    stored.save(update_fields=["used_at"])
    return token_response(stored.user, tokens.issue_refresh(stored.user, stored.device, stored.family))


def bearer_user(request):
    header = request.META.get("HTTP_AUTHORIZATION", "")
    if not header.startswith("Bearer "):
        raise jwt.InvalidTokenError("missing bearer token")
    claims = tokens.read_access(header[7:])
    user = User.objects.filter(pk=claims["sub"], is_active=True).first()
    if user is None:
        raise jwt.InvalidTokenError("unknown user")
    if claims.get("pwd") != user.get_session_auth_hash()[:16]:
        raise jwt.InvalidTokenError("password changed since this token was issued")
    return user, claims


@csrf_exempt
@require_POST
def logout(request):
    if CLIENT_HEADER not in request.META:
        return error("Missing X-Daftar-Client header.", 400)
    stored = current_refresh(request)
    if stored:
        tokens.revoke_family(stored.family)
    try:
        user, claims = bearer_user(request)
        tokens.revoke_access(claims)
        record(request, "api_logout", user.username)
    except jwt.InvalidTokenError:
        pass  # Logging out with an expired or missing access token is still a logout.
    response = JsonResponse({"status": "signed out"})
    response.delete_cookie(settings.REFRESH_COOKIE_NAME, path="/", samesite="Strict")
    return response


def api_view(handler):
    @require_GET
    def wrapper(request, *args, **kwargs):
        try:
            user, _ = bearer_user(request)
        except jwt.InvalidTokenError:
            return error("Invalid or expired access token.", 401)
        request.user = user  # so audit records name the token's owner and role
        return handler(request, user, *args, **kwargs)
    return wrapper


@api_view
def me(request, user):
    return JsonResponse({"id": user.id, "username": user.username, "name": user.get_full_name(),
                         "role": user.role, "university_id": user.university_id})


@api_view
def my_grades(request, user):
    grades = Grade.objects.filter(student=user, status=Grade.PUBLISHED).select_related("course")
    return JsonResponse({"grades": [
        {"course": g.course.code, "title": g.course.title, "score": str(g.score), "feedback": g.feedback} for g in grades
    ]})


@api_view
def course_grades(request, user, course_id):
    # Anti-IDOR (M01-03): the course id comes from the URL, so ownership is checked
    # against the token's user every time. Students, admins and other teachers get 403.
    course = Course.objects.filter(pk=course_id).first()
    if course is None or not teaches(user, course):
        record(request, "api_rbac_denied", f"{user.username} -> course {course_id}")
        return error("You do not teach this course.", 403)
    return JsonResponse({"course": course.code, "grades": [
        {"student": g.student.university_id, "score": str(g.score), "status": g.status}
        for g in course.grades.select_related("student")
    ]})
