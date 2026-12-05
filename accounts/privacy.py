# GDPR pages: download your own data, and admin-approved erasure (SRS M07-04).

import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from security.access import admin_required
from security.audit import record
from lms.models import AttendanceRecord, Enrolment, Grade, Submission

from .models import ErasureRequest


def personal_data(user):
    # Everything Daftar holds about one person (GDPR Article 15 and 20).
    return {
        "account": {
            "username": user.username, "first_name": user.first_name, "last_name": user.last_name,
            "email": user.email, "role": user.role, "national_id": user.national_id,
            "date_joined": user.date_joined.isoformat(), "mfa_enabled": user.mfa_enabled,
        },
        "enrolments": [e.course.code for e in Enrolment.objects.filter(student=user).select_related("course")],
        "grades": [
            {"course": g.course.code, "score": float(g.score), "feedback": g.feedback}
            for g in Grade.objects.filter(student=user, status=Grade.PUBLISHED).select_related("course")
        ],
        "submissions": [
            {"assignment": s.assignment.title, "submitted_at": s.submitted_at.isoformat(), "text": s.text}
            for s in Submission.objects.filter(student=user).select_related("assignment")
        ],
        "attendance": [
            {"session": r.session.title, "date": r.session.held_on.isoformat(), "status": r.status}
            for r in AttendanceRecord.objects.filter(student=user).select_related("session")
        ],
    }


@login_required
def my_data(request):
    if request.method == "POST" and request.POST.get("action") == "export":
        record(request, "gdpr_export", request.user.username)
        response = HttpResponse(json.dumps(personal_data(request.user), indent=2), content_type="application/json")
        response["Content-Disposition"] = 'attachment; filename="my-daftar-data.json"'
        return response
    if request.method == "POST" and request.POST.get("action") == "erase":
        ErasureRequest.objects.get_or_create(user=request.user)
        record(request, "gdpr_erasure_requested", request.user.username)
        messages.success(request, "Request sent. An administrator will review it.")
        return redirect("my_data")
    pending = ErasureRequest.objects.filter(user=request.user, decided_at__isnull=True).exists()
    return render(request, "accounts/my_data.html", {"pending": pending})


def anonymise(user):
    # Personal details go; the user id stays so grades and the audit trail still add up.
    user.username = f"deleted-{user.id}"
    user.first_name = user.last_name = user.email = user.national_id = ""
    user.mfa_enabled = False
    user.mfa_secret = ""
    user.is_active = False
    user.set_unusable_password()
    user.save()
    user.recovery_codes.all().delete()
    Submission.objects.filter(student=user).update(text="")


@login_required
@admin_required
def erasure_requests(request):
    if request.method == "POST":
        item = get_object_or_404(ErasureRequest, pk=request.POST.get("request_id"), decided_at__isnull=True)
        old_name = item.user.username
        anonymise(item.user)
        item.decided_by = request.user
        item.decided_at = timezone.now()
        item.save()
        record(request, "gdpr_erasure_done", old_name)
        messages.success(request, f"{old_name} has been anonymised.")
        return redirect("erasure_requests")
    waiting = ErasureRequest.objects.filter(decided_at__isnull=True).select_related("user")
    return render(request, "accounts/erasure_requests.html", {"waiting": waiting})
