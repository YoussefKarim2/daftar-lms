# Grades, transcript export, student search, the audit log page and the security dashboard.

import csv
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from accounts.models import User
from accounts.permissions import admin_required, staff_required

from ..access import require_teacher, teaches
from ..audit import record
from ..forms import GradeForm
from ..models import AuditEvent, Course, Grade, LoginAttempt, Submission
from ..notify import notify


@login_required
def my_grades(request):
    # Students only ever see grades an approver has published.
    grades = Grade.objects.filter(student=request.user, status=Grade.PUBLISHED).select_related("course")
    return render(request, "lms/my_grades.html", {"grades": grades})


@login_required
def my_transcript(request):
    # CSV of published grades (SRS M04-01). A cell starting with = + - or @ would run as a
    # formula in Excel, so such values get a leading quote (CSV injection, OWASP).
    grades = Grade.objects.filter(student=request.user, status=Grade.PUBLISHED).select_related("course")
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="transcript.csv"'
    writer = csv.writer(response)
    writer.writerow(["Course code", "Course title", "Score", "Feedback"])
    for grade in grades:
        row = [grade.course.code, grade.course.title, grade.score, grade.feedback]
        writer.writerow(["'" + c if isinstance(c, str) and c[:1] in "=+-@" else c for c in row])
    record(request, "transcript_export", request.user.username)
    return response


@login_required
def grade_detail(request, grade_id):
    # IDOR check: /grades/5/ opens for the student once published, the course teacher, or an approver.
    grade = get_object_or_404(Grade, pk=grade_id)
    own = grade.student_id == request.user.id and grade.status == Grade.PUBLISHED
    if not (own or teaches(request.user, grade.course) or request.user.role == User.APPROVER):
        raise PermissionDenied("You may only view your own published grade.")
    return render(request, "lms/grade_detail.html", {"grade": grade})


@login_required
@staff_required
def gradebook(request, course_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    # Like Moodle's grader report: one column per assignment, then the course grade.
    assignments = list(course.assignments.all())
    marks = {(s.student_id, s.assignment_id): s.score for s in Submission.objects.filter(assignment__course=course)}
    grades = {g.student_id: g for g in course.grades.all()}
    rows = []
    for enrolment in course.enrolments.select_related("student"):
        student = enrolment.student
        rows.append((student, [marks.get((student.id, a.id)) for a in assignments], grades.get(student.id)))
    drafts = sum(1 for g in grades.values() if g.status == Grade.DRAFT)

    if request.method == "POST" and drafts:
        course.grades.filter(status=Grade.DRAFT).update(status=Grade.SUBMITTED)
        record(request, "grades_submitted", f"{course.code}: {drafts} grade(s) sent for approval")
        notify(User.objects.filter(role=User.APPROVER, is_active=True), f"{course.code}: grades waiting for approval", "/approvals/")
        messages.success(request, f"{drafts} grade(s) sent to the Head of Department for approval.")
        return redirect("gradebook", course_id=course.id)
    return render(request, "lms/gradebook.html", {"course": course, "rows": rows, "assignments": assignments, "drafts": drafts, "is_teacher": True})


@login_required
@staff_required
def grade_edit(request, course_id, student_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    student = get_object_or_404(User, pk=student_id, role=User.STUDENT, enrolments__course=course)
    grade = Grade.objects.filter(course=course, student=student).first()
    if grade and not grade.editable():
        messages.error(request, "This grade is approved and locked. Ask the Head of Department to send it back.")
        return redirect("gradebook", course_id=course.id)

    form = GradeForm(request.POST or None, instance=grade, initial={"version": grade.version if grade else 0})
    if request.method == "POST" and form.is_valid():
        if grade and form.cleaned_data["version"] != grade.version:
            form.add_error(None, "Someone else changed this grade while you were editing. Reload and try again.")
        else:
            grade = form.save(commit=False)
            grade.course = course
            grade.student = student
            grade.graded_by = request.user
            grade.status = Grade.DRAFT
            grade.version = (grade.version or 0) + 1 if grade.pk else 1
            grade.save()
            # Integrity: every grade change is logged with who did it.
            record(request, "grade_edit", f"{course.code}: {student.university_id} = {grade.score} (draft v{grade.version})")
            return redirect("gradebook", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Grade for {student} in {course.code}"})


@login_required
@staff_required
def student_search(request):
    # The search text goes into an ORM filter, which Django sends as a
    # parameterised query. A ' OR 1=1 -- is just a surname that matches
    # nothing (SQL injection, Lecture 6 and Lab 7.1).
    query = request.GET.get("q", "").strip()
    results = []
    if query:
        students = User.objects.filter(role=User.STUDENT, last_name__icontains=query)
        if request.user.role != User.ADMIN:
            # Teachers only find students on their own courses (SRS M01-04).
            students = students.filter(enrolments__course__instructor=request.user).distinct()
        results = students.values_list("university_id", "first_name", "last_name", "email")
    return render(request, "lms/student_search.html", {"query": query, "results": results})


@login_required
@admin_required
def audit_log(request):
    events = AuditEvent.objects.select_related("actor")[:200]
    return render(request, "lms/audit_log.html", {"events": events})


@login_required
@admin_required
def security_dashboard(request):
    # The CISO's view of the last 24 hours (SRS M10-02).
    since = timezone.now() - timedelta(hours=24)
    recent = AuditEvent.objects.filter(created_at__gte=since)
    counts = {
        "failed_logins": LoginAttempt.objects.filter(successful=False, created_at__gte=since).count(),
        "active_sessions": Session.objects.filter(expire_date__gt=timezone.now()).count(),
        "rbac_denials": recent.filter(action__in=["rbac_denied", "api_rbac_denied"]).count(),
        "waf_blocks": recent.filter(action="waf_block").count(),
    }
    top_ips = (
        recent.filter(outcome="denied").exclude(ip_address=None)
        .values("ip_address").annotate(total=Count("id")).order_by("-total")[:5]
    )
    denied = recent.filter(outcome="denied").select_related("actor")[:15]
    return render(request, "lms/security_dashboard.html", {
        "counts": counts, "top_ips": top_ips, "denied": denied, "backup": backup_status(),
    })


def backup_status():
    # deploy/backup.sh writes "<UTC time> <sha256>" after each backup passes its restore test.
    try:
        stamp, digest = settings.BACKUP_STATUS_FILE.read_text().split()
    except (OSError, ValueError):
        return {"ok": False, "text": "No verified backup found."}
    taken = datetime.strptime(stamp, "%Y%m%d-%H%M").replace(tzinfo=dt_timezone.utc)
    hours = int((timezone.now() - taken).total_seconds() // 3600)
    return {"ok": hours <= 24, "text": f"Last verified backup {hours} hours ago (sha256 {digest[:12]}...)."}
