# Attendance: teachers open a session and mark it; students see their own record.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render

from accounts.permissions import staff_required

from ..access import require_teacher
from ..audit import record
from ..forms import AttendanceSessionForm
from ..models import AttendanceRecord, AttendanceSession, Course

STATUSES = dict(AttendanceRecord.STATUS)


@login_required
@staff_required
def attendance_sessions(request, course_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    form = AttendanceSessionForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        session = form.save(commit=False)
        session.course = course
        session.created_by = request.user
        session.save()
        record(request, "attendance_session", f"{course.code}: {session.title}")
        return redirect("attendance_mark", session_id=session.id)
    return render(request, "lms/attendance_sessions.html", {"course": course, "form": form})


@login_required
@staff_required
def attendance_mark(request, session_id):
    session = get_object_or_404(AttendanceSession, pk=session_id)
    require_teacher(request.user, session.course)
    students = [e.student for e in session.course.enrolments.select_related("student")]

    if request.method == "POST":
        for student in students:
            status = request.POST.get(f"status_{student.id}")
            if status not in STATUSES:  # allow-list, a tampered value becomes "present"
                status = AttendanceRecord.PRESENT
            AttendanceRecord.objects.update_or_create(session=session, student=student, defaults={"status": status})
        record(request, "attendance_mark", f"{session.course.code}: {session.title}")
        messages.success(request, "Attendance saved.")
        return redirect("attendance_sessions", course_id=session.course.id)

    marked = {r.student_id: r.status for r in session.records.all()}
    rows = [(s, marked.get(s.id, AttendanceRecord.PRESENT)) for s in students]
    return render(request, "lms/attendance_mark.html", {"session": session, "rows": rows})


@login_required
def my_attendance(request):
    records = (
        AttendanceRecord.objects.filter(student=request.user)
        .select_related("session", "session__course")
        .order_by("-session__held_on")
    )
    return render(request, "lms/my_attendance.html", {"records": records})
