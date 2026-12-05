# Course participants and per-student course report (teacher or admin only).

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render

from accounts.models import User
from accounts.permissions import staff_required

from ..access import require_manager, teaches
from ..audit import record
from ..forms import AddStudentForm
from ..models import AttendanceRecord, Course, Enrolment, Grade, QuizAttempt, Submission
from ..notify import notify


@login_required
@staff_required
def participants(request, course_id):
    course = require_manager(request.user, get_object_or_404(Course, pk=course_id))
    form = AddStudentForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        student = User.objects.filter(
            university_id=form.cleaned_data["university_id"].strip(), role=User.STUDENT, is_active=True
        ).first()
        if student is None:
            form.add_error("university_id", "No active student has that university ID.")
        else:
            Enrolment.objects.get_or_create(course=course, student=student)
            record(request, "enrol_by_teacher", f"{student.username} -> {course.code}")
            notify([student], f"You have been added to {course.code} {course.title}", f"/courses/{course.id}/")
            messages.success(request, f"{student.get_full_name()} added to {course.code}.")
            return redirect("participants", course_id=course.id)
    enrolments = course.enrolments.select_related("student").order_by("student__last_name")
    return render(request, "lms/participants.html", {
        "course": course, "enrolments": enrolments, "form": form,
        "is_teacher": teaches(request.user, course), "is_manager": True,
    })


@login_required
@staff_required
def participant_remove(request, course_id, student_id):
    course = require_manager(request.user, get_object_or_404(Course, pk=course_id))
    if request.method == "POST":
        removed, _ = Enrolment.objects.filter(course=course, student_id=student_id).delete()
        if removed:
            record(request, "unenrol_by_teacher", f"student {student_id} <- {course.code}")
            messages.success(request, "Student removed from the course.")
    return redirect("participants", course_id=course.id)


def percent(part, whole):
    return round(100 * part / whole) if whole else None


@login_required
@staff_required
def course_report(request, course_id):
    # One row per student: attendance, quiz average, assignments handed in, final grade.
    course = require_manager(request.user, get_object_or_404(Course, pk=course_id))
    sessions = course.sessions.count()
    assignments = course.assignments.count()
    rows = []
    for enrolment in course.enrolments.select_related("student"):
        student = enrolment.student
        attended = AttendanceRecord.objects.filter(
            session__course=course, student=student, status__in=[AttendanceRecord.PRESENT, AttendanceRecord.LATE]
        ).count()
        attempts = QuizAttempt.objects.filter(quiz__course=course, student=student)
        quiz_avg = percent(sum(a.score for a in attempts), sum(a.total for a in attempts))
        handed_in = Submission.objects.filter(assignment__course=course, student=student).count()
        grade = Grade.objects.filter(course=course, student=student).first()
        rows.append({
            "student": student,
            "attendance": percent(attended, sessions),
            "quiz_avg": quiz_avg,
            "handed_in": handed_in,
            "grade": grade.score if grade else None,
        })
    return render(request, "lms/course_report.html", {
        "course": course, "rows": rows, "sessions": sessions, "assignments": assignments,
        "is_teacher": teaches(request.user, course), "is_manager": True,
    })
