from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render

from accounts.models import User
from accounts.permissions import admin_required, staff_required

from ..access import require_teacher, teaches
from ..audit import record
from ..forms import GradeForm
from ..models import AuditEvent, Course, Grade, Submission
from ..notify import notify


@login_required
def my_grades(request):
    grades = Grade.objects.filter(student=request.user).select_related("course")
    return render(request, "lms/my_grades.html", {"grades": grades})


@login_required
def grade_detail(request, grade_id):
    # IDOR check: /grades/5/ only opens for the owner or the course teacher.
    grade = get_object_or_404(Grade, pk=grade_id)
    if grade.student_id != request.user.id and not teaches(request.user, grade.course):
        raise PermissionDenied("You may only view your own grade.")
    return render(request, "lms/grade_detail.html", {"grade": grade})


@login_required
@staff_required
def gradebook(request, course_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    # Like Moodle's grader report: one column per assignment, then the course grade.
    assignments = list(course.assignments.all())
    marks = {(s.student_id, s.assignment_id): s.score for s in Submission.objects.filter(assignment__course=course)}
    rows = []
    for enrolment in course.enrolments.select_related("student"):
        student = enrolment.student
        grade = Grade.objects.filter(course=course, student=student).first()
        rows.append((student, [marks.get((student.id, a.id)) for a in assignments], grade))
    return render(request, "lms/gradebook.html", {"course": course, "rows": rows, "assignments": assignments})


@login_required
@staff_required
def grade_edit(request, course_id, student_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    student = get_object_or_404(User, pk=student_id, role=User.STUDENT)
    grade = Grade.objects.filter(course=course, student=student).first()
    form = GradeForm(request.POST or None, instance=grade)
    if request.method == "POST" and form.is_valid():
        grade = form.save(commit=False)
        grade.course = course
        grade.student = student
        grade.graded_by = request.user
        grade.save()
        # Integrity: every grade change is logged with who did it.
        record(request, "grade_edit", f"{course.code}: {student.university_id} = {grade.score}")
        notify([student], f"{course.code}: your grade has been updated", "/grades/")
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
        results = User.objects.filter(role=User.STUDENT, last_name__icontains=query).values_list(
            "university_id", "first_name", "last_name", "email"
        )
    return render(request, "lms/student_search.html", {"query": query, "results": results})


@login_required
@admin_required
def audit_log(request):
    events = AuditEvent.objects.select_related("actor")[:200]
    return render(request, "lms/audit_log.html", {"events": events})
