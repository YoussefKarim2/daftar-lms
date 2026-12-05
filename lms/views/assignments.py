# Assignments: create, submit work, mark and download submissions.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import FileResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from accounts.models import User
from accounts.permissions import staff_required

from ..access import can_view_course, require_teacher, teaches
from ..audit import record
from ..forms import AssignmentForm, SubmissionForm, SubmissionGradeForm
from ..models import Assignment, Course, Submission
from ..notify import enrolled_students, notify


@login_required
def assignment_list(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not can_view_course(request.user, course):
        raise PermissionDenied("Enrol in the course to see its assignments.")
    mine = {s.assignment_id: s for s in Submission.objects.filter(student=request.user, assignment__course=course)}
    rows = [(a, mine.get(a.id)) for a in course.assignments.all()]
    return render(request, "lms/assignment_list.html", {
        "course": course, "rows": rows, "is_teacher": teaches(request.user, course),
    })


@login_required
@staff_required
def assignment_create(request, course_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    form = AssignmentForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        assignment = form.save(commit=False)
        assignment.course = course
        assignment.created_by = request.user
        assignment.save()
        record(request, "assignment_new", f"{course.code}: {assignment.title}")
        notify(enrolled_students(course), f'{course.code}: new assignment "{assignment.title}"', f"/assignments/{assignment.id}/")
        return redirect("assignment_detail", assignment_id=assignment.id)
    return render(request, "lms/form.html", {"form": form, "title": f"New assignment for {course.code}"})


@login_required
def assignment_detail(request, assignment_id):
    assignment = get_object_or_404(Assignment, pk=assignment_id)
    course = assignment.course
    if not can_view_course(request.user, course):
        raise PermissionDenied("Enrol in the course to see this assignment.")

    if teaches(request.user, course):
        done = {s.student_id: s for s in assignment.submissions.select_related("student")}
        rows = [(student, done.get(student.id)) for student in enrolled_students(course)]
        return render(request, "lms/assignment_detail.html", {"assignment": assignment, "rows": rows, "is_teacher": True})

    submission = Submission.objects.filter(assignment=assignment, student=request.user).first()
    locked = submission is not None and submission.score is not None
    form = None
    if request.user.role == User.STUDENT and not locked:
        form = SubmissionForm(request.POST or None, request.FILES or None, instance=submission)
        if request.method == "POST" and form.is_valid():
            submission = form.save(commit=False)
            submission.assignment = assignment
            submission.student = request.user
            submission.submitted_at = timezone.now()
            submission.save()
            record(request, "submission", f"{course.code}: {assignment.title}")
            messages.success(request, "Submitted. You can change it until it is marked.")
            return redirect("assignment_detail", assignment_id=assignment.id)
    return render(request, "lms/assignment_detail.html", {"assignment": assignment, "submission": submission, "form": form})


@login_required
@staff_required
def submission_grade(request, submission_id):
    submission = get_object_or_404(Submission.objects.select_related("assignment__course", "student"), pk=submission_id)
    course = require_teacher(request.user, submission.assignment.course)
    form = SubmissionGradeForm(request.POST or None, instance=submission)
    if request.method == "POST" and form.is_valid():
        submission = form.save(commit=False)
        submission.graded_by = request.user
        submission.save(update_fields=["score", "feedback", "graded_by"])
        record(request, "submission_grade", f"{course.code}: {submission.assignment.title}, {submission.student.university_id} = {submission.score}")
        notify([submission.student], f'{course.code}: "{submission.assignment.title}" has been marked', f"/assignments/{submission.assignment.id}/")
        messages.success(request, f"Saved mark for {submission.student.get_full_name()}.")
        return redirect("assignment_detail", assignment_id=submission.assignment.id)
    return render(request, "lms/submission_grade.html", {"submission": submission, "form": form})


@login_required
def submission_download(request, submission_id):
    # Only the student who handed it in and the course teacher can open the file.
    submission = get_object_or_404(Submission, pk=submission_id)
    if submission.student_id != request.user.id and not teaches(request.user, submission.assignment.course):
        raise PermissionDenied("This is not your submission.")
    if not submission.file:
        raise PermissionDenied("No file was uploaded.")
    return FileResponse(submission.file.open("rb"), as_attachment=True)
