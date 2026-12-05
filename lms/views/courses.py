# Courses, enrolment, materials and announcements.

from datetime import timedelta

import bleach
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.core.exceptions import PermissionDenied
from django.http import FileResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from accounts.models import User
from accounts.permissions import role_required, staff_required

from ..access import can_view_course, manages, require_teacher, teaches
from ..audit import record
from ..forms import AnnouncementForm, CourseForm, MaterialForm
from ..models import Announcement, Assignment, Course, Enrolment, Material, Quiz, Submission
from ..notify import enrolled_students, notify

# Tags a teacher may use in an announcement. Anything else, <script> included, is stripped.
ALLOWED_TAGS = ["p", "br", "strong", "em", "ul", "ol", "li", "a", "code"]
ALLOWED_ATTRS = {"a": ["href", "title"]}


@login_required
def dashboard(request):
    user = request.user
    if user.role == User.APPROVER:
        return redirect("approvals")
    if user.role == User.STUDENT:
        # tasks and done drive the progress bar on each course card.
        courses = Course.objects.filter(enrolments__student=user).annotate(
            tasks=Count("assignments", distinct=True),
            done=Count("assignments__submissions", filter=Q(assignments__submissions__student=user), distinct=True),
        )
    elif user.role == User.INSTRUCTOR:
        courses = user.courses_taught.all()
    else:
        courses = Course.objects.all()

    now = timezone.now()
    next_two_weeks = (now, now + timedelta(days=14))
    upcoming = []
    for model in (Announcement, Quiz, Assignment):
        upcoming += model.objects.filter(course__in=courses, due_at__range=next_two_weeks).select_related("course")
    upcoming.sort(key=lambda item: item.due_at)

    context = {"courses": courses, "upcoming": upcoming, "recent": user.notifications.all()[:5]}
    if user.staff_member():
        to_grade = Submission.objects.filter(assignment__course__in=courses, score__isnull=True)
        context.update({
            "courses": courses.annotate(students=Count("enrolments", distinct=True), tasks=Count("assignments", distinct=True)),
            "to_grade": to_grade.select_related("assignment__course", "student")[:8],
            "to_grade_count": to_grade.count(),
            "student_count": Enrolment.objects.filter(course__in=courses).values("student").distinct().count(),
        })
        return render(request, "lms/dashboard_teacher.html", context)
    return render(request, "lms/dashboard.html", context)


@login_required
def course_list(request):
    courses = Course.objects.select_related("instructor").annotate(students=Count("enrolments")).order_by("code")
    return render(request, "lms/course_list.html", {"courses": courses})


@login_required
@staff_required
def course_create(request):
    form = CourseForm(request.POST or None, user=request.user)
    if request.method == "POST" and form.is_valid():
        course = form.save(commit=False)
        if request.user.role == User.INSTRUCTOR:
            course.instructor = request.user
        course.save()
        record(request, "course_create", course.code)
        messages.success(request, f"{course.code} created.")
        return redirect("course_detail", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": "Create a course"})


@login_required
def course_detail(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    return render(request, "lms/course_detail.html", {
        "course": course,
        "enrolled": course.enrolments.filter(student=request.user).exists(),
        "can_view": can_view_course(request.user, course),
        "is_teacher": teaches(request.user, course),
        "is_manager": manages(request.user, course),
    })


@login_required
@role_required(User.STUDENT)
def enrol(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if request.method == "POST":
        Enrolment.objects.get_or_create(course=course, student=request.user)
        record(request, "enrol", f"{request.user.username} -> {course.code}")
        messages.success(request, f"Enrolled in {course.code}.")
    return redirect("course_detail", course_id=course.id)


@login_required
@staff_required
def announcement_new(request, course_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    form = AnnouncementForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        announcement = form.save(commit=False)
        announcement.course = course
        announcement.author = request.user
        announcement.body = bleach.clean(announcement.body, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)
        announcement.save()
        record(request, "announcement_new", f"{course.code}: {announcement.title}")
        notify(enrolled_students(course), f'{course.code}: new announcement "{announcement.title}"', f"/courses/{course.id}/")
        return redirect("course_detail", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"New announcement for {course.code}"})


@login_required
@staff_required
def material_new(request, course_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    form = MaterialForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        material = form.save(commit=False)
        material.course = course
        material.uploaded_by = request.user
        material.save()
        record(request, "material_new", f"{course.code}: {material.title}")
        return redirect("course_detail", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Upload material for {course.code}"})


@login_required
def material_download(request, material_id):
    # Files are not served from a public /media URL. They go through this view,
    # so the same enrolment check applies to downloads.
    material = get_object_or_404(Material, pk=material_id)
    if not can_view_course(request.user, material.course):
        raise PermissionDenied("Enrol in the course to download its materials.")
    record(request, "material_download", f"{material.course.code}: {material.title}")
    return FileResponse(material.file.open("rb"), as_attachment=True)
