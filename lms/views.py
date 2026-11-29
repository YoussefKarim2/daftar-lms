import bleach
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render

from accounts.models import User
from accounts.permissions import admin_required, staff_required

from .audit import record
from .forms import AnnouncementForm, GradeForm, MaterialForm
from .models import AuditEvent, Course, Enrolment, Grade

ALLOWED_TAGS = ["p", "br", "strong", "em", "ul", "ol", "li", "a", "code"]
ALLOWED_ATTRS = {"a": ["href", "title"]}


def teaches(user, course):
    return user.role == User.ADMIN or course.instructor_id == user.id


@login_required
def dashboard(request):
    user = request.user
    if user.role == User.STUDENT:
        courses = Course.objects.filter(enrolments__student=user)
    elif user.role == User.INSTRUCTOR:
        courses = user.courses_taught.all()
    else:
        courses = Course.objects.all()
    return render(request, "lms/dashboard.html", {"courses": courses})


@login_required
def course_list(request):
    return render(request, "lms/course_list.html", {"courses": Course.objects.order_by("code")})


@login_required
def course_detail(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    enrolled = course.enrolments.filter(student=request.user).exists()
    if request.user.role == User.STUDENT and not enrolled:
        pass
    return render(request, "lms/course_detail.html", {"course": course, "enrolled": enrolled})


@login_required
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
    course = get_object_or_404(Course, pk=course_id)
    if not teaches(request.user, course):
        raise PermissionDenied("You do not teach this course.")
    form = AnnouncementForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        announcement = form.save(commit=False)
        announcement.course = course
        announcement.author = request.user
        announcement.body = bleach.clean(announcement.body, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)
        announcement.save()
        record(request, "announcement_new", f"{course.code}: {announcement.title}")
        return redirect("course_detail", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"New announcement for {course.code}"})


@login_required
@staff_required
def material_new(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not teaches(request.user, course):
        raise PermissionDenied("You do not teach this course.")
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
def my_grades(request):
    grades = Grade.objects.filter(student=request.user).select_related("course")
    return render(request, "lms/my_grades.html", {"grades": grades})


@login_required
def grade_detail(request, grade_id):
    grade = get_object_or_404(Grade, pk=grade_id)
    if grade.student_id != request.user.id and not teaches(request.user, grade.course):
        raise PermissionDenied("You may only view your own grade.")
    return render(request, "lms/grade_detail.html", {"grade": grade})


@login_required
@staff_required
def gradebook(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not teaches(request.user, course):
        raise PermissionDenied("You do not teach this course.")
    rows = []
    for enrolment in course.enrolments.select_related("student"):
        grade = Grade.objects.filter(course=course, student=enrolment.student).first()
        rows.append((enrolment.student, grade))
    return render(request, "lms/gradebook.html", {"course": course, "rows": rows})


@login_required
@staff_required
def grade_edit(request, course_id, student_id):
    course = get_object_or_404(Course, pk=course_id)
    if not teaches(request.user, course):
        raise PermissionDenied("You do not teach this course.")
    student = get_object_or_404(User, pk=student_id, role=User.STUDENT)
    grade = Grade.objects.filter(course=course, student=student).first()
    form = GradeForm(request.POST or None, instance=grade)
    if request.method == "POST" and form.is_valid():
        grade = form.save(commit=False)
        grade.course = course
        grade.student = student
        grade.graded_by = request.user
        grade.save()
        record(request, "grade_edit", f"{course.code}: {student.university_id} = {grade.score}")
        return redirect("gradebook", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Grade for {student} in {course.code}"})


@login_required
@staff_required
def student_search(request):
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
