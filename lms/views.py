from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import connection
from django.shortcuts import get_object_or_404, redirect, render

from accounts.models import User

from .forms import AnnouncementForm, GradeForm, MaterialForm
from .models import Course, Enrolment, Grade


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
    return render(request, "lms/course_detail.html", {"course": course, "enrolled": enrolled})


@login_required
def enrol(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if request.method == "POST":
        Enrolment.objects.get_or_create(course=course, student=request.user)
        messages.success(request, f"Enrolled in {course.code}.")
    return redirect("course_detail", course_id=course.id)


@login_required
def announcement_new(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    form = AnnouncementForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        announcement = form.save(commit=False)
        announcement.course = course
        announcement.author = request.user
        announcement.save()
        return redirect("course_detail", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"New announcement for {course.code}"})


@login_required
def material_new(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    form = MaterialForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        material = form.save(commit=False)
        material.course = course
        material.uploaded_by = request.user
        material.save()
        return redirect("course_detail", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Upload material for {course.code}"})


@login_required
def my_grades(request):
    grades = Grade.objects.filter(student=request.user).select_related("course")
    return render(request, "lms/my_grades.html", {"grades": grades})


@login_required
def grade_detail(request, grade_id):
    grade = get_object_or_404(Grade, pk=grade_id)
    return render(request, "lms/grade_detail.html", {"grade": grade})


@login_required
def gradebook(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    rows = []
    for enrolment in course.enrolments.select_related("student"):
        grade = Grade.objects.filter(course=course, student=enrolment.student).first()
        rows.append((enrolment.student, grade))
    return render(request, "lms/gradebook.html", {"course": course, "rows": rows})


@login_required
def grade_edit(request, course_id, student_id):
    course = get_object_or_404(Course, pk=course_id)
    student = get_object_or_404(User, pk=student_id)
    grade = Grade.objects.filter(course=course, student=student).first()
    form = GradeForm(request.POST or None, instance=grade)
    if request.method == "POST" and form.is_valid():
        grade = form.save(commit=False)
        grade.course = course
        grade.student = student
        grade.graded_by = request.user
        grade.save()
        return redirect("gradebook", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Grade for {student} in {course.code}"})


@login_required
def student_search(request):
    query = request.GET.get("q", "")
    results = []
    if query:
        sql = (
            "SELECT university_id, first_name, last_name, email FROM accounts_user "
            "WHERE role = 'student' AND last_name LIKE '%" + query + "%'"
        )
        with connection.cursor() as cursor:
            cursor.execute(sql)
            results = cursor.fetchall()
    return render(request, "lms/student_search.html", {"query": query, "results": results})
