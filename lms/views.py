from datetime import timedelta

import bleach
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import FileResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from accounts.models import User
from accounts.permissions import admin_required, role_required, staff_required

from .audit import record
from .forms import (
    AnnouncementForm,
    AttendanceSessionForm,
    CourseForm,
    GradeForm,
    MaterialForm,
    QuestionForm,
    QuizForm,
)
from .models import (
    Announcement,
    AttendanceRecord,
    AttendanceSession,
    AuditEvent,
    Course,
    Enrolment,
    Grade,
    Material,
    Quiz,
    QuizAttempt,
)
from .notify import enrolled_students, notify

ALLOWED_TAGS = ["p", "br", "strong", "em", "ul", "ol", "li", "a", "code"]
ALLOWED_ATTRS = {"a": ["href", "title"]}


def teaches(user, course):
    return user.role == User.ADMIN or course.instructor_id == user.id


def can_view_course(user, course):
    return teaches(user, course) or course.enrolments.filter(student=user).exists()


@login_required
def dashboard(request):
    user = request.user
    if user.role == User.STUDENT:
        courses = Course.objects.filter(enrolments__student=user)
    elif user.role == User.INSTRUCTOR:
        courses = user.courses_taught.all()
    else:
        courses = Course.objects.all()
    now = timezone.now()
    soon = now + timedelta(days=14)
    upcoming = sorted(
        list(Announcement.objects.filter(course__in=courses, due_at__range=(now, soon)).select_related("course"))
        + list(Quiz.objects.filter(course__in=courses, due_at__range=(now, soon)).select_related("course")),
        key=lambda item: item.due_at,
    )
    recent = request.user.notifications.all()[:5]
    return render(
        request, "lms/dashboard.html", {"courses": courses, "upcoming": upcoming, "recent": recent}
    )


@login_required
def course_list(request):
    return render(request, "lms/course_list.html", {"courses": Course.objects.order_by("code")})


@login_required
@staff_required
def course_create(request):
    form = CourseForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        course = form.save(commit=False)
        course.instructor = request.user
        course.save()
        record(request, "course_create", course.code)
        messages.success(request, f"{course.code} created.")
        return redirect("course_detail", course_id=course.id)
    return render(request, "lms/form.html", {"form": form, "title": "Create a course"})


@login_required
def course_detail(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    enrolled = course.enrolments.filter(student=request.user).exists()
    return render(
        request,
        "lms/course_detail.html",
        {
            "course": course,
            "enrolled": enrolled,
            "can_view": can_view_course(request.user, course),
            "is_teacher": teaches(request.user, course),
        },
    )


@login_required
def material_download(request, material_id):
    material = get_object_or_404(Material, pk=material_id)
    if not can_view_course(request.user, material.course):
        raise PermissionDenied("Enrol in the course to download its materials.")
    record(request, "material_download", f"{material.course.code}: {material.title}")
    return FileResponse(material.file.open("rb"), as_attachment=True)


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
        notify(
            enrolled_students(course),
            f"{course.code}: new announcement \"{announcement.title}\"",
            f"/courses/{course.id}/",
        )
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
        notify([student], f"{course.code}: your grade has been updated", "/grades/")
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


@login_required
@staff_required
def attendance_sessions(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not teaches(request.user, course):
        raise PermissionDenied("You do not teach this course.")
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
    if not teaches(request.user, session.course):
        raise PermissionDenied("You do not teach this course.")
    students = [e.student for e in session.course.enrolments.select_related("student")]
    if request.method == "POST":
        for student in students:
            status = request.POST.get(f"status_{student.id}", AttendanceRecord.PRESENT)
            if status not in dict(AttendanceRecord.STATUS):
                status = AttendanceRecord.PRESENT
            AttendanceRecord.objects.update_or_create(
                session=session, student=student, defaults={"status": status}
            )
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


@login_required
def quiz_list(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not can_view_course(request.user, course):
        raise PermissionDenied("Enrol in the course to see its quizzes.")
    quizzes = course.quizzes.all()
    taken = set(
        QuizAttempt.objects.filter(student=request.user, quiz__course=course).values_list(
            "quiz_id", flat=True
        )
    )
    return render(request, "lms/quiz_list.html", {"course": course, "quizzes": quizzes, "taken": taken})


@login_required
@staff_required
def quiz_create(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not teaches(request.user, course):
        raise PermissionDenied("You do not teach this course.")
    form = QuizForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        quiz = form.save(commit=False)
        quiz.course = course
        quiz.created_by = request.user
        quiz.save()
        notify(enrolled_students(course), f"{course.code}: new quiz \"{quiz.title}\"", f"/courses/{course.id}/quizzes/")
        return redirect("question_add", quiz_id=quiz.id)
    return render(request, "lms/form.html", {"form": form, "title": f"New quiz for {course.code}"})


@login_required
@staff_required
def question_add(request, quiz_id):
    quiz = get_object_or_404(Quiz, pk=quiz_id)
    if not teaches(request.user, quiz.course):
        raise PermissionDenied("You do not teach this course.")
    form = QuestionForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        question = form.save(commit=False)
        question.quiz = quiz
        question.save()
        messages.success(request, "Question added. Add another or go back to the course.")
        return redirect("question_add", quiz_id=quiz.id)
    return render(request, "lms/question_add.html", {"quiz": quiz, "form": form})


@login_required
def quiz_take(request, quiz_id):
    quiz = get_object_or_404(Quiz, pk=quiz_id)
    if request.user.role != User.STUDENT:
        raise PermissionDenied("Only students take quizzes.")
    if not quiz.course.enrolments.filter(student=request.user).exists():
        raise PermissionDenied("Enrol in the course first.")
    if QuizAttempt.objects.filter(quiz=quiz, student=request.user).exists():
        messages.error(request, "You have already taken this quiz.")
        return redirect("quiz_list", course_id=quiz.course.id)
    if not quiz.is_open or quiz.past_due():
        messages.error(request, "This quiz is closed.")
        return redirect("quiz_list", course_id=quiz.course.id)
    questions = list(quiz.questions.all())
    if request.method == "POST":
        score = sum(1 for q in questions if request.POST.get(f"q_{q.id}") == q.correct)
        QuizAttempt.objects.create(
            quiz=quiz, student=request.user, score=score, total=len(questions)
        )
        record(request, "quiz_attempt", f"{quiz.title}: {score}/{len(questions)}")
        return render(request, "lms/quiz_done.html", {"quiz": quiz, "score": score, "total": len(questions)})
    return render(request, "lms/quiz_take.html", {"quiz": quiz, "questions": questions})


@login_required
@staff_required
def quiz_results(request, quiz_id):
    quiz = get_object_or_404(Quiz, pk=quiz_id)
    if not teaches(request.user, quiz.course):
        raise PermissionDenied("You do not teach this course.")
    attempts = quiz.attempts.select_related("student").order_by("-score")
    return render(request, "lms/quiz_results.html", {"quiz": quiz, "attempts": attempts})


@login_required
def notifications(request):
    items = request.user.notifications.all()[:100]
    return render(request, "lms/notifications.html", {"items": items})


@login_required
def notifications_read(request):
    if request.method == "POST":
        request.user.notifications.filter(is_read=False).update(is_read=True)
    return redirect("notifications")
