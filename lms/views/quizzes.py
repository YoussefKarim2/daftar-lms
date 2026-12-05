# Quizzes: teachers build them; students take each one once, before the deadline.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render

from accounts.models import User
from accounts.permissions import staff_required

from ..access import can_view_course, require_teacher, teaches
from ..audit import record
from ..forms import QuestionForm, QuizForm
from ..models import Course, Quiz, QuizAttempt
from ..notify import enrolled_students, notify


@login_required
def quiz_list(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    if not can_view_course(request.user, course):
        raise PermissionDenied("Enrol in the course to see its quizzes.")
    taken = set(QuizAttempt.objects.filter(student=request.user, quiz__course=course).values_list("quiz_id", flat=True))
    return render(request, "lms/quiz_list.html", {
        "course": course, "quizzes": course.quizzes.all(), "taken": taken, "is_teacher": teaches(request.user, course),
    })


@login_required
@staff_required
def quiz_create(request, course_id):
    course = require_teacher(request.user, get_object_or_404(Course, pk=course_id))
    form = QuizForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        quiz = form.save(commit=False)
        quiz.course = course
        quiz.created_by = request.user
        quiz.save()
        notify(enrolled_students(course), f'{course.code}: new quiz "{quiz.title}"', f"/courses/{course.id}/quizzes/")
        return redirect("question_add", quiz_id=quiz.id)
    return render(request, "lms/form.html", {"form": form, "title": f"New quiz for {course.code}"})


@login_required
@staff_required
def question_add(request, quiz_id):
    quiz = get_object_or_404(Quiz, pk=quiz_id)
    require_teacher(request.user, quiz.course)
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
        # Marked on the server. The answers never reach the browser.
        score = sum(1 for q in questions if request.POST.get(f"q_{q.id}") == q.correct)
        QuizAttempt.objects.create(quiz=quiz, student=request.user, score=score, total=len(questions))
        record(request, "quiz_attempt", f"{quiz.title}: {score}/{len(questions)}")
        return render(request, "lms/quiz_done.html", {"quiz": quiz, "score": score, "total": len(questions)})
    return render(request, "lms/quiz_take.html", {"quiz": quiz, "questions": questions})


@login_required
@staff_required
def quiz_results(request, quiz_id):
    quiz = get_object_or_404(Quiz, pk=quiz_id)
    require_teacher(request.user, quiz.course)
    attempts = quiz.attempts.select_related("student").order_by("-score")
    return render(request, "lms/quiz_results.html", {"quiz": quiz, "attempts": attempts})
