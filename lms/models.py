# Database tables for courses, coursework, grades, attendance, quizzes,
# notifications and the audit log.

import hashlib
import os
import uuid

from django.conf import settings
from django.db import models, transaction
from django.utils import timezone


def random_name(folder, filename):
    # Stored under a random UUID name, so an uploader cannot pick or guess the path (M02-02).
    return f"{folder}/{uuid.uuid4().hex}{os.path.splitext(filename)[1].lower()}"


def material_path(instance, filename):
    return random_name("materials", filename)


def submission_path(instance, filename):
    return random_name("submissions", filename)


class Course(models.Model):
    code = models.CharField(max_length=12, unique=True)
    title = models.CharField(max_length=120)
    instructor = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="courses_taught"
    )

    def __str__(self):
        return f"{self.code} {self.title}"

    def tone(self):
        # Picks one of six banner colours in style.css, so each course keeps its colour.
        return f"tone-{self.id % 6}"


class Enrolment(models.Model):
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="enrolments")
    student = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="enrolments"
    )
    enrolled_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["course", "student"], name="one_enrolment_per_course")
        ]


class Announcement(models.Model):
    kind = "Announcement"
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="announcements")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    title = models.CharField(max_length=120)
    body = models.TextField(max_length=4000)
    due_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class Material(models.Model):
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="materials")
    title = models.CharField(max_length=120)
    file = models.FileField(upload_to=material_path)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    uploaded_at = models.DateTimeField(auto_now_add=True)


class Grade(models.Model):
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="grades")
    student = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="grades"
    )
    DRAFT, SUBMITTED, APPROVED, PUBLISHED = "draft", "submitted", "approved", "published"
    STATUS = [(DRAFT, "Draft"), (SUBMITTED, "Submitted for approval"), (APPROVED, "Approved and locked"), (PUBLISHED, "Published")]

    score = models.DecimalField(max_digits=5, decimal_places=2)
    feedback = models.TextField(max_length=1000, blank=True)
    graded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="grades_given"
    )
    status = models.CharField(max_length=10, choices=STATUS, default=DRAFT)
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="grades_approved"
    )
    # Bumped on every save. A form carries the version it was opened with, so two
    # people editing the same grade cannot silently overwrite each other (M03-04).
    version = models.PositiveIntegerField(default=1)
    updated_at = models.DateTimeField(auto_now=True)

    def editable(self):
        return self.status in (self.DRAFT, self.SUBMITTED)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["course", "student"], name="one_grade_per_course")
        ]


class AuditEvent(models.Model):
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="audit_events"
    )
    role = models.CharField(max_length=20, blank=True)
    action = models.CharField(max_length=60)
    outcome = models.CharField(max_length=10, default="success")
    detail = models.CharField(max_length=500, blank=True)
    ip_address = models.GenericIPAddressField(null=True)
    created_at = models.DateTimeField(default=timezone.now)
    # Hash chain: each event stores sha256(previous hash + its own fields). Editing or
    # deleting a row directly in the database breaks every hash after it, and
    # "manage.py verify_audit" reports where (tamper-evident log, SRS M10-01).
    entry_hash = models.CharField(max_length=64, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def compute_hash(self, previous):
        fields = [previous, self.created_at.isoformat(), str(self.actor_id), self.role, self.action,
                  self.outcome, self.detail, str(self.ip_address)]
        return hashlib.sha256("|".join(fields).encode()).hexdigest()

    # Append-only: the app can add events but never edit or remove one.
    def save(self, *args, **kwargs):
        if self.pk:
            raise PermissionError("Audit events cannot be changed.")
        with transaction.atomic():
            last = AuditEvent.objects.select_for_update().order_by("-pk").first()
            self.entry_hash = self.compute_hash(last.entry_hash if last else "")
            super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionError("Audit events cannot be deleted.")

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.action}"


class SignedTranscript(models.Model):
    # One issued transcript (SRS M04-02). The id is a random UUID because it is also the
    # verification link: whoever holds the paper copy can check it, nobody can guess others.
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="transcripts")
    payload = models.TextField()  # the exact signed text (canonical JSON)
    signature = models.CharField(max_length=100)
    issued_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-issued_at"]


class LoginAttempt(models.Model):
    username = models.CharField(max_length=150)
    ip_address = models.GenericIPAddressField(null=True)
    successful = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [models.Index(fields=["username", "created_at"])]


class AttendanceSession(models.Model):
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="sessions")
    title = models.CharField(max_length=120)
    held_on = models.DateField()
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)

    class Meta:
        ordering = ["-held_on"]

    def __str__(self):
        return f"{self.course.code} {self.title} ({self.held_on})"


class AttendanceRecord(models.Model):
    PRESENT = "present"
    ABSENT = "absent"
    LATE = "late"
    STATUS = [(PRESENT, "Present"), (ABSENT, "Absent"), (LATE, "Late")]

    session = models.ForeignKey(AttendanceSession, on_delete=models.CASCADE, related_name="records")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    status = models.CharField(max_length=10, choices=STATUS, default=PRESENT)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["session", "student"], name="one_record_per_session")
        ]


class Quiz(models.Model):
    kind = "Quiz"
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="quizzes")
    title = models.CharField(max_length=120)
    is_open = models.BooleanField(default=True)
    due_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)

    def __str__(self):
        return f"{self.course.code}: {self.title}"

    def past_due(self):
        return self.due_at is not None and self.due_at < timezone.now()


class Question(models.Model):
    quiz = models.ForeignKey(Quiz, on_delete=models.CASCADE, related_name="questions")
    text = models.CharField(max_length=300)
    option_a = models.CharField(max_length=120)
    option_b = models.CharField(max_length=120)
    option_c = models.CharField(max_length=120, blank=True)
    option_d = models.CharField(max_length=120, blank=True)
    correct = models.CharField(max_length=1, choices=[("a", "A"), ("b", "B"), ("c", "C"), ("d", "D")])


class QuizAttempt(models.Model):
    quiz = models.ForeignKey(Quiz, on_delete=models.CASCADE, related_name="attempts")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    score = models.PositiveIntegerField(default=0)
    total = models.PositiveIntegerField(default=0)
    taken_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["quiz", "student"], name="one_attempt_per_quiz")
        ]


class Notification(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="notifications"
    )
    message = models.CharField(max_length=200)
    link = models.CharField(max_length=200, blank=True)
    is_read = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class Assignment(models.Model):
    kind = "Assignment"
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="assignments")
    title = models.CharField(max_length=120)
    instructions = models.TextField(max_length=4000, blank=True)
    due_at = models.DateTimeField()
    max_score = models.PositiveIntegerField(default=100)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["due_at"]

    def __str__(self):
        return f"{self.course.code}: {self.title}"

    def past_due(self):
        return self.due_at < timezone.now()


class Submission(models.Model):
    assignment = models.ForeignKey(Assignment, on_delete=models.CASCADE, related_name="submissions")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="submissions")
    file = models.FileField(upload_to=submission_path, blank=True)
    text = models.TextField(max_length=4000, blank=True)
    submitted_at = models.DateTimeField(default=timezone.now)
    score = models.PositiveIntegerField(null=True, blank=True)
    feedback = models.TextField(max_length=2000, blank=True)
    graded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["submitted_at"]
        constraints = [
            models.UniqueConstraint(fields=["assignment", "student"], name="one_submission_per_assignment")
        ]

    def is_late(self):
        return self.submitted_at > self.assignment.due_at
