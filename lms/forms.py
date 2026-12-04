from django import forms
from django.core.files.uploadedfile import UploadedFile

from .models import Announcement, Assignment, AttendanceSession, Course, Grade, Material, Question, Quiz, Submission

# Input validation follows the OWASP cheat sheet: allow-list what is accepted
# and reject the rest, rather than trying to list every bad input.
ALLOWED_UPLOAD_TYPES = {"application/pdf", "image/png", "image/jpeg", "text/plain"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


class PlainLabels:
    # Labels read "Title", not "Title:".
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("label_suffix", "")
        super().__init__(*args, **kwargs)


def check_upload(upload):
    if upload.size > MAX_UPLOAD_BYTES:
        raise forms.ValidationError("File must be 10 MB or smaller.")
    if upload.content_type not in ALLOWED_UPLOAD_TYPES:
        raise forms.ValidationError("Allowed types: PDF, PNG, JPEG, TXT.")
    return upload


DUE_WIDGET = forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M")


class CourseForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Course
        fields = ["code", "title"]

    def clean_code(self):
        code = self.cleaned_data["code"].strip().upper()
        if not code.isalnum():
            raise forms.ValidationError("Use letters and digits only, for example KH6000.")
        return code


class AnnouncementForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Announcement
        fields = ["title", "body", "due_at"]
        widgets = {"due_at": DUE_WIDGET}
        labels = {"due_at": "Due date (optional)"}


class MaterialForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Material
        fields = ["title", "file"]

    def clean_file(self):
        return check_upload(self.cleaned_data["file"])


class GradeForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Grade
        fields = ["score", "feedback"]

    def clean_score(self):
        score = self.cleaned_data["score"]
        if not 0 <= score <= 100:
            raise forms.ValidationError("Score must be between 0 and 100.")
        return score


class AttendanceSessionForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = AttendanceSession
        fields = ["title", "held_on"]
        widgets = {"held_on": forms.DateInput(attrs={"type": "date"})}


class QuizForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Quiz
        fields = ["title", "is_open", "due_at"]
        widgets = {"due_at": DUE_WIDGET}
        labels = {"due_at": "Closes at (optional)"}


class QuestionForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Question
        fields = ["text", "option_a", "option_b", "option_c", "option_d", "correct"]


class AssignmentForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Assignment
        fields = ["title", "instructions", "due_at", "max_score"]
        widgets = {"due_at": DUE_WIDGET}
        labels = {"due_at": "Due date", "max_score": "Marks out of"}


class SubmissionForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Submission
        fields = ["file", "text"]
        labels = {"file": "Upload your work", "text": "Or type your answer"}

    def clean_file(self):
        upload = self.cleaned_data["file"]
        # Only a new upload is checked; a file kept from an earlier submit already passed.
        if isinstance(upload, UploadedFile):
            check_upload(upload)
        return upload

    def clean(self):
        data = super().clean()
        if not data.get("file") and not data.get("text", "").strip():
            raise forms.ValidationError("Upload a file or type an answer.")
        return data


class SubmissionGradeForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Submission
        fields = ["score", "feedback"]

    def clean_score(self):
        score = self.cleaned_data["score"]
        top = self.instance.assignment.max_score
        if score is None or not 0 <= score <= top:
            raise forms.ValidationError(f"Score must be between 0 and {top}.")
        return score


class AddStudentForm(PlainLabels, forms.Form):
    university_id = forms.CharField(max_length=20, label="Student university ID")
