# Input validation for every form, including the upload checks (SRS M02-02).

import os

from django import forms
from django.core.files.uploadedfile import UploadedFile

from accounts.models import User

from security import antivirus
from .models import Announcement, Assignment, AttendanceSession, Course, Grade, Material, Question, Quiz, Submission

# Input validation follows the OWASP cheat sheet: allow-list what is accepted
# and reject the rest, rather than trying to list every bad input.
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
# The browser's content type and the file name are both chosen by the uploader, so the
# file's first bytes decide (SRS M02-02). Each allowed type has a fixed signature.
MAGIC_BYTES = {
    ".pdf": b"%PDF-",
    ".png": b"\x89PNG\r\n\x1a\n",
    ".jpg": b"\xff\xd8\xff",
    ".jpeg": b"\xff\xd8\xff",
    ".docx": b"PK\x03\x04",  # Word files are zip archives
    ".zip": b"PK\x03\x04",
}


class PlainLabels:
    # Labels read "Title", not "Title:".
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("label_suffix", "")
        super().__init__(*args, **kwargs)


def check_upload(upload):
    if upload.size > MAX_UPLOAD_BYTES:
        raise forms.ValidationError("File must be 10 MB or smaller.")
    extension = os.path.splitext(upload.name)[1].lower()
    head = upload.read(2048)
    upload.seek(0)
    if extension == ".txt":
        # Plain text has no signature: it must decode as UTF-8 and hold no NUL bytes.
        try:
            head.decode("utf-8")
        except UnicodeDecodeError:
            raise forms.ValidationError("That .txt file is not plain text.")
        if b"\x00" in head:
            raise forms.ValidationError("That .txt file is not plain text.")
    elif extension not in MAGIC_BYTES:
        raise forms.ValidationError("Allowed types: PDF, DOCX, ZIP, PNG, JPEG, TXT.")
    elif not head.startswith(MAGIC_BYTES[extension]):
        raise forms.ValidationError(f"The file's contents do not match a {extension} file.")
    try:
        signature = antivirus.scan(upload)
    except antivirus.ScannerUnavailable:
        # Fail closed: no file reaches a teacher without a scan.
        raise forms.ValidationError("The virus scanner is not available. Try again in a few minutes.")
    if signature:
        antivirus.quarantine(upload, signature)
        raise forms.ValidationError("This file contains malware and has been quarantined.")
    return upload


DUE_WIDGET = forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M")


class CourseForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = Course
        fields = ["code", "title", "instructor"]

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        # An admin sets up the course for a lecturer; a lecturer always teaches their own.
        if user is not None and user.role == User.ADMIN:
            self.fields["instructor"].queryset = User.objects.filter(role=User.INSTRUCTOR, is_active=True)
        else:
            del self.fields["instructor"]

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
    version = forms.IntegerField(widget=forms.HiddenInput, required=False)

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
