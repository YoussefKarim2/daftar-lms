from django import forms

from .models import Announcement, AttendanceSession, Course, Grade, Material, Question, Quiz

# Input validation follows the OWASP cheat sheet: allow-list what is accepted
# and reject the rest, rather than trying to list every bad input.
ALLOWED_UPLOAD_TYPES = {"application/pdf", "image/png", "image/jpeg", "text/plain"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


DUE_WIDGET = forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M")


class CourseForm(forms.ModelForm):
    class Meta:
        model = Course
        fields = ["code", "title"]

    def clean_code(self):
        code = self.cleaned_data["code"].strip().upper()
        if not code.isalnum():
            raise forms.ValidationError("Use letters and digits only, for example KH6000.")
        return code


class AnnouncementForm(forms.ModelForm):
    class Meta:
        model = Announcement
        fields = ["title", "body", "due_at"]
        widgets = {"due_at": DUE_WIDGET}
        labels = {"due_at": "Due date (optional)"}


class MaterialForm(forms.ModelForm):
    class Meta:
        model = Material
        fields = ["title", "file"]

    def clean_file(self):
        upload = self.cleaned_data["file"]
        if upload.size > MAX_UPLOAD_BYTES:
            raise forms.ValidationError("File must be 10 MB or smaller.")
        if upload.content_type not in ALLOWED_UPLOAD_TYPES:
            raise forms.ValidationError("Allowed types: PDF, PNG, JPEG, TXT.")
        return upload


class GradeForm(forms.ModelForm):
    class Meta:
        model = Grade
        fields = ["score", "feedback"]

    def clean_score(self):
        score = self.cleaned_data["score"]
        if not 0 <= score <= 100:
            raise forms.ValidationError("Score must be between 0 and 100.")
        return score


class AttendanceSessionForm(forms.ModelForm):
    class Meta:
        model = AttendanceSession
        fields = ["title", "held_on"]
        widgets = {"held_on": forms.DateInput(attrs={"type": "date"})}


class QuizForm(forms.ModelForm):
    class Meta:
        model = Quiz
        fields = ["title", "is_open", "due_at"]
        widgets = {"due_at": DUE_WIDGET}
        labels = {"due_at": "Closes at (optional)"}


class QuestionForm(forms.ModelForm):
    class Meta:
        model = Question
        fields = ["text", "option_a", "option_b", "option_c", "option_d", "correct"]
