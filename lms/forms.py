from django import forms

from .models import Announcement, Grade, Material

ALLOWED_UPLOAD_TYPES = {"application/pdf", "image/png", "image/jpeg", "text/plain"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


class AnnouncementForm(forms.ModelForm):
    class Meta:
        model = Announcement
        fields = ["title", "body"]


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


from .models import AttendanceSession, Question, Quiz


class AttendanceSessionForm(forms.ModelForm):
    class Meta:
        model = AttendanceSession
        fields = ["title", "held_on"]
        widgets = {"held_on": forms.DateInput(attrs={"type": "date"})}


class QuizForm(forms.ModelForm):
    class Meta:
        model = Quiz
        fields = ["title", "is_open"]


class QuestionForm(forms.ModelForm):
    class Meta:
        model = Question
        fields = ["text", "option_a", "option_b", "option_c", "option_d", "correct"]
