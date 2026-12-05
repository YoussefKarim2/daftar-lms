# Sign-up and role forms. Validation runs on the server, whatever the browser sends.

from django import forms
from django.contrib.auth.forms import UserCreationForm

from lms.forms import PlainLabels

from .models import User


class RegisterForm(PlainLabels, UserCreationForm):
    # Admin is left out on purpose, nobody can sign themselves up as one.
    role = forms.ChoiceField(
        choices=[(User.STUDENT, "Student"), (User.INSTRUCTOR, "Teacher")],
        widget=forms.RadioSelect,
        initial=User.STUDENT,
        required=False,
        label="I am a",
    )

    class Meta:
        model = User
        fields = ["role", "username", "first_name", "last_name", "email", "university_id", "national_id"]
        widgets = {"national_id": forms.TextInput(attrs={"maxlength": 14, "inputmode": "numeric"})}
        labels = {"university_id": "University ID", "national_id": "National ID"}

    def clean_role(self):
        return self.cleaned_data["role"] or User.STUDENT

    def clean_national_id(self):
        value = self.cleaned_data["national_id"].strip()
        if value and not (value.isdigit() and len(value) == 14):
            raise forms.ValidationError("A national ID is exactly 14 digits.")
        return value


class RoleForm(PlainLabels, forms.ModelForm):
    class Meta:
        model = User
        fields = ["role", "is_active"]
