from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import User


class RegisterForm(UserCreationForm):
    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "university_id", "national_id"]


class RoleForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ["role", "is_active"]
