from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import User


class RegisterForm(UserCreationForm):
    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "university_id", "national_id"]
        widgets = {"national_id": forms.TextInput(attrs={"maxlength": 14, "inputmode": "numeric"})}

    def clean_national_id(self):
        value = self.cleaned_data["national_id"].strip()
        if value and not (value.isdigit() and len(value) == 14):
            raise forms.ValidationError("A national ID is exactly 14 digits.")
        return value


class RoleForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ["role", "is_active"]
