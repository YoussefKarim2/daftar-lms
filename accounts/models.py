from django.contrib.auth.models import AbstractUser
from django.db import models

from .fields import EncryptedTextField


class User(AbstractUser):
    STUDENT = "student"
    INSTRUCTOR = "instructor"
    ADMIN = "admin"
    ROLES = [
        (STUDENT, "Student"),
        (INSTRUCTOR, "Instructor"),
        (ADMIN, "Administrator"),
    ]

    role = models.CharField(max_length=20, choices=ROLES, default=STUDENT)
    university_id = models.CharField(max_length=20, unique=True)
    national_id = EncryptedTextField(blank=True)
    mfa_enabled = models.BooleanField(default=False)
    mfa_secret = models.CharField(max_length=32, blank=True)

    def staff_member(self):
        return self.role in (self.INSTRUCTOR, self.ADMIN)

    def __str__(self):
        return f"{self.get_full_name() or self.username} ({self.university_id})"
