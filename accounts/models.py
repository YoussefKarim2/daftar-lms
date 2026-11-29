from django.contrib.auth.models import AbstractUser
from django.db import models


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
    national_id = models.CharField(max_length=14, blank=True)

    def __str__(self):
        return f"{self.get_full_name() or self.username} ({self.university_id})"
