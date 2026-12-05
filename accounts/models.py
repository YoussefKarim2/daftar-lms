# User accounts with a role, plus MFA recovery codes and GDPR erasure requests.

from django.contrib.auth.models import AbstractUser
from django.db import models

from security.encryption import EncryptedTextField


class User(AbstractUser):
    STUDENT = "student"
    INSTRUCTOR = "instructor"
    APPROVER = "approver"
    ADMIN = "admin"
    ROLES = [
        (STUDENT, "Student"),
        (INSTRUCTOR, "Instructor"),
        (APPROVER, "Head of Department (approver)"),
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


class RecoveryCode(models.Model):
    # Backup codes for a lost phone (SRS M01-06). Stored hashed like passwords, used once.
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="recovery_codes")
    code_hash = models.CharField(max_length=200)
    used_at = models.DateTimeField(null=True, blank=True)


class ErasureRequest(models.Model):
    # GDPR Article 17. The user asks, an admin decides, because grades may have to be
    # kept for the university's records even after the person is gone (SRS M07-04).
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="erasure_request")
    requested_at = models.DateTimeField(auto_now_add=True)
    decided_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    decided_at = models.DateTimeField(null=True, blank=True)
