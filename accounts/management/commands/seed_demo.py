from django.core.management.base import BaseCommand

from accounts.models import User
from lms.models import Announcement, Course, Enrolment, Grade

PASSWORD = "Daftar-Demo-2026!"

PEOPLE = [
    ("admin1", "Marge", "Bouvier", User.ADMIN, "A1001", "29001011234567"),
    ("skinner", "Seymour", "Skinner", User.INSTRUCTOR, "T2001", "27503021234568"),
    ("krabappel", "Edna", "Krabappel", User.INSTRUCTOR, "T2002", "27809151234569"),
    ("bart", "Bart", "Simpson", User.STUDENT, "S3001", "30504011234561"),
    ("lisa", "Lisa", "Simpson", User.STUDENT, "S3002", "30705091234562"),
    ("milhouse", "Milhouse", "Van Houten", User.STUDENT, "S3003", "30506121234563"),
]


class Command(BaseCommand):
    help = "Load demo users, courses and grades for the coursework presentation."

    def handle(self, *args, **options):
        users = {}
        for username, first, last, role, uni_id, national_id in PEOPLE:
            user, created = User.objects.get_or_create(
                username=username,
                defaults={
                    "first_name": first,
                    "last_name": last,
                    "email": f"{username}@simpsons-university.example",
                    "role": role,
                    "university_id": uni_id,
                    "national_id": national_id,
                },
            )
            if created:
                user.set_password(PASSWORD)
                user.save()
            users[username] = user

        security, _ = Course.objects.get_or_create(
            code="KH6000", defaults={"title": "Security", "instructor": users["skinner"]}
        )
        networks, _ = Course.objects.get_or_create(
            code="KH5010", defaults={"title": "Computer Networks", "instructor": users["krabappel"]}
        )

        for student in ("bart", "lisa"):
            Enrolment.objects.get_or_create(course=security, student=users[student])
        for student in ("lisa", "milhouse"):
            Enrolment.objects.get_or_create(course=networks, student=users[student])

        Announcement.objects.get_or_create(
            course=security,
            title="Coursework deadline",
            defaults={"author": users["skinner"], "body": "The report is due on 13 December."},
        )
        Grade.objects.get_or_create(
            course=security, student=users["bart"],
            defaults={"score": 52, "feedback": "Needs more evidence.", "graded_by": users["skinner"]},
        )
        Grade.objects.get_or_create(
            course=security, student=users["lisa"],
            defaults={"score": 91, "feedback": "Excellent risk analysis.", "graded_by": users["skinner"]},
        )
        self.stdout.write(f"Demo data loaded. Password for every demo account: {PASSWORD}")
