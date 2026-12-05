# `python manage.py seed_demo` fills an empty database with the demo accounts,
# courses and grades used in testing and in the presentation (SRS reproducibility rule).

from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from accounts.mfa import new_secret
from accounts.models import User
from lms.models import (
    Announcement,
    Assignment,
    AttendanceRecord,
    AttendanceSession,
    Course,
    Enrolment,
    Grade,
    Question,
    Quiz,
    Submission,
)
from lms.notify import notify

PASSWORD = "Daftar-Demo-2026!"

PEOPLE = [
    ("admin1", "Marge", "Bouvier", User.ADMIN, "A1001", "29001011234567"),
    ("skinner", "Seymour", "Skinner", User.INSTRUCTOR, "T2001", "27503021234568"),
    ("krabappel", "Edna", "Krabappel", User.INSTRUCTOR, "T2002", "27809151234569"),
    ("frink", "John", "Frink", User.INSTRUCTOR, "T2003", "27702111234570"),
    ("hoover", "Elizabeth", "Hoover", User.INSTRUCTOR, "T2004", "27904221234571"),
    ("chalmers", "Gary", "Chalmers", User.APPROVER, "H4001", "26812031234572"),
    ("bart", "Bart", "Simpson", User.STUDENT, "S3001", "30504011234561"),
    ("lisa", "Lisa", "Simpson", User.STUDENT, "S3002", "30705091234562"),
    ("milhouse", "Milhouse", "Van Houten", User.STUDENT, "S3003", "30506121234563"),
    ("martin", "Martin", "Prince", User.STUDENT, "S3004", "30508231234564"),
    ("nelson", "Nelson", "Muntz", User.STUDENT, "S3005", "30411301234565"),
]

COURSES = [
    ("KH6000", "Security", "skinner"),
    ("KH5010", "Computer Networks", "krabappel"),
    ("KH6001", "Artificial Intelligence", "frink"),
    ("KH5020", "Database Systems", "frink"),
    ("KH4005", "Web Development", "hoover"),
    ("KH6002", "Software Project Management", "skinner"),
]

ENROLMENTS = {
    "bart": ["KH6000", "KH4005", "KH5010"],
    "lisa": ["KH6000", "KH5010", "KH6001", "KH5020"],
    "milhouse": ["KH5010", "KH4005"],
    "martin": ["KH6001", "KH5020", "KH6002"],
    "nelson": ["KH4005", "KH6002"],
}


class Command(BaseCommand):
    help = "Load demo users, courses, deadlines and grades for the coursework presentation."

    def add_arguments(self, parser):
        # On a public server use your own password, not the one in the README.
        parser.add_argument("--password", default=PASSWORD)

    def handle(self, *args, **options):
        password = options["password"]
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
                user.set_password(password)
                user.save()
            users[username] = user

        # A teacher who signed up but is still waiting for the admin, for the approval demo.
        pending, created = User.objects.get_or_create(
            username="smithers",
            defaults={"first_name": "Waylon", "last_name": "Smithers", "role": User.INSTRUCTOR,
                      "university_id": "T2005", "email": "smithers@simpsons-university.example",
                      "is_active": False, "mfa_enabled": True, "mfa_secret": new_secret()},
        )
        if created:
            pending.set_password(password)
            pending.save()
            notify([users["admin1"]], "Teacher account waiting for approval: smithers", "/accounts/users/")

        courses = {}
        for code, title, teacher in COURSES:
            courses[code], _ = Course.objects.get_or_create(
                code=code, defaults={"title": title, "instructor": users[teacher]}
            )

        for student, codes in ENROLMENTS.items():
            for code in codes:
                Enrolment.objects.get_or_create(course=courses[code], student=users[student])

        now = timezone.now()
        security = courses["KH6000"]
        announcements = [
            (security, "skinner", "Coursework report due", "Submit the security evaluation report on Moodle.", 6),
            (courses["KH5010"], "krabappel", "Lab 5 write-up", "Hand in your subnetting lab write-up.", 3),
            (courses["KH4005"], "hoover", "Portfolio site deadline", "Your personal site must be live by this date.", 10),
            (courses["KH6001"], "frink", "Model training checkpoint", "Upload your training notebook.", 12),
        ]
        for course, author, title, body, days in announcements:
            announcement, made = Announcement.objects.get_or_create(
                course=course,
                title=title,
                defaults={"author": users[author], "body": body, "due_at": now + timedelta(days=days)},
            )
            if made:
                students = [e.student for e in course.enrolments.all()]
                notify(students, f"{course.code}: new announcement \"{title}\"", f"/courses/{course.id}/")

        Grade.objects.get_or_create(
            course=security, student=users["bart"],
            defaults={"score": 52, "feedback": "Needs more evidence.", "graded_by": users["skinner"],
                      "status": Grade.PUBLISHED, "approved_by": users["chalmers"]},
        )
        Grade.objects.get_or_create(
            course=security, student=users["lisa"],
            defaults={"score": 91, "feedback": "Excellent risk analysis.", "graded_by": users["skinner"],
                      "status": Grade.PUBLISHED, "approved_by": users["chalmers"]},
        )
        # One grade waiting for the Head of Department and one still a draft, for the approval demo.
        Grade.objects.get_or_create(
            course=courses["KH6001"], student=users["martin"],
            defaults={"score": 78, "feedback": "Clear write-up.", "graded_by": users["frink"], "status": Grade.SUBMITTED},
        )
        Grade.objects.get_or_create(
            course=courses["KH5010"], student=users["milhouse"],
            defaults={"score": 64, "feedback": "Check your subnet masks.", "graded_by": users["krabappel"]},
        )

        quiz, made = Quiz.objects.get_or_create(
            course=security, title="Week 1: security basics",
            defaults={"created_by": users["skinner"], "due_at": now + timedelta(days=4)},
        )
        if made:
            Question.objects.create(
                quiz=quiz, text="Which property does hashing a password protect?",
                option_a="Confidentiality of the stored password", option_b="Network speed",
                option_c="Screen brightness", option_d="File size", correct="a",
            )
            Question.objects.create(
                quiz=quiz, text="What does a WAF mainly filter?",
                option_a="Electricity", option_b="Malicious web requests",
                option_c="Email spam", option_d="Printer jobs", correct="b",
            )

        session, made = AttendanceSession.objects.get_or_create(
            course=security, title="Lecture 1",
            defaults={"held_on": now.date() - timedelta(days=7), "created_by": users["skinner"]},
        )
        if made:
            AttendanceRecord.objects.create(session=session, student=users["bart"], status="present")
            AttendanceRecord.objects.create(session=session, student=users["lisa"], status="late")

        report, made = Assignment.objects.get_or_create(
            course=security, title="Risk assessment draft",
            defaults={"instructions": "Upload a one-page risk table for the Simpsons University LMS.",
                      "due_at": now + timedelta(days=5), "max_score": 20, "created_by": users["skinner"]},
        )
        if made:
            Submission.objects.create(assignment=report, student=users["lisa"], text="Risk table attached in the text below.")
            Submission.objects.create(assignment=report, student=users["bart"], text="Here is my draft.",
                                      score=11, feedback="Add likelihood scores.", graded_by=users["skinner"])
        Assignment.objects.get_or_create(
            course=courses["KH5010"], title="Subnetting worksheet",
            defaults={"due_at": now + timedelta(days=8), "max_score": 10, "created_by": users["krabappel"]},
        )

        self.stdout.write(f"Demo data loaded. Password for every demo account: {password}")
