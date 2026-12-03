import os
import subprocess
import sys
import tempfile
from datetime import timedelta

import pyotp
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from accounts.models import User
from accounts.middleware import RateLimitMiddleware
from lms.audit import client_ip
from lms.models import (
    Announcement,
    Assignment,
    AttendanceSession,
    AuditEvent,
    Course,
    Enrolment,
    Grade,
    Material,
    Notification,
    Question,
    Quiz,
    QuizAttempt,
    Submission,
)

PASSWORD = "Daftar-Test-2026!"
SECRET = pyotp.random_base32()


def sign_in(client, username):
    # Log in and mark the two-step check as passed, like a real login does.
    user = User.objects.get(username=username)
    if not user.mfa_enabled:
        user.mfa_enabled = True
        user.mfa_secret = SECRET
        user.save(update_fields=["mfa_enabled", "mfa_secret"])
    client.force_login(user)
    session = client.session
    session["mfa_passed"] = True
    session.save()


class SecurityControlTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.instructor = User.objects.create_user(
            "skinner", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1"
        )
        cls.bart = User.objects.create_user(
            "bart", password=PASSWORD, role=User.STUDENT, university_id="S1", last_name="Simpson"
        )
        cls.lisa = User.objects.create_user(
            "lisa", password=PASSWORD, role=User.STUDENT, university_id="S2", last_name="Simpson",
            email="lisa@simpsons-university.example",
        )
        cls.course = Course.objects.create(code="KH6000", title="Security", instructor=cls.instructor)
        Enrolment.objects.create(course=cls.course, student=cls.bart)
        Enrolment.objects.create(course=cls.course, student=cls.lisa)
        cls.lisa_grade = Grade.objects.create(
            course=cls.course, student=cls.lisa, score=91, graded_by=cls.instructor
        )

    def test_idor_grade_blocked(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get(f"/grades/{self.lisa_grade.id}/").status_code, 403)

    def test_student_cannot_open_gradebook(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get(f"/courses/{self.course.id}/gradebook/").status_code, 403)

    def test_student_cannot_search(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get("/students/search/", {"q": "Simpson"}).status_code, 403)

    # The WAF would block these payloads first. It is switched off here so the
    # test proves the ORM and bleach are safe on their own.
    @override_settings(WAF_ENABLED=False)
    def test_sql_injection_returns_no_rows(self):
        sign_in(self.client, "skinner")
        injection = self.client.get("/students/search/", {"q": "' OR '1'='1"})
        self.assertNotContains(injection, "@simpsons-university.example")
        real = self.client.get("/students/search/", {"q": "Simpson"})
        self.assertContains(real, "@simpsons-university.example")

    @override_settings(WAF_ENABLED=False)
    def test_stored_xss_is_sanitised(self):
        sign_in(self.client, "skinner")
        self.client.post(
            f"/courses/{self.course.id}/announcements/new/",
            {"title": "x", "body": "<script>alert(1)</script><strong>ok</strong>"},
        )
        page = self.client.get(f"/courses/{self.course.id}/").content.decode()
        self.assertNotIn("<script>alert", page)
        self.assertIn("<strong>ok</strong>", page)

    def test_login_lockout(self):
        for _ in range(5):
            self.client.post("/accounts/login/", {"username": "bart", "password": "wrong"})
        locked = self.client.post("/accounts/login/", {"username": "bart", "password": "wrong"})
        self.assertContains(locked, "Too many failed")

    def test_weak_password_rejected(self):
        response = self.client.post(
            "/accounts/register/",
            {
                "username": "weakling", "first_name": "W", "last_name": "K",
                "email": "w@k.example", "university_id": "S9",
                "password1": "password", "password2": "password",
            },
        )
        self.assertFalse(User.objects.filter(username="weakling").exists())
        self.assertContains(response, "Password")



class FeatureSecurityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.instructor = User.objects.create_user(
            "skinner", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1"
        )
        cls.other_instructor = User.objects.create_user(
            "chalmers", password=PASSWORD, role=User.INSTRUCTOR, university_id="T2"
        )
        cls.bart = User.objects.create_user(
            "bart", password=PASSWORD, role=User.STUDENT, university_id="S1"
        )
        cls.course = Course.objects.create(code="KH6000", title="Security", instructor=cls.instructor)
        Enrolment.objects.create(course=cls.course, student=cls.bart)
        cls.quiz = Quiz.objects.create(course=cls.course, title="Q1", created_by=cls.instructor)
        Question.objects.create(
            quiz=cls.quiz, text="2+2?", option_a="4", option_b="5", correct="a"
        )

    def test_student_cannot_see_quiz_results(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get(f"/quizzes/{self.quiz.id}/results/").status_code, 403)

    def test_other_instructor_cannot_add_questions(self):
        sign_in(self.client, "chalmers")
        self.assertEqual(self.client.get(f"/quizzes/{self.quiz.id}/questions/add/").status_code, 403)

    def test_student_cannot_retake_quiz(self):
        sign_in(self.client, "bart")
        self.client.post(f"/quizzes/{self.quiz.id}/take/", {"q_%d" % self.quiz.questions.first().id: "a"})
        self.assertEqual(QuizAttempt.objects.filter(quiz=self.quiz, student=self.bart).count(), 1)
        self.client.post(f"/quizzes/{self.quiz.id}/take/", {"q_%d" % self.quiz.questions.first().id: "a"})
        self.assertEqual(QuizAttempt.objects.filter(quiz=self.quiz, student=self.bart).count(), 1)

    def test_student_cannot_mark_attendance(self):
        session = AttendanceSession.objects.create(
            course=self.course, title="L1", held_on="2026-10-06", created_by=self.instructor
        )
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get(f"/attendance/{session.id}/mark/").status_code, 403)

    def test_mfa_gate_holds_staff_until_verified(self):
        self.instructor.mfa_enabled = True
        self.instructor.mfa_secret = SECRET
        self.instructor.save()
        self.client.login(username="skinner", password=PASSWORD)
        response = self.client.get("/", follow=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/accounts/mfa/challenge/", response.url)



class PortalCourseNotificationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.teacher = User.objects.create_user(
            "skinner", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1"
        )
        cls.bart = User.objects.create_user(
            "bart", password=PASSWORD, role=User.STUDENT, university_id="S1"
        )
        cls.lisa = User.objects.create_user(
            "lisa", password=PASSWORD, role=User.STUDENT, university_id="S2"
        )
        cls.course = Course.objects.create(code="KH6000", title="Security", instructor=cls.teacher)
        Enrolment.objects.create(course=cls.course, student=cls.bart)

    def login(self, username, portal):
        return self.client.post(
            "/accounts/login/", {"username": username, "password": PASSWORD, "portal": portal}
        )

    def test_student_rejected_at_teacher_portal(self):
        response = self.login("bart", "teacher")
        self.assertContains(response, "correct username and password for this portal")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_teacher_rejected_at_student_portal(self):
        self.login("skinner", "student")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_matching_portal_logs_in(self):
        response = self.login("skinner", "teacher")
        self.assertEqual(response.status_code, 302)
        self.assertIn("_auth_user_id", self.client.session)

    def test_student_cannot_create_course(self):
        sign_in(self.client, "bart")
        self.client.post("/courses/new/", {"code": "HACK1", "title": "Mine"})
        self.assertFalse(Course.objects.filter(code="HACK1").exists())

    def test_teacher_creates_course_they_own(self):
        sign_in(self.client, "skinner")
        self.client.post("/courses/new/", {"code": "kh7000", "title": "Forensics"})
        self.assertEqual(Course.objects.get(code="KH7000").instructor, self.teacher)

    def test_announcement_notifies_enrolled_students_only(self):
        sign_in(self.client, "skinner")
        self.client.post(f"/courses/{self.course.id}/announcements/new/", {"title": "Exam", "body": "Room 4"})
        self.assertEqual(Notification.objects.filter(user=self.bart).count(), 1)
        self.assertEqual(Notification.objects.filter(user=self.lisa).count(), 0)

    def test_notifications_are_private(self):
        Notification.objects.create(user=self.bart, message="Bart secret")
        sign_in(self.client, "lisa")
        self.assertNotContains(self.client.get("/notifications/"), "Bart secret")
        self.client.post("/notifications/read/")
        self.assertFalse(Notification.objects.get(message="Bart secret").is_read)

    def test_past_due_quiz_cannot_be_taken(self):
        quiz = Quiz.objects.create(
            course=self.course, title="Late", created_by=self.teacher,
            due_at=timezone.now() - timedelta(hours=1),
        )
        Question.objects.create(quiz=quiz, text="1+1?", option_a="2", option_b="3", correct="a")
        sign_in(self.client, "bart")
        self.client.post(f"/quizzes/{quiz.id}/take/", {f"q_{quiz.questions.first().id}": "a"})
        self.assertFalse(QuizAttempt.objects.filter(quiz=quiz).exists())

    def test_dashboard_lists_upcoming_deadline(self):
        Announcement.objects.create(
            course=self.course, author=self.teacher, title="Report due",
            body="x", due_at=timezone.now() + timedelta(days=3),
        )
        sign_in(self.client, "bart")
        self.assertContains(self.client.get("/"), "Report due")


class SignupOtpTests(TestCase):
    form = {
        "username": "newstudent", "first_name": "New", "last_name": "Student",
        "email": "new@simpsons-university.example", "university_id": "S9001",
        "password1": "Strong-Pass-2026!", "password2": "Strong-Pass-2026!",
    }

    def test_new_account_is_locked_until_otp_verified(self):
        self.client.post("/accounts/register/", self.form)
        user = User.objects.get(username="newstudent")
        self.assertFalse(user.is_active)
        self.assertFalse(self.client.login(username="newstudent", password="Strong-Pass-2026!"))

    def test_wrong_code_keeps_account_locked(self):
        self.client.post("/accounts/register/", self.form)
        self.client.post("/accounts/register/verify/", {"code": "000000"})
        self.assertFalse(User.objects.get(username="newstudent").is_active)

    def test_correct_code_activates_account_with_mfa(self):
        self.client.post("/accounts/register/", self.form)
        user = User.objects.get(username="newstudent")
        code = pyotp.TOTP(user.mfa_secret).now()
        self.client.post("/accounts/register/verify/", {"code": code})
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertTrue(user.mfa_enabled)

    def test_password_alone_cannot_open_pages(self):
        User.objects.create_user("teacher2", password=PASSWORD, role=User.INSTRUCTOR, university_id="T9")
        self.client.login(username="teacher2", password=PASSWORD)
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/accounts/mfa/setup/", response.url)

    def test_verify_page_needs_a_pending_signup(self):
        response = self.client.get("/accounts/register/verify/")
        self.assertRedirects(response, "/accounts/register/")


class TeacherSignupTests(TestCase):
    form = {**SignupOtpTests.form, "username": "newteacher", "university_id": "T9001", "role": "instructor"}

    def sign_up_and_verify(self):
        self.client.post("/accounts/register/", self.form)
        user = User.objects.get(username="newteacher")
        self.client.post("/accounts/register/verify/", {"code": pyotp.TOTP(user.mfa_secret).now()})
        user.refresh_from_db()
        return user

    def test_teacher_waits_for_admin_after_otp(self):
        admin = User.objects.create_user("boss", password=PASSWORD, role=User.ADMIN, university_id="A9")
        user = self.sign_up_and_verify()
        self.assertEqual(user.role, User.INSTRUCTOR)
        self.assertTrue(user.mfa_enabled)
        self.assertFalse(user.is_active)
        self.assertFalse(self.client.login(username="newteacher", password="Strong-Pass-2026!"))
        self.assertTrue(admin.notifications.filter(message__contains="newteacher").exists())

    def test_admin_approval_lets_teacher_sign_in(self):
        User.objects.create_user("boss", password=PASSWORD, role=User.ADMIN, university_id="A9")
        user = self.sign_up_and_verify()
        sign_in(self.client, "boss")
        self.client.post(f"/accounts/users/{user.id}/", {"role": "instructor", "is_active": "on"})
        self.assertTrue(self.client.login(username="newteacher", password="Strong-Pass-2026!"))

    def test_nobody_can_sign_up_as_admin(self):
        response = self.client.post("/accounts/register/", {**self.form, "role": "admin"})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username="newteacher").exists())


class WafTests(TestCase):
    def setUp(self):
        self.teacher = User.objects.create_user("skinner", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1")
        self.course = Course.objects.create(code="KH1", title="Test", instructor=self.teacher)
        sign_in(self.client, "skinner")

    def test_sql_injection_is_blocked_and_logged(self):
        response = self.client.get("/students/search/", {"q": "' OR '1'='1"})
        self.assertEqual(response.status_code, 403)
        self.assertTrue(AuditEvent.objects.filter(action="waf_block", detail__contains="SQL injection").exists())

    def test_union_select_is_blocked(self):
        self.assertEqual(self.client.get("/students/search/", {"q": "x UNION SELECT password FROM accounts_user"}).status_code, 403)

    def test_script_in_a_form_is_blocked(self):
        response = self.client.post(f"/courses/{self.course.id}/announcements/new/", {"title": "hi", "body": "<script>alert(1)</script>"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Announcement.objects.exists())

    def test_path_traversal_is_blocked(self):
        self.assertEqual(self.client.get("/students/search/", {"q": "../../etc/passwd"}).status_code, 403)

    def test_normal_input_passes(self):
        self.assertEqual(self.client.get("/students/search/", {"q": "O'Brien"}).status_code, 200)
        self.client.post(f"/courses/{self.course.id}/announcements/new/", {"title": "Exam", "body": "<strong>Room 4</strong> or online"})
        self.assertTrue(Announcement.objects.filter(title="Exam").exists())

    def test_passwords_are_not_inspected(self):
        self.client.logout()
        response = self.client.post("/accounts/login/", {"username": "skinner", "password": "' OR '1'='1"})
        self.assertEqual(response.status_code, 200)


class ClientIpTests(SimpleTestCase):
    def test_forwarded_ip_ignored_without_proxy(self):
        # Otherwise anyone could send a fake X-Real-IP and dodge the lockout.
        request = RequestFactory().get("/", HTTP_X_REAL_IP="6.6.6.6", REMOTE_ADDR="10.0.0.1")
        self.assertEqual(client_ip(request), "10.0.0.1")

    @override_settings(BEHIND_PROXY=True)
    def test_forwarded_ip_used_behind_nginx(self):
        request = RequestFactory().get("/", HTTP_X_REAL_IP="203.0.113.7", REMOTE_ADDR="127.0.0.1")
        self.assertEqual(client_ip(request), "203.0.113.7")


class LiveSettingsTests(SimpleTestCase):
    def test_live_mode_refuses_to_start_without_keys(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO_")}
        env["DJANGO_DEBUG"] = "0"
        result = subprocess.run(
            [sys.executable, "-c", "import django, os; os.environ['DJANGO_SETTINGS_MODULE']='config.settings'; django.setup()"],
            cwd=settings.BASE_DIR, env=env, capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DJANGO_FIELD_KEY", result.stderr)


class RateLimitTests(SimpleTestCase):
    def test_31st_login_request_in_a_minute_gets_429(self):
        limiter = RateLimitMiddleware(lambda request: HttpResponse("ok"))
        factory = RequestFactory()
        codes = [limiter(factory.post("/accounts/login/")).status_code for _ in range(31)]
        self.assertEqual(codes[:30], [200] * 30)
        self.assertEqual(codes[30], 429)

    def test_other_pages_are_not_limited(self):
        limiter = RateLimitMiddleware(lambda request: HttpResponse("ok"))
        factory = RequestFactory()
        codes = {limiter(factory.get("/courses/")).status_code for _ in range(40)}
        self.assertEqual(codes, {200})


class EncryptionTests(TestCase):
    def test_national_id_is_encrypted_at_rest(self):
        user = User.objects.create_user(
            "enc", password=PASSWORD, university_id="S50", national_id="30501011234567"
        )
        with connection.cursor() as cursor:
            cursor.execute("SELECT national_id FROM accounts_user WHERE id = %s", [user.id])
            stored = cursor.fetchone()[0]
        self.assertNotIn("30501011234567", stored)
        self.assertEqual(User.objects.get(pk=user.id).national_id, "30501011234567")

    def test_same_id_encrypts_differently_each_time(self):
        a = User.objects.create_user("a1", password=PASSWORD, university_id="S51", national_id="30501011234567")
        b = User.objects.create_user("b1", password=PASSWORD, university_id="S52", national_id="30501011234567")
        with connection.cursor() as cursor:
            cursor.execute("SELECT national_id FROM accounts_user WHERE id IN (%s, %s)", [a.id, b.id])
            first, second = [row[0] for row in cursor.fetchall()]
        self.assertNotEqual(first, second)


class UserManagementTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_user("admin1", password=PASSWORD, role=User.ADMIN, university_id="A1")
        cls.bart = User.objects.create_user("bart", password=PASSWORD, role=User.STUDENT, university_id="S1")

    def test_student_cannot_open_user_list(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get("/accounts/users/").status_code, 403)

    def test_student_cannot_promote_self_to_admin(self):
        sign_in(self.client, "bart")
        self.client.post(f"/accounts/users/{self.bart.id}/", {"role": User.ADMIN, "is_active": "on"})
        self.bart.refresh_from_db()
        self.assertEqual(self.bart.role, User.STUDENT)

    def test_admin_role_change_is_audited(self):
        sign_in(self.client, "admin1")
        self.client.post(f"/accounts/users/{self.bart.id}/", {"role": User.INSTRUCTOR, "is_active": "on"})
        self.assertTrue(AuditEvent.objects.filter(action="user_change", detail__contains="student -> instructor").exists())


@override_settings(MEDIA_ROOT=tempfile.mkdtemp())
class CourseContentAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.teacher = User.objects.create_user("skinner", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1")
        cls.bart = User.objects.create_user("bart", password=PASSWORD, role=User.STUDENT, university_id="S1")
        cls.nelson = User.objects.create_user("nelson", password=PASSWORD, role=User.STUDENT, university_id="S2")
        cls.course = Course.objects.create(code="KH6000", title="Security", instructor=cls.teacher)
        Enrolment.objects.create(course=cls.course, student=cls.bart)
        Announcement.objects.create(course=cls.course, author=cls.teacher, title="Exam room", body="Room 4B")
        cls.material = Material.objects.create(
            course=cls.course, title="Slides", uploaded_by=cls.teacher,
            file=SimpleUploadedFile("slides.txt", b"lecture notes"),
        )

    def test_unenrolled_student_cannot_read_announcements(self):
        sign_in(self.client, "nelson")
        self.assertNotContains(self.client.get(f"/courses/{self.course.id}/"), "Room 4B")

    def test_enrolled_student_reads_announcements(self):
        sign_in(self.client, "bart")
        self.assertContains(self.client.get(f"/courses/{self.course.id}/"), "Room 4B")

    def test_unenrolled_student_cannot_download_material(self):
        sign_in(self.client, "nelson")
        self.assertEqual(self.client.get(f"/materials/{self.material.id}/download/").status_code, 403)

    def test_enrolled_student_downloads_material(self):
        sign_in(self.client, "bart")
        response = self.client.get(f"/materials/{self.material.id}/download/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(b"".join(response.streaming_content), b"lecture notes")

    def test_media_folder_is_not_public(self):
        sign_in(self.client, "nelson")
        self.assertEqual(self.client.get("/media/" + self.material.file.name).status_code, 404)

    def test_unenrolled_student_cannot_list_quizzes(self):
        sign_in(self.client, "nelson")
        self.assertEqual(self.client.get(f"/courses/{self.course.id}/quizzes/").status_code, 403)

    def test_teacher_cannot_enrol_as_student(self):
        sign_in(self.client, "skinner")
        self.client.post(f"/courses/{self.course.id}/enrol/")
        self.assertFalse(Enrolment.objects.filter(student=self.teacher).exists())


@override_settings(MEDIA_ROOT=tempfile.mkdtemp())
class TeacherToolsTests(TestCase):
    def setUp(self):
        self.teacher = User.objects.create_user("t1", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1")
        self.other = User.objects.create_user("t2", password=PASSWORD, role=User.INSTRUCTOR, university_id="T2")
        self.alice = User.objects.create_user("alice", password=PASSWORD, role=User.STUDENT, university_id="S1")
        self.bob = User.objects.create_user("bob", password=PASSWORD, role=User.STUDENT, university_id="S2")
        self.course = Course.objects.create(code="KH1", title="Test", instructor=self.teacher)
        Enrolment.objects.create(course=self.course, student=self.alice)
        Enrolment.objects.create(course=self.course, student=self.bob)
        self.task = Assignment.objects.create(
            course=self.course, title="Essay", due_at=timezone.now() + timedelta(days=1), max_score=20, created_by=self.teacher
        )

    def submit(self, who, data):
        sign_in(self.client, who)
        return self.client.post(f"/assignments/{self.task.id}/", data)

    def test_student_can_submit_and_teacher_sees_it(self):
        self.submit("alice", {"text": "My essay"})
        sub = Submission.objects.get(student=self.alice)
        self.assertFalse(sub.is_late())
        sign_in(self.client, "t1")
        self.assertContains(self.client.get(f"/assignments/{self.task.id}/"), "To mark")

    def test_bad_file_type_is_rejected(self):
        upload = SimpleUploadedFile("evil.html", b"<script>alert(1)</script>", content_type="text/html")
        self.submit("alice", {"file": upload})
        self.assertFalse(Submission.objects.exists())

    def test_late_submission_is_flagged(self):
        self.task.due_at = timezone.now() - timedelta(hours=1)
        self.task.save()
        self.submit("alice", {"text": "Sorry"})
        self.assertTrue(Submission.objects.get(student=self.alice).is_late())

    def test_student_cannot_mark_or_open_another_submission(self):
        sub = Submission.objects.create(assignment=self.task, student=self.alice, text="x",
                                        file=SimpleUploadedFile("a.txt", b"hi", content_type="text/plain"))
        sign_in(self.client, "bob")
        self.assertEqual(self.client.post(f"/submissions/{sub.id}/grade/", {"score": 20}).status_code, 403)
        self.assertEqual(self.client.get(f"/submissions/{sub.id}/download/").status_code, 403)

    def test_teacher_of_another_course_cannot_mark(self):
        sub = Submission.objects.create(assignment=self.task, student=self.alice, text="x")
        sign_in(self.client, "t2")
        self.assertEqual(self.client.post(f"/submissions/{sub.id}/grade/", {"score": 20}).status_code, 403)

    def test_mark_above_maximum_is_refused_and_valid_mark_notifies(self):
        sub = Submission.objects.create(assignment=self.task, student=self.alice, text="x")
        sign_in(self.client, "t1")
        self.client.post(f"/submissions/{sub.id}/grade/", {"score": 25, "feedback": ""})
        sub.refresh_from_db()
        self.assertIsNone(sub.score)
        self.client.post(f"/submissions/{sub.id}/grade/", {"score": 18, "feedback": "Good"})
        sub.refresh_from_db()
        self.assertEqual(sub.score, 18)
        self.assertTrue(self.alice.notifications.filter(message__contains="marked").exists())

    def test_marked_work_cannot_be_changed_by_student(self):
        Submission.objects.create(assignment=self.task, student=self.alice, text="old", score=10)
        self.submit("alice", {"text": "new"})
        self.assertEqual(Submission.objects.get(student=self.alice).text, "old")

    def test_participants_add_and_remove_teacher_only(self):
        carol = User.objects.create_user("carol", password=PASSWORD, role=User.STUDENT, university_id="S3")
        sign_in(self.client, "bob")
        self.assertEqual(self.client.post(f"/courses/{self.course.id}/participants/", {"university_id": "S3"}).status_code, 403)
        sign_in(self.client, "t1")
        self.client.post(f"/courses/{self.course.id}/participants/", {"university_id": "S3"})
        self.assertTrue(Enrolment.objects.filter(course=self.course, student=carol).exists())
        self.client.post(f"/courses/{self.course.id}/participants/{carol.id}/remove/")
        self.assertFalse(Enrolment.objects.filter(course=self.course, student=carol).exists())

    def test_teacher_dashboard_and_report(self):
        Submission.objects.create(assignment=self.task, student=self.alice, text="x")
        sign_in(self.client, "t1")
        self.assertContains(self.client.get("/"), "Submissions to mark")
        self.assertEqual(self.client.get(f"/courses/{self.course.id}/report/").status_code, 200)
        sign_in(self.client, "alice")
        self.assertEqual(self.client.get(f"/courses/{self.course.id}/report/").status_code, 403)
        self.assertNotContains(self.client.get("/"), "Submissions to mark")
