# Security tests, run with `python manage.py test`. Each class covers one area;
# most tests act like an attacker and expect to be refused.

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import timedelta

import jwt
import pyotp
from cryptography.hazmat.primitives import serialization
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.http import HttpResponse
from django.test import Client, RequestFactory, SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from accounts.models import User
from api.models import RefreshToken
from security import tokens
from security.audit import client_ip
from security.rate_limit import RateLimitMiddleware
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
    SignedTranscript,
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

    def test_teacher_only_finds_own_students(self):
        User.objects.create_user("krabappel", password=PASSWORD, role=User.INSTRUCTOR, university_id="T9")
        sign_in(self.client, "krabappel")
        self.assertNotContains(self.client.get("/students/search/", {"q": "Simpson"}), "lisa@simpsons-university.example")
        sign_in(self.client, "skinner")
        self.assertContains(self.client.get("/students/search/", {"q": "Simpson"}), "lisa@simpsons-university.example")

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

    def test_lockout_follows_account_across_addresses(self):
        for n in range(5):
            self.client.post("/accounts/login/", {"username": "bart", "password": "wrong"}, REMOTE_ADDR=f"10.0.{n}.1")
        locked = self.client.post("/accounts/login/", {"username": "bart", "password": PASSWORD}, REMOTE_ADDR="10.9.9.9")
        self.assertContains(locked, "Too many failed")

    def test_password_spraying_from_one_address_is_locked(self):
        for n in range(5):
            self.client.post("/accounts/login/", {"username": f"guess{n}", "password": "wrong"})
        locked = self.client.post("/accounts/login/", {"username": "bart", "password": PASSWORD})
        self.assertContains(locked, "Too many failed")

    def test_lockout_window_doubles(self):
        from accounts.views import lockout_window
        from lms.models import LoginAttempt
        LoginAttempt.objects.bulk_create(LoginAttempt(username="bart", ip_address="10.0.0.1") for _ in range(10))
        self.assertEqual(lockout_window("bart", "10.0.0.2"), timedelta(minutes=30))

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
        self.assertTrue(AuditEvent.objects.filter(action="waf_block", outcome="denied", detail__contains="SQL injection").exists())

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


class BrowserFormTests(TestCase):
    # A browser posts its forms with an Origin header. This failed on the live server
    # while Referrer-Policy was no-referrer, because Chrome then sends "Origin: null".
    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)
        self.client.get("/accounts/login/")
        self.token = self.client.cookies[settings.CSRF_COOKIE_NAME].value

    def post_login(self, origin):
        return self.client.post("/accounts/login/", {"csrfmiddlewaretoken": self.token, "username": "nobody",
                                                     "password": "x"}, HTTP_ORIGIN=origin)

    def test_policy_keeps_the_origin_header(self):
        self.assertEqual(self.client.get("/accounts/login/")["Referrer-Policy"], "same-origin")

    @override_settings(DEBUG=False)
    def test_error_pages_use_the_site_layout(self):
        self.assertContains(self.client.get("/no-such-page/"), "Page not found", status_code=404)

    def test_same_site_form_passes_csrf_and_null_origin_does_not(self):
        self.assertEqual(self.post_login("http://testserver").status_code, 200)
        self.assertEqual(self.post_login("null").status_code, 403)


class SessionHijackTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("lisa", password=PASSWORD, role=User.STUDENT, university_id="S1")

    def test_stolen_cookie_replayed_from_another_device_is_rejected(self):
        sign_in(self.client, "lisa")
        self.client.get("/", HTTP_USER_AGENT="Safari on Lisa's Mac", REMOTE_ADDR="41.33.10.5")
        thief = Client()
        thief.cookies[settings.SESSION_COOKIE_NAME] = self.client.cookies[settings.SESSION_COOKIE_NAME].value
        response = thief.get("/", HTTP_USER_AGENT="curl/8.0", REMOTE_ADDR="185.220.101.4")
        self.assertRedirects(response, "/accounts/login/", fetch_redirect_response=False)
        self.assertTrue(AuditEvent.objects.filter(action="session_hijack_blocked").exists())
        # The thief's replay also ends the session for good.
        self.assertEqual(self.client.get("/", HTTP_USER_AGENT="Safari on Lisa's Mac", REMOTE_ADDR="41.33.10.5").status_code, 302)

    def test_same_network_new_address_keeps_session(self):
        sign_in(self.client, "lisa")
        self.client.get("/", HTTP_USER_AGENT="Safari", REMOTE_ADDR="41.33.10.5")
        self.assertEqual(self.client.get("/", HTTP_USER_AGENT="Safari", REMOTE_ADDR="41.33.10.77").status_code, 200)

    def test_session_ends_after_eight_hours(self):
        sign_in(self.client, "lisa")
        self.client.get("/")
        session = self.client.session
        session["auth_at"] = int(time.time()) - 8 * 3600 - 1
        session.save()
        self.assertRedirects(self.client.get("/"), "/accounts/login/", fetch_redirect_response=False)

    def test_new_session_id_after_second_factor(self):
        self.user.mfa_enabled = True
        self.user.mfa_secret = SECRET
        self.user.save()
        self.client.post("/accounts/login/", {"username": "lisa", "password": PASSWORD, "portal": "student"})
        before = self.client.session.session_key
        self.client.post("/accounts/mfa/challenge/", {"code": pyotp.TOTP(SECRET).now()})
        self.assertNotEqual(self.client.session.session_key, before)

    def test_cookie_flags(self):
        response = self.client.post("/accounts/login/", {"username": "lisa", "password": PASSWORD, "portal": "student"})
        cookie = response.cookies[settings.SESSION_COOKIE_NAME]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Strict")
        self.assertEqual(settings.SESSION_COOKIE_AGE, 900)


class GradeApprovalTests(TestCase):
    def setUp(self):
        self.teacher = User.objects.create_user("t1", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1")
        self.boss = User.objects.create_user("hod", password=PASSWORD, role=User.APPROVER, university_id="H1")
        self.admin = User.objects.create_user("root", password=PASSWORD, role=User.ADMIN, university_id="A1")
        self.lisa = User.objects.create_user("lisa", password=PASSWORD, role=User.STUDENT, university_id="S1")
        self.course = Course.objects.create(code="KH1", title="Test", instructor=self.teacher)
        Enrolment.objects.create(course=self.course, student=self.lisa)
        self.edit_url = f"/courses/{self.course.id}/gradebook/{self.lisa.id}/"

    def enter_grade(self, score=70, version=0):
        sign_in(self.client, "t1")
        return self.client.post(self.edit_url, {"score": score, "feedback": "ok", "version": version})

    def test_full_workflow_student_sees_grade_only_when_published(self):
        self.enter_grade()
        grade = Grade.objects.get(student=self.lisa)
        self.assertEqual(grade.status, Grade.DRAFT)
        self.client.post(f"/courses/{self.course.id}/gradebook/")
        sign_in(self.client, "lisa")
        self.assertNotContains(self.client.get("/grades/"), "KH1")
        self.assertEqual(self.client.get(f"/grades/{grade.id}/").status_code, 403)
        sign_in(self.client, "hod")
        self.client.post(f"/approvals/{self.course.id}/", {"action": "approve"})
        self.client.post(f"/approvals/{self.course.id}/", {"action": "publish"})
        grade.refresh_from_db()
        self.assertEqual((grade.status, grade.approved_by), (Grade.PUBLISHED, self.boss))
        sign_in(self.client, "lisa")
        self.assertContains(self.client.get("/grades/"), "KH1")
        self.assertTrue(self.lisa.notifications.filter(message__contains="published").exists())

    def test_admin_cannot_enter_approve_or_publish_grades(self):
        sign_in(self.client, "root")
        self.assertEqual(self.client.post(self.edit_url, {"score": 100, "version": 0}).status_code, 403)
        self.assertEqual(self.client.get(f"/courses/{self.course.id}/gradebook/").status_code, 403)
        self.assertEqual(self.client.post(f"/approvals/{self.course.id}/", {"action": "publish"}).status_code, 403)
        self.assertFalse(Grade.objects.exists())

    def test_teacher_cannot_approve_own_grades(self):
        self.enter_grade()
        self.assertEqual(self.client.post(f"/approvals/{self.course.id}/", {"action": "approve"}).status_code, 403)

    def test_approved_grade_is_locked_for_teacher(self):
        self.enter_grade()
        Grade.objects.update(status=Grade.APPROVED)
        self.enter_grade(score=99, version=1)
        self.assertEqual(Grade.objects.get().score, 70)

    def test_stale_edit_is_refused(self):
        self.enter_grade()  # version becomes 1
        self.enter_grade(score=80, version=1)  # version becomes 2
        response = self.enter_grade(score=10, version=1)  # opened before the last save
        self.assertContains(response, "Someone else changed this grade")
        self.assertEqual(Grade.objects.get().score, 80)


def hs256_by_hand(claims, secret):
    # PyJWT refuses to sign HS256 with a PEM key, so an attacker would build it by hand.
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=")
    signing_input = part({"alg": "HS256", "typ": "JWT"}) + b"." + part(claims)
    signature = base64.urlsafe_b64encode(hmac.new(secret, signing_input, hashlib.sha256).digest()).rstrip(b"=")
    return (signing_input + b"." + signature).decode()


class TokenApiTests(TestCase):
    UA = {"HTTP_USER_AGENT": "DaftarApp/1.0", "REMOTE_ADDR": "41.33.10.5", "HTTP_X_DAFTAR_CLIENT": "1"}

    def setUp(self):
        self.teacher = User.objects.create_user("t1", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1",
                                                mfa_enabled=True, mfa_secret=SECRET)
        self.lisa = User.objects.create_user("lisa", password=PASSWORD, role=User.STUDENT, university_id="S1",
                                             mfa_enabled=True, mfa_secret=SECRET)
        self.course = Course.objects.create(code="KH1", title="Test", instructor=self.teacher)
        Grade.objects.create(course=self.course, student=self.lisa, score=88, graded_by=self.teacher, status=Grade.PUBLISHED)

    def login(self, username="lisa", client=None, **extra):
        client = client or self.client
        body = json.dumps({"username": username, "password": PASSWORD, "otp": pyotp.TOTP(SECRET).now()})
        return client.post("/api/auth/token/", body, content_type="application/json", **{**self.UA, **extra})

    def get(self, url, token):
        return self.client.get(url, HTTP_AUTHORIZATION=f"Bearer {token}", **self.UA)

    def test_token_is_rs256_short_lived_with_required_claims(self):
        response = self.login()
        token = response.json()["access_token"]
        self.assertEqual(jwt.get_unverified_header(token)["alg"], "RS256")
        claims = jwt.decode(token, options={"verify_signature": False})
        self.assertEqual(claims["exp"] - claims["iat"], 600)
        self.assertTrue({"iss", "aud", "sub", "nbf", "jti"} <= set(claims))
        cookie = response.cookies[settings.REFRESH_COOKIE_NAME]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Strict")
        self.assertNotIn("refresh", response.json())

    def test_password_without_code_gets_no_token(self):
        body = json.dumps({"username": "lisa", "password": PASSWORD, "otp": "000000"})
        self.assertEqual(self.client.post("/api/auth/token/", body, content_type="application/json").status_code, 401)

    def test_unexpected_fields_are_rejected(self):
        body = json.dumps({"username": "lisa", "password": PASSWORD, "otp": "123456", "role": "admin"})
        self.assertEqual(self.client.post("/api/auth/token/", body, content_type="application/json").status_code, 400)

    def test_student_reads_only_own_published_grades(self):
        token = self.login().json()["access_token"]
        self.assertEqual(self.get("/api/me/grades/", token).json()["grades"][0]["score"], "88.00")

    def test_idor_replay_on_course_grades_is_blocked(self):
        token = self.login().json()["access_token"]
        self.assertEqual(self.get(f"/api/courses/{self.course.id}/grades/", token).status_code, 403)
        teacher_token = self.login("t1", client=Client()).json()["access_token"]
        self.assertEqual(self.get(f"/api/courses/{self.course.id}/grades/", teacher_token).status_code, 200)

    def test_forged_tokens_are_rejected(self):
        good = jwt.decode(self.login().json()["access_token"], options={"verify_signature": False})
        forged_role = {**good, "sub": str(self.teacher.id)}
        public_pem = tokens.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        attempts = [
            jwt.encode(forged_role, None, algorithm="none"),
            hs256_by_hand(forged_role, public_pem.encode()),  # algorithm confusion
            jwt.encode({**good, "exp": int(time.time()) - 60}, tokens.private_key(), algorithm="RS256"),
            jwt.encode({**good, "aud": "someone-else"}, tokens.private_key(), algorithm="RS256"),
        ]
        for token in attempts:
            self.assertEqual(self.get("/api/me/", token).status_code, 401)

    def test_refresh_rotates_and_reuse_kills_the_family(self):
        self.login()
        first = self.client.cookies[settings.REFRESH_COOKIE_NAME].value
        self.assertEqual(self.client.post("/api/auth/refresh/", **self.UA).status_code, 200)
        second = self.client.cookies[settings.REFRESH_COOKIE_NAME].value
        self.assertNotEqual(first, second)
        attacker = Client()
        attacker.cookies[settings.REFRESH_COOKIE_NAME] = first
        self.assertEqual(attacker.post("/api/auth/refresh/", **self.UA).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/refresh/", **self.UA).status_code, 401)
        self.assertTrue(AuditEvent.objects.filter(action="refresh_reuse_detected").exists())

    def test_refresh_from_another_device_is_refused(self):
        self.login()
        stolen = self.client.cookies[settings.REFRESH_COOKIE_NAME].value
        thief = Client()
        thief.cookies[settings.REFRESH_COOKIE_NAME] = stolen
        response = thief.post("/api/auth/refresh/", HTTP_USER_AGENT="curl/8.0", REMOTE_ADDR="185.220.101.4", HTTP_X_DAFTAR_CLIENT="1")
        self.assertEqual(response.status_code, 401)

    def test_logout_revokes_access_token_at_once(self):
        token = self.login().json()["access_token"]
        self.client.post("/api/auth/logout/", HTTP_AUTHORIZATION=f"Bearer {token}", **self.UA)
        self.assertEqual(self.get("/api/me/", token).status_code, 401)

    def test_password_change_ends_tokens_at_once(self):
        token = self.login().json()["access_token"]
        self.assertEqual(self.get("/api/me/", token).status_code, 200)
        browser = Client()
        sign_in(browser, "lisa")
        new = "Another-Strong-Pass-42!"
        browser.post("/accounts/password/", {"old_password": PASSWORD, "new_password1": new, "new_password2": new})
        self.assertEqual(self.get("/api/me/", token).status_code, 401)
        self.assertFalse(RefreshToken.objects.filter(user=self.lisa, revoked=False).exists())

    def test_refresh_needs_client_header(self):
        self.login()
        self.assertEqual(self.client.post("/api/auth/refresh/").status_code, 400)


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


class RecoveryCodeTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("bart", password=PASSWORD, role=User.STUDENT, university_id="S1",
                                             mfa_enabled=True, mfa_secret=SECRET)
        self.client.force_login(self.user)

    def test_recovery_code_works_once(self):
        from security import mfa
        code = mfa.new_recovery_codes(self.user)[0]
        self.assertNotIn(code, self.user.recovery_codes.first().code_hash)  # stored hashed
        response = self.client.post("/accounts/mfa/challenge/", {"code": code})
        self.assertRedirects(response, "/", fetch_redirect_response=False)
        self.client.logout()
        self.client.force_login(self.user)
        self.client.post("/accounts/mfa/challenge/", {"code": code})
        self.assertNotEqual(self.client.get("/grades/").status_code, 200)

    def test_new_password_hash_is_argon2id_with_three_passes(self):
        self.assertTrue(self.user.password.startswith("argon2$argon2id$v=19$m=65536,t=3"))


class UploadCheckTests(SimpleTestCase):
    def check(self, name, data):
        from lms.forms import check_upload
        return check_upload(SimpleUploadedFile(name, data, content_type="application/pdf"))

    def test_real_pdf_and_png_pass(self):
        self.check("notes.pdf", b"%PDF-1.7 ...")
        self.check("shot.png", b"\x89PNG\r\n\x1a\n....")

    def test_renamed_file_is_refused(self):
        from django import forms
        with self.assertRaises(forms.ValidationError):
            self.check("notes.pdf", b"MZ\x90\x00 windows program")
        with self.assertRaises(forms.ValidationError):
            self.check("notes.txt", b"\x00\x01binary")
        with self.assertRaises(forms.ValidationError):
            self.check("page.html", b"<script>alert(1)</script>")

    def test_stored_name_is_random(self):
        from lms.models import material_path
        name = material_path(None, "../../etc/passwd.PDF")
        self.assertRegex(name, r"^materials/[0-9a-f]{32}\.pdf$")


class PrivacyAndAuditTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user("admin1", password=PASSWORD, role=User.ADMIN, university_id="A1")
        self.teacher = User.objects.create_user("skinner", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1")
        self.bart = User.objects.create_user("bart", password=PASSWORD, role=User.STUDENT, university_id="S1",
                                             email="bart@example.com", national_id="26812031234567")
        course = Course.objects.create(code="KH6000", title="Security", instructor=self.teacher)
        Grade.objects.create(course=course, student=self.bart, score=72, feedback="=HYPERLINK(1)", graded_by=self.teacher,
                             status=Grade.PUBLISHED)
        self.course = course

    def test_transcript_csv_has_published_grade_and_no_formula(self):
        sign_in(self.client, "bart")
        body = self.client.get("/grades/transcript.csv").content.decode()
        self.assertIn("KH6000,Security,72", body)
        self.assertIn("'=HYPERLINK(1)", body)

    def test_data_export_contains_own_record(self):
        sign_in(self.client, "bart")
        data = json.loads(self.client.post("/accounts/my-data/", {"action": "export"}).content)
        self.assertEqual(data["account"]["national_id"], "26812031234567")
        self.assertEqual(data["grades"][0]["score"], 72)

    def test_erasure_needs_admin_and_anonymises(self):
        sign_in(self.client, "bart")
        self.client.post("/accounts/my-data/", {"action": "erase"})
        request_id = self.bart.erasure_request.id
        self.assertEqual(self.client.post("/accounts/erasure-requests/", {"request_id": request_id}).status_code, 403)
        sign_in(self.client, "admin1")
        self.client.post("/accounts/erasure-requests/", {"request_id": request_id})
        self.bart.refresh_from_db()
        self.assertEqual(self.bart.username, f"deleted-{self.bart.id}")
        self.assertEqual((self.bart.email, self.bart.national_id, self.bart.is_active), ("", "", False))
        self.assertEqual(Grade.objects.get(student=self.bart).score, 72)  # record kept

    def test_audit_hash_chain_detects_a_database_edit(self):
        from django.core.management import call_command
        from django.core.management.base import CommandError
        from pathlib import Path
        for n in range(3):
            AuditEvent.objects.create(action=f"event_{n}")
        with self.settings(AUDIT_JSONL=Path(tempfile.mkdtemp()) / "none.jsonl"):
            call_command("verify_audit", stdout=open(os.devnull, "w"))
            AuditEvent.objects.filter(action="event_1").update(detail="changed by hand")  # bypasses save()
            with self.assertRaisesMessage(CommandError, "broken at event"):
                call_command("verify_audit", stdout=open(os.devnull, "w"))

    def test_audit_events_cannot_be_changed_or_deleted(self):
        event = AuditEvent.objects.create(action="test")
        event.detail = "edited"
        with self.assertRaises(PermissionError):
            event.save()
        with self.assertRaises(PermissionError):
            event.delete()

    def test_dashboard_shows_backup_status(self):
        from pathlib import Path
        status = Path(tempfile.mkdtemp()) / "backup_status"
        status.write_text(timezone.now().strftime("%Y%m%d-%H%M") + " " + "a" * 64)
        sign_in(self.client, "admin1")
        with self.settings(BACKUP_STATUS_FILE=status):
            self.assertTrue(self.client.get("/security/").context["backup"]["ok"])
        with self.settings(BACKUP_STATUS_FILE=status.with_name("missing")):
            self.assertFalse(self.client.get("/security/").context["backup"]["ok"])

    def test_signed_in_pages_are_not_cached(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get("/grades/")["Cache-Control"], "no-store")

    def test_forbidden_page_is_logged_and_shown_on_dashboard(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get(f"/courses/{self.course.id}/gradebook/").status_code, 403)
        event = AuditEvent.objects.get(action="rbac_denied")
        self.assertEqual((event.role, event.outcome), ("student", "denied"))
        self.assertEqual(self.client.get("/security/").status_code, 403)
        sign_in(self.client, "admin1")
        response = self.client.get("/security/")
        self.assertEqual(response.context["counts"]["rbac_denials"], 2)


EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class FakeClamd:
    # A tiny stand-in for clamd on a unix socket: says FOUND when it sees the EICAR string.
    def __init__(self, path):
        import socket, threading
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(path)
        self.server.listen(5)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        import struct
        while True:
            conn, _ = self.server.accept()
            with conn:
                self.read(conn, len(b"zINSTREAM\0"))
                body = b""
                while True:
                    size = struct.unpack("!L", self.read(conn, 4))[0]
                    if size == 0:
                        break
                    body += self.read(conn, size)
                found = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in body
                conn.sendall(b"stream: Eicar-Signature FOUND\0" if found else b"stream: OK\0")

    @staticmethod
    def read(conn, size):
        data = b""
        while len(data) < size:
            data += conn.recv(size - len(data))
        return data


class AntivirusTests(SimpleTestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.sock = os.path.join(self.tmp, "clamd.sock")
        FakeClamd(self.sock)

    def check(self, name, data):
        from lms.forms import check_upload
        return check_upload(SimpleUploadedFile(name, data))

    def test_clean_file_passes_and_infected_file_is_quarantined(self):
        from django import forms
        from pathlib import Path
        with self.settings(CLAMAV_SOCKET=self.sock, QUARANTINE_DIR=Path(self.tmp) / "q"):
            self.check("notes.txt", b"lecture notes")
            with self.assertRaisesMessage(forms.ValidationError, "quarantined"):
                self.check("essay.txt", EICAR)
            self.assertEqual(len(list((Path(self.tmp) / "q").iterdir())), 1)

    def test_upload_refused_when_scanner_is_down(self):
        from django import forms
        with self.settings(CLAMAV_SOCKET=os.path.join(self.tmp, "missing.sock")):
            with self.assertRaisesMessage(forms.ValidationError, "not available"):
                self.check("notes.txt", b"lecture notes")

    def test_docx_needs_zip_signature(self):
        from django import forms
        self.check("essay.docx", b"PK\x03\x04 word document")
        with self.assertRaises(forms.ValidationError):
            self.check("essay.docx", b"MZ not a word file")


class SignedTranscriptTests(TestCase):
    # P3, SRS M04-02: transcripts signed with Ed25519 and checkable by anyone.
    @classmethod
    def setUpTestData(cls):
        cls.teacher = User.objects.create_user("skinner", password=PASSWORD, role=User.INSTRUCTOR, university_id="T1")
        cls.bart = User.objects.create_user("bart", password=PASSWORD, role=User.STUDENT, university_id="S1",
                                            first_name="Bart", last_name="Simpson")
        User.objects.create_user("lisa", password=PASSWORD, role=User.STUDENT, university_id="S2")
        course = Course.objects.create(code="KH6000", title="Security", instructor=cls.teacher)
        Grade.objects.create(course=course, student=cls.bart, score=72, graded_by=cls.teacher, status=Grade.PUBLISHED)

    def issue(self):
        sign_in(self.client, "bart")
        response = self.client.post("/transcripts/issue/")
        self.assertEqual(response.status_code, 302)
        return SignedTranscript.objects.get(student=self.bart)

    def test_signature_checks_out_and_any_change_breaks_it(self):
        from security import signing
        text = signing.canonical({"student": "Bart", "grades": [{"course": "KH6000", "score": "72"}]})
        signature = signing.sign(text)
        self.assertTrue(signing.verify(text, signature))
        self.assertFalse(signing.verify(text.replace("72", "92"), signature))
        self.assertTrue(signing.verify(text, signature, public_pem=signing.public_key_pem()))

    def test_issue_needs_post(self):
        sign_in(self.client, "bart")
        self.assertEqual(self.client.get("/transcripts/issue/").status_code, 405)

    def test_anyone_can_verify_without_signing_in(self):
        transcript = self.issue()
        self.client.logout()
        response = self.client.get(f"/transcripts/verify/{transcript.id}/")
        self.assertContains(response, "Valid transcript")
        self.assertContains(response, "KH6000")

    def test_grade_changed_in_the_database_shows_as_invalid(self):
        transcript = self.issue()
        SignedTranscript.objects.filter(pk=transcript.pk).update(payload=transcript.payload.replace('"72', '"92'))
        response = self.client.get(f"/transcripts/verify/{transcript.id}/")
        self.assertContains(response, "Not valid")
        self.assertTrue(AuditEvent.objects.filter(action="transcript_verify_failed").exists())

    def test_only_the_owner_opens_the_transcript_page(self):
        transcript = self.issue()
        self.assertContains(self.client.get(f"/transcripts/{transcript.id}/"), "Check this transcript")
        sign_in(self.client, "lisa")
        self.assertEqual(self.client.get(f"/transcripts/{transcript.id}/").status_code, 403)
        self.assertEqual(self.client.get(f"/transcripts/{transcript.id}.json").status_code, 403)

    def test_downloaded_file_verifies_offline_with_the_public_key(self):
        transcript = self.issue()
        signed = json.loads(self.client.get(f"/transcripts/{transcript.id}.json").content)
        pem = self.client.get("/transcripts/public-key.pem").content.decode()
        sys.path.insert(0, str(settings.BASE_DIR / "tools"))
        from verify_transcript import check
        self.assertTrue(check(signed, pem))
        signed["payload"] = signed["payload"].replace("Bart", "Lisa")
        self.assertFalse(check(signed, pem))

    def test_unknown_id_is_not_found(self):
        self.assertEqual(self.client.get("/transcripts/verify/00000000-0000-4000-8000-000000000000/").status_code, 404)


class SecurityAlertTests(TestCase):
    # P3, SRS M10-03: alerts raised automatically from the audit log.
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_user("admin1", password=PASSWORD, role=User.ADMIN, university_id="A1")
        cls.bart = User.objects.create_user("bart", password=PASSWORD, role=User.STUDENT, university_id="S1")

    def event(self, action, detail="", user=None, ip="203.0.113.5"):
        from security.audit import record
        request = RequestFactory().get("/", REMOTE_ADDR=ip)
        request.user = user or type("Anon", (), {"is_authenticated": False})()
        record(request, action, detail)

    def alerts(self):
        return list(AuditEvent.objects.filter(action="security_alert").values_list("detail", flat=True))

    def test_refresh_token_replay_alerts_the_admins(self):
        self.event("refresh_reuse_detected", "bart", user=self.bart)
        self.assertEqual(len(self.alerts()), 1)
        self.assertTrue(Notification.objects.filter(user=self.admin, message__contains="token replay").exists())

    def test_password_spraying_alerts_once(self):
        for name in ("bart", "lisa", "milhouse", "nelson", "martin", "ralph", "sherri"):
            self.event("login_failed", name)
        self.assertEqual(len([a for a in self.alerts() if a.startswith("password_spraying")]), 1)

    def test_impossible_travel(self):
        self.event("login_ok", user=self.bart, ip="10.1.2.3")
        self.assertEqual(self.alerts(), [])
        self.event("login_ok", user=self.bart, ip="172.16.9.9")
        self.assertTrue(self.alerts()[0].startswith("impossible_travel: bart"))

    def test_grade_scraping(self):
        for n in range(19):
            self.event("grade_view", f"grade {n}", user=self.bart)
        self.assertEqual(self.alerts(), [])
        self.event("grade_view", "grade 19", user=self.bart)
        self.assertTrue(self.alerts()[0].startswith("grade_scraping: bart"))

    def test_probing_and_dashboard(self):
        for n in range(10):
            self.event("rbac_denied", f"GET /grades/{n}/")
        sign_in(self.client, "admin1")
        self.assertContains(self.client.get("/security/"), "probing: 203.0.113.5")

    def test_web_login_failures_are_logged_for_the_rules(self):
        self.client.post("/accounts/login/", {"username": "bart", "password": "wrong"})
        self.assertTrue(AuditEvent.objects.filter(action="login_failed", detail="bart").exists())
