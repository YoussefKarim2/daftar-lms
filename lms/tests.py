from django.test import TestCase

from accounts.models import User
from lms.models import Course, Enrolment, Grade

PASSWORD = "Daftar-Test-2026!"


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
        self.client.login(username="bart", password=PASSWORD)
        self.assertEqual(self.client.get(f"/grades/{self.lisa_grade.id}/").status_code, 403)

    def test_student_cannot_open_gradebook(self):
        self.client.login(username="bart", password=PASSWORD)
        self.assertEqual(self.client.get(f"/courses/{self.course.id}/gradebook/").status_code, 403)

    def test_student_cannot_search(self):
        self.client.login(username="bart", password=PASSWORD)
        self.assertEqual(self.client.get("/students/search/", {"q": "Simpson"}).status_code, 403)

    def test_sql_injection_returns_no_rows(self):
        self.client.login(username="skinner", password=PASSWORD)
        injection = self.client.get("/students/search/", {"q": "' OR '1'='1"})
        self.assertNotContains(injection, "@simpsons-university.example")
        real = self.client.get("/students/search/", {"q": "Simpson"})
        self.assertContains(real, "@simpsons-university.example")

    def test_stored_xss_is_sanitised(self):
        self.client.login(username="skinner", password=PASSWORD)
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


from lms.models import AttendanceSession, Quiz, Question, QuizAttempt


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
        self.client.login(username="bart", password=PASSWORD)
        self.assertEqual(self.client.get(f"/quizzes/{self.quiz.id}/results/").status_code, 403)

    def test_other_instructor_cannot_add_questions(self):
        self.client.login(username="chalmers", password=PASSWORD)
        self.assertEqual(self.client.get(f"/quizzes/{self.quiz.id}/questions/add/").status_code, 403)

    def test_student_cannot_retake_quiz(self):
        self.client.login(username="bart", password=PASSWORD)
        self.client.post(f"/quizzes/{self.quiz.id}/take/", {"q_%d" % self.quiz.questions.first().id: "a"})
        self.assertEqual(QuizAttempt.objects.filter(quiz=self.quiz, student=self.bart).count(), 1)
        self.client.post(f"/quizzes/{self.quiz.id}/take/", {"q_%d" % self.quiz.questions.first().id: "a"})
        self.assertEqual(QuizAttempt.objects.filter(quiz=self.quiz, student=self.bart).count(), 1)

    def test_student_cannot_mark_attendance(self):
        session = AttendanceSession.objects.create(
            course=self.course, title="L1", held_on="2026-10-06", created_by=self.instructor
        )
        self.client.login(username="bart", password=PASSWORD)
        self.assertEqual(self.client.get(f"/attendance/{session.id}/mark/").status_code, 403)

    def test_mfa_gate_holds_staff_until_verified(self):
        self.instructor.mfa_enabled = True
        self.instructor.mfa_secret = "JBSWY3DPEHPK3PXP"
        self.instructor.save()
        self.client.login(username="skinner", password=PASSWORD)
        response = self.client.get("/", follow=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/accounts/mfa/challenge/", response.url)
