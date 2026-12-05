# Web addresses for the LMS pages.

from django.urls import path

from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("courses/", views.course_list, name="course_list"),
    path("courses/new/", views.course_create, name="course_create"),
    path("notifications/", views.notifications, name="notifications"),
    path("notifications/read/", views.notifications_read, name="notifications_read"),
    path("courses/<int:course_id>/", views.course_detail, name="course_detail"),
    path("courses/<int:course_id>/enrol/", views.enrol, name="enrol"),
    path("courses/<int:course_id>/announcements/new/", views.announcement_new, name="announcement_new"),
    path("courses/<int:course_id>/materials/new/", views.material_new, name="material_new"),
    path("materials/<int:material_id>/download/", views.material_download, name="material_download"),
    path("courses/<int:course_id>/gradebook/", views.gradebook, name="gradebook"),
    path("courses/<int:course_id>/gradebook/<int:student_id>/", views.grade_edit, name="grade_edit"),
    path("grades/", views.my_grades, name="my_grades"),
    path("grades/transcript.csv", views.my_transcript, name="my_transcript"),
    path("grades/<int:grade_id>/", views.grade_detail, name="grade_detail"),
    path("students/search/", views.student_search, name="student_search"),
    path("audit/", views.audit_log, name="audit_log"),
    path("security/", views.security_dashboard, name="security_dashboard"),
    path("courses/<int:course_id>/attendance/", views.attendance_sessions, name="attendance_sessions"),
    path("attendance/<int:session_id>/mark/", views.attendance_mark, name="attendance_mark"),
    path("attendance/", views.my_attendance, name="my_attendance"),
    path("courses/<int:course_id>/quizzes/", views.quiz_list, name="quiz_list"),
    path("courses/<int:course_id>/quizzes/new/", views.quiz_create, name="quiz_create"),
    path("quizzes/<int:quiz_id>/questions/add/", views.question_add, name="question_add"),
    path("quizzes/<int:quiz_id>/take/", views.quiz_take, name="quiz_take"),
    path("quizzes/<int:quiz_id>/results/", views.quiz_results, name="quiz_results"),
    path("courses/<int:course_id>/assignments/", views.assignment_list, name="assignment_list"),
    path("courses/<int:course_id>/assignments/new/", views.assignment_create, name="assignment_create"),
    path("assignments/<int:assignment_id>/", views.assignment_detail, name="assignment_detail"),
    path("submissions/<int:submission_id>/grade/", views.submission_grade, name="submission_grade"),
    path("submissions/<int:submission_id>/download/", views.submission_download, name="submission_download"),
    path("courses/<int:course_id>/participants/", views.participants, name="participants"),
    path("courses/<int:course_id>/participants/<int:student_id>/remove/", views.participant_remove, name="participant_remove"),
    path("courses/<int:course_id>/report/", views.course_report, name="course_report"),
    path("approvals/", views.approvals, name="approvals"),
    path("approvals/<int:course_id>/", views.approval_detail, name="approval_detail"),
]
