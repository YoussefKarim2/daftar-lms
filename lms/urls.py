from django.urls import path

from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("courses/", views.course_list, name="course_list"),
    path("courses/<int:course_id>/", views.course_detail, name="course_detail"),
    path("courses/<int:course_id>/enrol/", views.enrol, name="enrol"),
    path("courses/<int:course_id>/announcements/new/", views.announcement_new, name="announcement_new"),
    path("courses/<int:course_id>/materials/new/", views.material_new, name="material_new"),
    path("courses/<int:course_id>/gradebook/", views.gradebook, name="gradebook"),
    path("courses/<int:course_id>/gradebook/<int:student_id>/", views.grade_edit, name="grade_edit"),
    path("grades/", views.my_grades, name="my_grades"),
    path("grades/<int:grade_id>/", views.grade_detail, name="grade_detail"),
    path("students/search/", views.student_search, name="student_search"),
    path("audit/", views.audit_log, name="audit_log"),
]
