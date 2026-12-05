# API addresses. The full contract is in docs/openapi.yaml.

from django.urls import path

from . import views

urlpatterns = [
    path("auth/token/", views.token, name="api_token"),
    path("auth/refresh/", views.refresh, name="api_refresh"),
    path("auth/logout/", views.logout, name="api_logout"),
    path("me/", views.me, name="api_me"),
    path("me/grades/", views.my_grades, name="api_my_grades"),
    path("courses/<int:course_id>/grades/", views.course_grades, name="api_course_grades"),
]
