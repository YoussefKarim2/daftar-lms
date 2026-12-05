# Web addresses for sign-up, sign-in, MFA, password change, users and privacy pages.

from django.contrib.auth.views import LogoutView
from django.urls import path

from . import privacy, views

urlpatterns = [
    path("register/", views.register, name="register"),
    path("register/verify/", views.register_verify, name="register_verify"),
    path("login/", views.ThrottledLoginView.as_view(), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("mfa/setup/", views.mfa_setup, name="mfa_setup"),
    path("mfa/challenge/", views.mfa_challenge, name="mfa_challenge"),
    path("users/", views.user_list, name="user_list"),
    path("users/<int:user_id>/", views.user_edit, name="user_edit"),
    path("my-data/", privacy.my_data, name="my_data"),
    path("password/", views.PasswordChange.as_view(), name="password_change"),
    path("erasure-requests/", privacy.erasure_requests, name="erasure_requests"),
]
