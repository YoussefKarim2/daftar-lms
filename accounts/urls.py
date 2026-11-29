from django.contrib.auth import views as auth_views
from .auth_views import ThrottledLoginView
from django.urls import path

from . import mfa_views, views

urlpatterns = [
    path("register/", views.register, name="register"),
    path("register/verify/", views.register_verify, name="register_verify"),
    path("login/", ThrottledLoginView.as_view(), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("users/", views.user_list, name="user_list"),
    path("users/<int:user_id>/", views.user_edit, name="user_edit"),
    path("mfa/setup/", mfa_views.mfa_setup, name="mfa_setup"),
    path("mfa/challenge/", mfa_views.mfa_challenge, name="mfa_challenge"),
]
