# Sign-up with OTP, sign-in with lockout, two-step login, password change and
# user management for admins.

import time
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.utils import timezone

from api.models import RefreshToken
from security import mfa
from security.access import admin_required
from security.audit import client_ip, record
from security.sessions import device_fingerprint
from lms.models import LoginAttempt
from lms.notify import notify

from .forms import RegisterForm, RoleForm
from .models import User

# Sign up


def register(request):
    # The account is created locked. It only opens once the person proves
    # they hold the phone, so knowing someone's details is not enough.
    form = RegisterForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save(commit=False)
        user.is_active = False
        user.mfa_secret = mfa.new_secret()
        user.save()
        request.session["signup_user_id"] = user.id
        return redirect("register_verify")
    return render(request, "accounts/register.html", {"form": form})


def register_verify(request):
    user_id = request.session.get("signup_user_id")
    if not user_id:
        return redirect("register")
    user = get_object_or_404(User, pk=user_id, is_active=False)

    if request.method == "POST":
        if not mfa.verify(user, request.POST.get("code", "")):
            record(request, "signup_otp_fail", user.username)
            messages.error(request, "That code did not match. Check the time on your phone and try again.")
        else:
            del request.session["signup_user_id"]
            user.mfa_enabled = True
            # Students can start straight away. Teachers get marking rights,
            # so an admin has to approve them first (least privilege, Lecture 2.1).
            user.is_active = user.role == User.STUDENT
            user.save(update_fields=["is_active", "mfa_enabled"])
            record(request, "signup_verified", f"{user.username} ({user.role})")
            if user.is_active:
                note = "Account verified. Sign in with your password and your 6-digit code."
            else:
                admins = User.objects.filter(role=User.ADMIN, is_active=True)
                notify(admins, f"Teacher account waiting for approval: {user.username}", "/accounts/users/")
                note = "Code verified. An administrator will approve your teacher account before you can sign in."
            return render(request, "accounts/recovery_codes.html", {
                "codes": mfa.new_recovery_codes(user), "note": note, "next_url": "login",
            })

    return render(request, "accounts/register_verify.html", {"secret": user.mfa_secret, "qr": mfa.qr_data_uri(user)})


# Log in

LOCKOUT_THRESHOLD = 5
LOCKOUT_WINDOW = timedelta(minutes=15)
PORTAL_ROLES = {
    "student": {User.STUDENT},
    "teacher": {User.INSTRUCTOR, User.APPROVER, User.ADMIN},
}


def failures(username, ip, span):
    # Counted per account and per address (SRS M08-02). Per account stops one guesser
    # rotating addresses; per address stops one machine spraying many usernames.
    since = timezone.now() - span
    recent = LoginAttempt.objects.filter(successful=False, created_at__gte=since)
    return max(recent.filter(username=username).count(), recent.filter(ip_address=ip).count())


def lockout_window(username, ip):
    # Exponential backoff: each full set of 5 failures in the last day doubles
    # the window, 15 minutes, then 30, 60 and so on, capped at 24 hours.
    rounds = max(failures(username, ip, timedelta(days=1)) // LOCKOUT_THRESHOLD, 1)
    return min(LOCKOUT_WINDOW * 2 ** (rounds - 1), timedelta(days=1))


def is_locked(username, ip):
    return failures(username, ip, lockout_window(username, ip)) >= LOCKOUT_THRESHOLD


class ThrottledLoginView(auth_views.LoginView):
    # Django's login page plus a lockout after 5 wrong passwords in 15 minutes.
    # This is the Burp Intruder brute force from Lab 7.1.
    template_name = "accounts/login.html"

    def post(self, request, *args, **kwargs):
        username = request.POST.get("username", "")
        if is_locked(username, client_ip(request)):
            record(request, "login_locked", username)
            locked = "Too many failed attempts. Try again later."
            return self.render_to_response(self.get_context_data(form=self.get_form(), locked=locked))
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        user = form.get_user()
        portal = self.request.POST.get("portal", "student")
        if user.role not in PORTAL_ROLES.get(portal, set()):
            # Same wording as a bad password, so the page does not leak the role.
            record(self.request, "login_wrong_portal", user.username)
            form.add_error(None, "Please enter a correct username and password for this portal.")
            return self.form_invalid(form)
        LoginAttempt.objects.create(username=user.username, ip_address=client_ip(self.request), successful=True)
        response = super().form_valid(form)
        self.request.session["device"] = device_fingerprint(self.request)
        self.request.session["auth_at"] = int(time.time())
        record(self.request, "login_ok")
        return response

    def form_invalid(self, form):
        username = self.request.POST.get("username", "")
        LoginAttempt.objects.create(username=username, ip_address=client_ip(self.request))
        record(self.request, "login_failed", username)  # feeds the password-spraying alert
        return super().form_invalid(form)


# Two-step login (TOTP)


@login_required
def mfa_setup(request):
    user = request.user
    if not user.mfa_secret:
        user.mfa_secret = mfa.new_secret()
        user.save(update_fields=["mfa_secret"])
    if request.method == "POST":
        if mfa.verify(user, request.POST.get("code", "")):
            user.mfa_enabled = True
            user.save(update_fields=["mfa_enabled"])
            request.session.cycle_key()  # new session id once the second factor is passed
            request.session["mfa_passed"] = True
            record(request, "mfa_enabled", user.username)
            return render(request, "accounts/recovery_codes.html", {
                "codes": mfa.new_recovery_codes(user), "note": "Two-step login is now on.", "next_url": "dashboard",
            })
        messages.error(request, "That code did not match. Try again.")
    return render(request, "accounts/mfa_setup.html", {"qr": mfa.qr_data_uri(user), "secret": user.mfa_secret})


@login_required
def mfa_challenge(request):
    if request.method == "POST":
        code = request.POST.get("code", "")
        if mfa.verify(request.user, code) or (len(code) == 9 and mfa.use_recovery_code(request.user, code)):
            request.session.cycle_key()  # new session id once the second factor is passed
            request.session["mfa_passed"] = True
            record(request, "mfa_ok" if len(code) == 6 else "mfa_recovery_code_used", request.user.username)
            left = request.user.recovery_codes.filter(used_at__isnull=True).count()
            if len(code) == 9:
                messages.warning(request, f"Recovery code used. {left} left. Set up your phone again soon.")
            return redirect("dashboard")
        record(request, "mfa_fail", request.user.username)
        messages.error(request, "Incorrect code.")
    return render(request, "accounts/mfa_challenge.html")


class PasswordChange(auth_views.PasswordChangeView):
    # Django's form checks the old password and runs the same validators as sign-up.
    # Django ends the user's other browser sessions by itself; API refresh tokens are
    # revoked here, and access tokens stop working because their "pwd" claim no longer matches.
    template_name = "accounts/password_change.html"
    success_url = reverse_lazy("dashboard")

    def form_valid(self, form):
        response = super().form_valid(form)
        RefreshToken.objects.filter(user=self.request.user, revoked=False).update(revoked=True)
        record(self.request, "password_changed", self.request.user.username)
        messages.success(self.request, "Password changed. You have been signed out everywhere else.")
        return response


# User management, admins only


@login_required
@admin_required
def user_list(request):
    users = User.objects.order_by("is_active", "university_id")
    return render(request, "accounts/user_list.html", {"users": users})


@login_required
@admin_required
def user_edit(request, user_id):
    account = get_object_or_404(User, pk=user_id)
    old_role, old_active = account.role, account.is_active
    form = RoleForm(request.POST or None, instance=account)
    if request.method == "POST" and form.is_valid():
        form.save()
        record(
            request,
            "user_change",
            f"{account.username}: role {old_role} -> {account.role}, active {old_active} -> {account.is_active}",
        )
        messages.success(request, f"{account.username} updated.")
        return redirect("user_list")
    return render(request, "accounts/user_edit.html", {"form": form, "account": account})
