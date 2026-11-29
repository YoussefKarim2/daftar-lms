from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render

from lms.audit import record

from . import mfa
from .forms import RegisterForm, RoleForm
from .permissions import admin_required
from .models import User


def register(request):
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
        if mfa.verify(user, request.POST.get("code", "")):
            user.is_active = True
            user.mfa_enabled = True
            user.save(update_fields=["is_active", "mfa_enabled"])
            del request.session["signup_user_id"]
            record(request, "signup_verified", user.username)
            messages.success(request, "Account verified. Sign in with your password and your 6-digit code.")
            return redirect("login")
        record(request, "signup_otp_fail", user.username)
        messages.error(request, "That code did not match. Check the time on your phone and try again.")
    return render(
        request,
        "accounts/register_verify.html",
        {"secret": user.mfa_secret, "qr": mfa.qr_data_uri(user)},
    )


@login_required
@admin_required
def user_list(request):
    users = User.objects.order_by("university_id")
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
