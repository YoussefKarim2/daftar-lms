from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.utils.safestring import mark_safe

from lms.audit import record

from . import mfa


@login_required
def mfa_setup(request):
    user = request.user
    if not user.mfa_secret:
        user.mfa_secret = mfa.new_secret()
        user.save(update_fields=["mfa_secret"])
    if request.method == "POST":
        if mfa.verify(user, request.POST.get("code", "")):
            user.mfa_enabled = True
            request.session["mfa_passed"] = True
            user.save(update_fields=["mfa_enabled"])
            record(request, "mfa_enabled", user.username)
            messages.success(request, "Two-step login is now on.")
            return redirect("dashboard")
        messages.error(request, "That code did not match. Try again.")
    return render(
        request, "accounts/mfa_setup.html", {"qr": mark_safe(mfa.qr_svg(user)), "secret": user.mfa_secret}
    )


@login_required
def mfa_challenge(request):
    if request.method == "POST":
        if mfa.verify(request.user, request.POST.get("code", "")):
            request.session["mfa_passed"] = True
            record(request, "mfa_ok", request.user.username)
            return redirect("dashboard")
        record(request, "mfa_fail", request.user.username)
        messages.error(request, "Incorrect code.")
    return render(request, "accounts/mfa_challenge.html", {})
