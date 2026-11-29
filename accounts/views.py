from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render

from .forms import RegisterForm, RoleForm
from .models import User


def register(request):
    form = RegisterForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, "Account created. You can log in now.")
        return redirect("login")
    return render(request, "accounts/register.html", {"form": form})


@login_required
def user_list(request):
    users = User.objects.order_by("university_id")
    return render(request, "accounts/user_list.html", {"users": users})


@login_required
def user_edit(request, user_id):
    account = get_object_or_404(User, pk=user_id)
    form = RoleForm(request.POST or None, instance=account)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, f"{account.username} updated.")
        return redirect("user_list")
    return render(request, "accounts/user_edit.html", {"form": form, "account": account})
