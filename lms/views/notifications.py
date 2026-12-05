# The signed-in user's own notifications.

from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render


@login_required
def notifications(request):
    items = request.user.notifications.all()[:100]
    return render(request, "lms/notifications.html", {"items": items})


@login_required
def notifications_read(request):
    if request.method == "POST":
        request.user.notifications.filter(is_read=False).update(is_read=True)
    return redirect("notifications")
