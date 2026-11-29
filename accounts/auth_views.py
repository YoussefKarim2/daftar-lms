from datetime import timedelta

from django.contrib.auth import views as auth_views
from django.utils import timezone

from lms.models import AuditEvent, LoginAttempt

from .models import User

LOCKOUT_THRESHOLD = 5
LOCKOUT_WINDOW = timedelta(minutes=15)
PORTAL_ROLES = {
    "student": {User.STUDENT},
    "teacher": {User.INSTRUCTOR, User.ADMIN},
}


def recent_failures(username, ip):
    since = timezone.now() - LOCKOUT_WINDOW
    return LoginAttempt.objects.filter(
        username=username, ip_address=ip, successful=False, created_at__gte=since
    ).count()


class ThrottledLoginView(auth_views.LoginView):
    template_name = "accounts/login.html"

    def post(self, request, *args, **kwargs):
        username = request.POST.get("username", "")
        ip = request.META.get("REMOTE_ADDR")
        if recent_failures(username, ip) >= LOCKOUT_THRESHOLD:
            AuditEvent.objects.create(action="login_locked", detail=username, ip_address=ip)
            return self.render_to_response(
                self.get_context_data(
                    form=self.get_form(),
                    locked="Too many failed attempts. Try again in 15 minutes.",
                )
            )
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        ip = self.request.META.get("REMOTE_ADDR")
        portal = self.request.POST.get("portal", "student")
        if form.get_user().role not in PORTAL_ROLES.get(portal, set()):
            AuditEvent.objects.create(
                action="login_wrong_portal", detail=form.get_user().username, ip_address=ip
            )
            form.add_error(None, "Please enter a correct username and password for this portal.")
            return self.form_invalid(form)
        LoginAttempt.objects.create(username=form.get_user().username, ip_address=ip, successful=True)
        AuditEvent.objects.create(actor=form.get_user(), action="login_ok", ip_address=ip)
        return super().form_valid(form)

    def form_invalid(self, form):
        ip = self.request.META.get("REMOTE_ADDR")
        LoginAttempt.objects.create(username=self.request.POST.get("username", ""), ip_address=ip)
        return super().form_invalid(form)
