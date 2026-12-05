# Access control (SRS M01-03, M01-04): role checks for views (RBAC) and record-level
# ownership checks shared by every course page (anti-IDOR).

from functools import wraps

from django.core.exceptions import PermissionDenied

from accounts.models import User

# Broken access control is number one on the OWASP Top 10. These checks run on the
# server for every request, so changing an id in the URL gets a 403 (Lab 8).


# Separation of duties (SRS M01, actor model): only the course's own instructor
# creates content and enters marks. Admins run accounts and rosters but cannot
# touch grades, and only an approver can approve or publish them.


def teaches(user, course):
    return course.instructor_id == user.id


def manages(user, course):
    return teaches(user, course) or user.role == User.ADMIN


def can_view_course(user, course):
    return manages(user, course) or course.enrolments.filter(student=user).exists()


def require_teacher(user, course):
    if not teaches(user, course):
        raise PermissionDenied("Only the course instructor can do this.")
    return course


def require_manager(user, course):
    if not manages(user, course):
        raise PermissionDenied("You do not manage this course.")
    return course


# Role-based access control (Lecture 4, Lab 8). Put on a view to say who may open it.


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if request.user.role not in roles:
                raise PermissionDenied("Your role may not perform this action.")
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


staff_required = role_required(User.INSTRUCTOR, User.ADMIN)
admin_required = role_required(User.ADMIN)
approver_required = role_required(User.APPROVER)
