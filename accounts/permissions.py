# Role checks for views (RBAC). Record-level checks live in lms/access.py.

from functools import wraps

from django.core.exceptions import PermissionDenied

from .models import User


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
