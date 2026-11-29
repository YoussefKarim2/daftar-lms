from functools import wraps

from django.core.exceptions import PermissionDenied

from .models import User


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
