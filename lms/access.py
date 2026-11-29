from django.core.exceptions import PermissionDenied

from accounts.models import User

# Broken access control is number one on the OWASP Top 10. These checks run on the
# server for every request, so changing an id in the URL gets a 403 (Lab 8).


def teaches(user, course):
    return user.role == User.ADMIN or course.instructor_id == user.id


def can_view_course(user, course):
    return teaches(user, course) or course.enrolments.filter(student=user).exists()


def require_teacher(user, course):
    if not teaches(user, course):
        raise PermissionDenied("You do not teach this course.")
    return course
