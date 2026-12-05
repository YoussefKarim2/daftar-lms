# Small helper that sends an in-app notification to a list of users.

from .models import Notification


def notify(users, message, link=""):
    Notification.objects.bulk_create(
        Notification(user=user, message=message[:200], link=link) for user in users
    )


def enrolled_students(course):
    return [e.student for e in course.enrolments.select_related("student")]
