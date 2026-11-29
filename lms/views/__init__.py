from .attendance import attendance_mark, attendance_sessions, my_attendance
from .courses import (
    announcement_new,
    course_create,
    course_detail,
    course_list,
    dashboard,
    enrol,
    material_download,
    material_new,
)
from .grades import audit_log, grade_detail, grade_edit, gradebook, my_grades, student_search
from .notifications import notifications, notifications_read
from .quizzes import question_add, quiz_create, quiz_list, quiz_results, quiz_take

__all__ = [
    "announcement_new", "attendance_mark", "attendance_sessions", "audit_log", "course_create",
    "course_detail", "course_list", "dashboard", "enrol", "grade_detail", "grade_edit",
    "gradebook", "material_download", "material_new", "my_attendance", "my_grades",
    "notifications", "notifications_read", "question_add", "quiz_create", "quiz_list",
    "quiz_results", "quiz_take", "student_search",
]
