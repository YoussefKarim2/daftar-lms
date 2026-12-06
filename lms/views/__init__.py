from .approvals import approval_detail, approvals
from .assignments import (
    assignment_create,
    assignment_detail,
    assignment_list,
    submission_download,
    submission_grade,
)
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
from .grades import audit_log, grade_detail, grade_edit, gradebook, my_grades, security_dashboard, student_search
from .notifications import notifications, notifications_read
from .participants import course_report, participant_remove, participants
from .quizzes import question_add, quiz_create, quiz_list, quiz_results, quiz_take
from .transcripts import (
    my_transcript,
    transcript_issue,
    transcript_json,
    transcript_public_key,
    transcript_verify,
    transcript_view,
)

__all__ = [
    "approvals", "approval_detail",
    "assignment_create", "assignment_detail", "assignment_list", "submission_download",
    "submission_grade", "participants", "participant_remove", "course_report",
    "announcement_new", "attendance_mark", "attendance_sessions", "audit_log", "course_create",
    "course_detail", "course_list", "dashboard", "enrol", "grade_detail", "grade_edit",
    "gradebook", "material_download", "material_new", "my_attendance", "my_grades",
    "notifications", "notifications_read", "question_add", "quiz_create", "quiz_list",
    "quiz_results", "quiz_take", "student_search", "my_transcript", "security_dashboard",
    "transcript_issue", "transcript_view", "transcript_json", "transcript_verify", "transcript_public_key",
]
