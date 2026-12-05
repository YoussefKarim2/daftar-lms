# Grade approval pages for the Head of Department (approver role, SRS M03-03).

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render


from security.access import approver_required
from security.audit import record

from ..models import Course, Grade
from ..notify import notify

# The Head of Department checks marks before students can see them (SRS M03-03).
# Draft -> Submitted (teacher) -> Approved and locked -> Published (approver).


@login_required
@approver_required
def approvals(request):
    courses = Course.objects.annotate(
        waiting=Count("grades", filter=Q(grades__status=Grade.SUBMITTED)),
        approved=Count("grades", filter=Q(grades__status=Grade.APPROVED)),
    ).filter(Q(waiting__gt=0) | Q(approved__gt=0)).select_related("instructor")
    return render(request, "lms/approvals.html", {"courses": courses})


@login_required
@approver_required
def approval_detail(request, course_id):
    course = get_object_or_404(Course, pk=course_id)
    grades = course.grades.select_related("student", "graded_by").exclude(status=Grade.DRAFT).order_by("student__last_name")

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "approve":
            count = grades.filter(status=Grade.SUBMITTED).update(status=Grade.APPROVED, approved_by=request.user)
            messages.success(request, f"{count} grade(s) approved and locked.")
        elif action == "publish":
            ready = grades.filter(status=Grade.APPROVED)
            students = [g.student for g in ready]
            count = ready.update(status=Grade.PUBLISHED)
            notify(students, f"{course.code}: your grade has been published", "/grades/")
            messages.success(request, f"{count} grade(s) published to students.")
        elif action == "return":
            count = grades.filter(status__in=[Grade.SUBMITTED, Grade.APPROVED]).update(status=Grade.DRAFT, approved_by=None)
            notify([course.instructor], f"{course.code}: grades sent back for changes", f"/courses/{course.id}/gradebook/")
            messages.info(request, f"{count} grade(s) sent back to {course.instructor.get_full_name()}.")
        else:
            count = 0
        if count:
            record(request, f"grades_{action}", f"{course.code}: {count} grade(s)")
        return redirect("approval_detail", course_id=course.id)

    return render(request, "lms/approval_detail.html", {
        "course": course, "grades": grades,
        "waiting": grades.filter(status=Grade.SUBMITTED).count(),
        "approved": grades.filter(status=Grade.APPROVED).count(),
    })
