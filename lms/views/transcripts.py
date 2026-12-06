# Transcripts: the CSV export (SRS M04-01) and digitally signed transcripts with a public
# verification page (SRS M04-02). The signing itself is in security/signing.py.

import base64
import csv
import json

import qrcode
import qrcode.image.svg
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.models import User

from security import signing
from security.audit import record

from ..models import Grade, SignedTranscript


@login_required
def my_transcript(request):
    # CSV of published grades (SRS M04-01). A cell starting with = + - or @ would run as a
    # formula in Excel, so such values get a leading quote (CSV injection, OWASP).
    grades = Grade.objects.filter(student=request.user, status=Grade.PUBLISHED).select_related("course")
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="transcript.csv"'
    writer = csv.writer(response)
    writer.writerow(["Course code", "Course title", "Score", "Feedback"])
    for grade in grades:
        row = [grade.course.code, grade.course.title, grade.score, grade.feedback]
        writer.writerow(["'" + c if isinstance(c, str) and c[:1] in "=+-@" else c for c in row])
    record(request, "transcript_export", request.user.username)
    return response


@login_required
@require_POST
def transcript_issue(request):
    # POST only, so a link or an image on another site cannot make transcripts for someone.
    if request.user.role != User.STUDENT:
        raise PermissionDenied("Only students have transcripts.")
    grades = Grade.objects.filter(student=request.user, status=Grade.PUBLISHED).select_related("course")
    transcript = SignedTranscript(student=request.user)
    payload = {
        "document": "Academic transcript",
        "issuer": "Simpsons University",
        "transcript_id": str(transcript.id),
        "student": request.user.get_full_name() or request.user.username,
        "university_id": request.user.university_id,
        "issued_at": timezone.now().replace(microsecond=0).isoformat(),
        "grades": [{"course": g.course.code, "title": g.course.title, "score": str(g.score)} for g in grades],
    }
    transcript.payload = signing.canonical(payload)
    transcript.signature = signing.sign(transcript.payload)
    transcript.save()
    record(request, "transcript_signed", str(transcript.id))
    return redirect("transcript_view", transcript_id=transcript.id)


def owned(request, transcript_id):
    transcript = get_object_or_404(SignedTranscript, pk=transcript_id)
    if transcript.student_id != request.user.id and request.user.role != User.ADMIN:
        raise PermissionDenied("This transcript belongs to someone else.")
    return transcript


@login_required
def transcript_view(request, transcript_id):
    transcript = owned(request, transcript_id)
    link = request.build_absolute_uri(f"/transcripts/verify/{transcript.id}/")
    image = qrcode.make(link, image_factory=qrcode.image.svg.SvgPathImage)
    qr = "data:image/svg+xml;base64," + base64.b64encode(image.to_string()).decode()
    return render(request, "lms/transcript.html", {
        "t": transcript, "data": json.loads(transcript.payload), "qr": qr, "link": link,
    })


@login_required
def transcript_json(request, transcript_id):
    # The signed text and signature as a file, so a recipient can check it offline
    # with the public key (tools/verify_transcript.py) without trusting this website.
    transcript = owned(request, transcript_id)
    body = json.dumps({"payload": transcript.payload, "signature": transcript.signature,
                       "algorithm": "Ed25519", "public_key": "/transcripts/public-key.pem"}, indent=2)
    response = HttpResponse(body, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="transcript-{transcript.id}.json"'
    return response


def transcript_verify(request, transcript_id):
    # Public on purpose: an employer or another university checks the paper copy here.
    # The signature is checked again every time, so a grade changed in the database shows as invalid.
    try:
        transcript = SignedTranscript.objects.get(pk=transcript_id)
    except (SignedTranscript.DoesNotExist, ValueError):
        record(request, "transcript_verify_failed", f"unknown id {str(transcript_id)[:40]}")
        raise Http404("No transcript with this id.")
    valid = signing.verify(transcript.payload, transcript.signature)
    record(request, "transcript_verified" if valid else "transcript_verify_failed", str(transcript.id))
    return render(request, "lms/transcript_verify.html", {
        "valid": valid, "data": json.loads(transcript.payload) if valid else None, "t": transcript,
    })


def transcript_public_key(request):
    return HttpResponse(signing.public_key_pem(), content_type="text/plain")
