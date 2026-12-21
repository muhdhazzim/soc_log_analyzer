"""Upload (gatekeeper -> secure storage -> hash) and hash verification."""
import logging
import os
from datetime import date

from django.contrib import messages
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from accounts.decorators import any_role_required, role_required
from accounts.models import User
from audit import service as audit
from audit.models import AuditLog
from dashboard.notifications import notify_for_submission
from detection import service as detection_service
from shifts import services as shift_services

from . import storage, validation
from .models import Submission

logger = logging.getLogger(__name__)

analyst_only = role_required(User.Role.ANALYST)


def _read_upload(f, limit):
    """Read at most limit+1 bytes so an oversized upload is detected without loading it all."""
    return f.read(limit + 1)


@analyst_only
@require_POST
def submit(request, code, shift_date):
    from django.conf import settings
    if code not in shift_services.SHIFT_DEFS:
        raise Http404
    try:
        d = date.fromisoformat(shift_date)
    except ValueError:
        raise Http404
    user = request.user

    # Server-side deadline lockout (never rely on the page hiding the form).
    if not shift_services.can_upload(user, code, d):
        audit.record(AuditLog.UPLOAD_REJECTED, request=request,
                     detail=f"{code} {d}: upload locked, deadline passed")
        messages.error(request, "Uploading is locked for this shift because the deadline has passed.")
        return redirect("shifts:status")

    f = request.FILES.get("logfile")
    if f is None:
        messages.error(request, "Please choose a file to upload.")
        return redirect("shifts:status")

    filename = os.path.basename(f.name or "")[:120]
    data = _read_upload(f, settings.UPLOAD_MAX_BYTES)
    now = timezone.now()
    result = validation.validate_upload(filename, data, code, d, now)

    base = dict(user=user, employee_id=user.employee_id, shift_code=code, shift_date=d,
                original_filename=filename, submitted_at=now, file_size=len(data))
    parsed = result.parse

    if not result.ok:
        reasons = result.reasons
        Submission.objects.create(accepted=False, rejection_reason="\n".join(reasons),
                                  total_lines=parsed.total_lines if parsed else 0,
                                  entry_count=len(parsed.records) if parsed else 0,
                                  malformed_count=parsed.malformed_count if parsed else 0, **base)
        audit.record(AuditLog.UPLOAD_REJECTED, request=request,
                     detail=f"{code} {d} '{filename[:60]}': " + " | ".join(reasons))
        messages.error(request, "Upload rejected.")
        for r in reasons:
            messages.error(request, r)
        return redirect("shifts:status")

    stored = storage.save_bytes(data)
    try:
        with transaction.atomic():
            sub = Submission.objects.create(
                accepted=True, stored_name=stored,
                sha256=storage.compute_hash(user.employee_id, data, now),
                total_lines=parsed.total_lines, entry_count=len(parsed.records),
                malformed_count=parsed.malformed_count, **base)
    except Exception:
        storage.delete_file(stored)
        raise
    audit.record(AuditLog.UPLOAD_ACCEPTED, request=request,
                 detail=f"submission #{sub.pk} {code} {d}: {sub.entry_count} entries, "
                        f"{sub.malformed_count} malformed")
    messages.success(request, f"Upload accepted: {sub.entry_count} valid entries, "
                              f"{sub.malformed_count} malformed lines. SHA-256 recorded.")
    if sub.malformed_count:
        shown = ", ".join(str(n) for n, _ in parsed.malformed[:10])
        messages.warning(request, f"{sub.malformed_count} malformed lines were counted "
                                  f"(first line numbers: {shown}).")
    try:
        count = detection_service.analyze_submission(sub)
        alerts = notify_for_submission(sub)
        messages.info(request, f"Analysis complete: {count} finding(s).")
        if alerts:
            messages.warning(request, f"Alert: {alerts} finding(s) at or above the alert severity.")
    except Exception:   # the upload itself is already safely stored and audited
        logger.exception("Analysis failed for submission %s", sub.pk)
        messages.warning(request, "The file was accepted but automatic analysis failed.")
    return redirect("shifts:status")


@any_role_required
@require_POST
def verify(request, pk):
    """Hash-based integrity verification: recompute and compare with the stored hash."""
    # visible_to() makes another analyst's submission a 404 for this user.
    sub = get_object_or_404(Submission.objects.visible_to(request.user), pk=pk, accepted=True)
    ok, why = storage.verify_submission(sub)
    sub.integrity_status = Submission.Integrity.VERIFIED if ok else Submission.Integrity.MISMATCH
    sub.last_verified_at = timezone.now()
    sub.save(update_fields=["integrity_status", "last_verified_at"])
    if ok:
        audit.record(AuditLog.HASH_VERIFIED, request=request, detail=f"submission #{sub.pk}: {why}")
        messages.success(request, f"Integrity verified for submission #{sub.pk}: hash matches.")
    else:
        audit.record(AuditLog.HASH_MISMATCH, request=request, detail=f"submission #{sub.pk}: {why}")
        messages.error(request, f"INTEGRITY MISMATCH for submission #{sub.pk}: {why}. "
                                f"The stored file may have been altered.")
    # Return to the page the request came from (same-site paths only); admins cannot use the
    # analyst upload page, so they default to the analysis report.
    nxt = request.POST.get("next", "")
    if nxt and url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()},
                                               require_https=request.is_secure()):
        return redirect(nxt)
    if request.user.is_system_admin:
        return redirect("dashboard:analysis_detail", pk=sub.pk)
    return redirect("shifts:status")
