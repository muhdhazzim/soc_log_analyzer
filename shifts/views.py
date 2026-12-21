"""Analyst shift status page + extension requests; admin shift settings + extension review."""
from datetime import date, timedelta

from django import forms
from django.contrib import messages
from django.forms import modelformset_factory
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.decorators import role_required
from accounts.models import User
from audit import service as audit
from audit.models import AuditLog

from . import services
from .models import ExtensionRequest, ShiftConfig

analyst_only = role_required(User.Role.ANALYST)
admin_only = role_required(User.Role.ADMIN)


class ExtensionRequestForm(forms.Form):
    reason = forms.CharField(widget=forms.Textarea(attrs={"rows": 3}), max_length=1000, strip=True)


@analyst_only
def status(request):
    """Upload page: current shift, countdown, warnings, lock state, upload form,
    extension status and submission history."""
    from logs.models import Submission
    return render(request, "shifts/status.html", {
        "shifts": services.relevant_shifts(request.user),
        "my_requests": ExtensionRequest.objects.filter(user=request.user)[:20],
        "history": Submission.objects.visible_to(request.user)[:30],
        "form": ExtensionRequestForm(),
    })


@analyst_only
@require_POST
def request_extension(request, code, shift_date):
    if code not in services.SHIFT_DEFS:
        raise Http404
    try:
        d = date.fromisoformat(shift_date)
    except ValueError:
        raise Http404
    st = services.shift_status(request.user, code, d)
    form = ExtensionRequestForm(request.POST)
    if not st.is_open and st.pending_request is None and form.is_valid():
        er = ExtensionRequest.objects.create(user=request.user, shift_code=code, shift_date=d,
                                             reason=form.cleaned_data["reason"])
        audit.record(AuditLog.EXTENSION_REQUESTED, request=request,
                     detail=f"request #{er.pk} for {code} shift {d}")
        messages.success(request, "Extension request submitted. Status: Pending.")
    elif st.is_open:
        messages.error(request, "Uploading is still open for that shift; no extension is needed.")
    elif st.pending_request is not None:
        messages.error(request, "You already have a pending request for that shift.")
    else:
        messages.error(request, "A reason is required.")
    return redirect("shifts:status")


# --- Administrator pages ---------------------------------------------------

@admin_only
def shift_settings(request):
    for code in services.SHIFT_CODES:       # make sure the three rows exist
        services.get_config(code)
    FormSet = modelformset_factory(ShiftConfig, fields=("deadline_window_minutes", "warning_minutes",
                                                        "extension_minutes"), extra=0)
    qs = ShiftConfig.objects.order_by("id")
    if request.method == "POST":
        formset = FormSet(request.POST, queryset=qs)
        if formset.is_valid():
            for form in formset.forms:
                if form.has_changed():
                    form.save()
                    audit.record(AuditLog.CONFIG_CHANGE, request=request,
                                 detail=f"shift {form.instance.code}: " + ", ".join(
                                     f"{f}={form.cleaned_data[f]}" for f in form.changed_data))
            messages.success(request, "Shift settings saved.")
            return redirect("shifts:settings")
    else:
        formset = FormSet(queryset=qs)
    rows = [(services.SHIFT_DEFS[f.instance.code][0], f) for f in formset.forms]
    return render(request, "shifts/settings.html", {"formset": formset, "rows": rows})


@admin_only
def extension_review(request):
    return render(request, "shifts/extensions.html", {
        "pending": ExtensionRequest.objects.filter(status=ExtensionRequest.Status.PENDING)
                                           .select_related("user").order_by("created_at"),
        "history": ExtensionRequest.objects.exclude(status=ExtensionRequest.Status.PENDING)
                                           .select_related("user", "decided_by")[:50],
    })


@admin_only
@require_POST
def extension_decide(request, pk):
    er = get_object_or_404(ExtensionRequest, pk=pk)
    decision = request.POST.get("decision")
    if er.status != ExtensionRequest.Status.PENDING or decision not in ("approve", "reject"):
        messages.error(request, "That request cannot be decided.")
        return redirect("shifts:extensions")
    now = timezone.now()
    er.decided_by, er.decided_at = request.user, now
    if decision == "approve":
        er.status = ExtensionRequest.Status.APPROVED
        er.expires_at = now + timedelta(minutes=services.get_config(er.shift_code).extension_minutes)
    else:
        er.status = ExtensionRequest.Status.REJECTED
    er.save()
    audit.record(AuditLog.EXTENSION_DECISION, request=request,
                 detail=f"request #{er.pk} ({er.user.username}, {er.shift_code} {er.shift_date}) {er.status}")
    messages.success(request, f"Request {er.status}.")
    return redirect("shifts:extensions")
