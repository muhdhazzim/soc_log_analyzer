"""Dashboard pages: overview, flagged-entries table, threat details, analysis summary, notifications.

Every view is protected by a role decorator and reads data only through `visible_to()` so an
analyst can never see another analyst's submissions or findings.
"""
from datetime import date

from django.core.paginator import Paginator
from django.db.models import Case, Count, IntegerField, Q, Sum, Value, When
from django.db.models.functions import TruncHour
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.decorators import any_role_required
from audit import service as audit
from audit.models import AuditLog
from detection.models import CATEGORY_NAMES, SEVERITIES, Finding, Rule
from logs import parser, storage
from logs.models import Submission
from shifts import services as shift_services

from .forms import FindingFilterForm
from .models import Notification

SEVERITY_COLORS = {"Critical": "#b91c1c", "High": "#ea580c", "Medium": "#ca8a04", "Low": "#2563eb"}
PAGE_SIZE = 25
SORTS = {"time": "timestamp", "line": "line_number", "ip": "ip", "category": "owasp_category",
         "rule": "rule_id", "shift": "submission__shift_date", "severity": "sev_rank"}


def _chart_data(findings, submissions):
    by_cat = {r["owasp_category"]: r["n"] for r in findings.values("owasp_category").annotate(n=Count("id"))}
    by_sev = {r["severity"]: r["n"] for r in findings.values("severity").annotate(n=Count("id"))}
    over_time = (findings.exclude(timestamp__isnull=True).annotate(h=TruncHour("timestamp"))
                 .values("h").annotate(n=Count("id")).order_by("h"))
    top_ips = (findings.exclude(ip__isnull=True).values("ip").annotate(n=Count("id")).order_by("-n", "ip")[:10])
    by_shift = {r["shift_code"]: r["n"] for r in
                submissions.filter(accepted=True).values("shift_code").annotate(n=Count("id"))}
    return {
        "categories": {"labels": [CATEGORY_NAMES[c] for c in CATEGORY_NAMES],
                       "values": [by_cat.get(c, 0) for c in CATEGORY_NAMES]},
        "severity": {"labels": SEVERITIES, "values": [by_sev.get(s, 0) for s in SEVERITIES],
                     "colors": [SEVERITY_COLORS[s] for s in SEVERITIES]},
        "time": {"labels": [timezone.localtime(r["h"]).strftime("%Y-%m-%d %H:00") for r in over_time],
                 "values": [r["n"] for r in over_time]},
        "ips": {"labels": [str(r["ip"]) for r in top_ips], "values": [r["n"] for r in top_ips]},
        "shifts": {"labels": [shift_services.SHIFT_DEFS[c][0] for c in shift_services.SHIFT_CODES],
                   "values": [by_shift.get(c, 0) for c in shift_services.SHIFT_CODES]},
    }


@any_role_required
def overview(request):
    """Security Overview: KPI cards and Chart.js charts (data embedded with json_script)."""
    audit.record(AuditLog.DASHBOARD_ACCESS, request=request)
    findings = Finding.objects.visible_to(request.user)
    submissions = Submission.objects.visible_to(request.user)
    accepted = submissions.filter(accepted=True)
    code, d = shift_services.occurrence_at(timezone.now())
    sev = {r["severity"]: r["n"] for r in findings.values("severity").annotate(n=Count("id"))}
    kpis = {
        "total_entries": accepted.aggregate(n=Sum("entry_count"))["n"] or 0,
        "flagged_entries": findings.values("submission_id", "line_number").distinct().count(),
        "critical": sev.get("Critical", 0),
        "high": sev.get("High", 0),
        "malformed": accepted.aggregate(n=Sum("malformed_count"))["n"] or 0,
        "current_shift_submissions": accepted.filter(shift_code=code, shift_date=d).count(),
        "current_shift_name": shift_services.SHIFT_DEFS[code][0],
    }
    latest_alerts = request.user.notifications.filter(read=False)[:3]
    return render(request, "dashboard/overview.html", {
        "kpis": kpis, "chart_data": _chart_data(findings, submissions), "latest_alerts": latest_alerts})


def _sorted_links(request, current_sort, current_dir):
    """Header links that toggle the sort direction and keep the filters."""
    links = {}
    for key in SORTS:
        q = request.GET.copy()
        q.pop("page", None)
        q["sort"] = key
        q["dir"] = "asc" if (key == current_sort and current_dir == "desc") else "desc"
        links[key] = q.urlencode()
    return links


@any_role_required
def entries(request):
    """Filterable, searchable, sortable, paginated table of flagged entries (findings)."""
    form = FindingFilterForm(request.GET or None)
    qs = Finding.objects.visible_to(request.user).select_related("submission")
    if form.is_valid():
        c = form.cleaned_data
        if c["shift"]:
            qs = qs.filter(submission__shift_code=c["shift"])
        if c["date_from"]:
            qs = qs.filter(submission__shift_date__gte=c["date_from"])
        if c["date_to"]:
            qs = qs.filter(submission__shift_date__lte=c["date_to"])
        if c["category"]:
            qs = qs.filter(owasp_category=c["category"])
        if c["severity"]:
            qs = qs.filter(severity=c["severity"])
        if c["ip"]:
            qs = qs.filter(ip__icontains=c["ip"].strip())
        if c["q"]:
            term = c["q"].strip()
            qs = qs.filter(Q(rule_id__icontains=term) | Q(evidence__icontains=term)
                           | Q(ip__icontains=term) | Q(owasp_category__icontains=term))
    qs = qs.annotate(sev_rank=Case(
        *[When(severity=s, then=Value(r)) for s, r in (("Critical", 4), ("High", 3), ("Medium", 2), ("Low", 1))],
        default=Value(0), output_field=IntegerField()))
    sort = request.GET.get("sort") if request.GET.get("sort") in SORTS else "time"
    direction = "asc" if request.GET.get("dir") == "asc" else "desc"
    qs = qs.order_by(("" if direction == "asc" else "-") + SORTS[sort], "-id")

    page = Paginator(qs, PAGE_SIZE).get_page(request.GET.get("page"))
    keep = request.GET.copy()
    keep.pop("page", None)
    return render(request, "dashboard/entries.html", {
        "form": form, "page": page, "sort": sort, "dir": direction,
        "sort_links": _sorted_links(request, sort, direction), "querystring": keep.urlencode()})


def raw_line(finding):
    """The log line the finding points at, sanitised. Falls back to the stored evidence."""
    sub = finding.submission
    try:
        text = storage.read_bytes(sub.stored_name).decode("utf-8", errors="replace")
        lines = text.split("\n")
        return parser.clean_text(lines[finding.line_number - 1].rstrip("\r"), 1000)
    except (OSError, ValueError, IndexError):
        return finding.evidence


@any_role_required
def finding_detail(request, pk):
    """Threat details for one finding. Output is escaped by the template (autoescape)."""
    finding = get_object_or_404(Finding.objects.visible_to(request.user).select_related("submission"), pk=pk)
    return render(request, "dashboard/finding_detail.html", {
        "f": finding, "rule": Rule.objects.filter(rule_id=finding.rule_id).first(),
        "raw": raw_line(finding)})


@any_role_required
def analysis_list(request):
    subs = Submission.objects.visible_to(request.user).select_related("user") \
        .annotate(finding_total=Count("findings"))
    page = Paginator(subs, PAGE_SIZE).get_page(request.GET.get("page"))
    return render(request, "dashboard/analysis_list.html", {"page": page})


@any_role_required
def analysis_detail(request, pk):
    """Per-submission report: counts, category breakdown, validation result, hash status."""
    sub = get_object_or_404(Submission.objects.visible_to(request.user).select_related("user"), pk=pk)
    findings = sub.findings.all()
    sev = {r["severity"]: r["n"] for r in findings.values("severity").annotate(n=Count("id"))}
    cat = {r["owasp_category"]: r["n"] for r in findings.values("owasp_category").annotate(n=Count("id"))}
    return render(request, "dashboard/analysis_detail.html", {
        "sub": sub,
        "findings": findings.order_by("line_number", "rule_id"),
        "generated_at": timezone.now(),
        "total_findings": findings.count(),
        "flagged_lines": findings.values("line_number").distinct().count(),
        "severity_rows": [(s, sev.get(s, 0)) for s in SEVERITIES],
        "category_rows": [(CATEGORY_NAMES[c], cat.get(c, 0)) for c in CATEGORY_NAMES],
        "rule_rows": findings.values("rule_id").annotate(n=Count("id")).order_by("-n", "rule_id"),
        "checks": ["Format and size", "Timestamp validity", "Integrity"],
        "rejection_lines": sub.rejection_reason.splitlines(),
    })


@any_role_required
def notifications(request):
    items = request.user.notifications.select_related("submission")[:100]
    return render(request, "dashboard/notifications.html", {"items": items})


@any_role_required
@require_POST
def notifications_read(request):
    request.user.notifications.filter(read=False).update(read=True)
    return redirect("dashboard:notifications")
