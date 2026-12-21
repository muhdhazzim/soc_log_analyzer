"""Glue between stored submissions, the parser, the rule engine and the Finding table."""
from django.db import transaction
from django.utils import timezone

from logs import parser, storage
from shifts import services as shift_services

from . import engine
from .defaults import DEFAULT_RULES
from .models import Finding, Rule


def ensure_default_rules():
    """Create any missing default rules. Never overwrites an administrator's edits."""
    created = 0
    for spec in DEFAULT_RULES:
        _, was_created = Rule.objects.get_or_create(rule_id=spec["rule_id"], defaults=spec)
        created += was_created
    return created


def load_rules():
    ensure_default_rules()
    return {r.rule_id: r for r in Rule.objects.all()}


def analyze_submission(sub):
    """Parse the stored file, run all enabled rules and store Findings. Idempotent. Returns count."""
    text = storage.read_bytes(sub.stored_name).decode("utf-8-sig")
    parsed = parser.parse_text(text, parser.format_for_filename(sub.original_filename))
    window = shift_services.shift_window(sub.shift_code, sub.shift_date)
    rules = load_rules()
    hits = engine.analyze(parsed, rules, window, now=sub.submitted_at)
    findings = [
        Finding(submission=sub, rule_id=h.rule_id,
                owasp_category=rules[h.rule_id].category, severity=rules[h.rule_id].severity,
                line_number=h.line_number, timestamp=h.timestamp, ip=h.ip, evidence=h.evidence,
                recommendation=rules[h.rule_id].recommendation)
        for h in hits
    ]
    with transaction.atomic():
        sub.findings.all().delete()
        Finding.objects.bulk_create(findings)
        sub.analyzed_at = timezone.now()
        sub.save(update_fields=["analyzed_at"])
    return len(findings)
