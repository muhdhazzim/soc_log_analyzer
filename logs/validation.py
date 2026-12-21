"""
Pre-upload validation gatekeeper: EXACTLY three checks.

  1. Format and size   - extension, <= 10 MB, not empty, valid UTF-8 text (no binary content)
  2. Timestamp validity - every entry inside the shift window (+/- small tolerance)
  3. Integrity          - enough lines parse as valid entries (default 50%)

Malformed lines are counted and reported but do not by themselves reject a file.
"""
import os
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Optional

from django.conf import settings
from django.utils import timezone

from shifts import services as shift_services

from . import parser

CHECK_NAMES = ("Format and size", "Timestamp validity", "Integrity")


@dataclass
class CheckResult:
    name: str
    passed: bool = False
    reasons: list = field(default_factory=list)
    skipped: bool = False


@dataclass
class ValidationResult:
    checks: list
    parse: Optional[parser.ParseResult] = None

    @property
    def ok(self):
        return all(c.passed for c in self.checks)

    @property
    def reasons(self):
        return [f"{c.name}: {r}" for c in self.checks for r in c.reasons]


def check_format_and_size(filename: str, data: bytes):
    """Check 1. Returns (CheckResult, decoded_text_or_None)."""
    res = CheckResult(CHECK_NAMES[0])
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in settings.UPLOAD_ALLOWED_EXTENSIONS:
        res.reasons.append(f"File extension must be one of {', '.join(settings.UPLOAD_ALLOWED_EXTENSIONS)}.")
    if len(data) > settings.UPLOAD_MAX_BYTES:
        res.reasons.append(f"File is larger than the {settings.UPLOAD_MAX_BYTES // (1024 * 1024)} MB limit.")
        return res, None
    if len(data) == 0 or not data.strip():
        res.reasons.append("File is empty.")
        return res, None
    text = None
    try:
        text = data.decode("utf-8-sig")
        if "\x00" in text:                       # content check: NUL bytes mean binary data
            res.reasons.append("File contains binary data, not text.")
            text = None
    except UnicodeDecodeError:
        res.reasons.append("File is not valid UTF-8 text.")
    res.passed = not res.reasons
    return res, text if res.passed else None


def check_timestamps(parsed: parser.ParseResult, shift_code, shift_date, now=None) -> CheckResult:
    """Check 2. Entries must fall inside the shift window (plus tolerance)."""
    res = CheckResult(CHECK_NAMES[1])
    now = now or timezone.now()
    tol = timedelta(minutes=settings.TIMESTAMP_TOLERANCE_MINUTES)
    start, end = shift_services.shift_window(shift_code, shift_date)
    name = shift_services.SHIFT_DEFS[shift_code][0]
    if not parsed.records:
        res.reasons.append("No entries with a readable timestamp were found.")
        return res

    def fmt(dt):
        return timezone.localtime(dt).strftime("%Y-%m-%d %H:%M")

    window = f"{name} shift {fmt(start)} to {fmt(end)}"
    old = [r for r in parsed.records if r.timestamp < start - tol]
    future = [r for r in parsed.records if r.timestamp > now + tol]
    late = [r for r in parsed.records if r.timestamp > end + tol and r.timestamp <= now + tol]
    if old:
        res.reasons.append(f"{len(old)} entries are outdated (before the {window}); "
                           f"first at line {old[0].line_no} ({fmt(old[0].timestamp)}).")
    if future:
        res.reasons.append(f"{len(future)} entries are dated in the future; "
                           f"first at line {future[0].line_no} ({fmt(future[0].timestamp)}).")
    if late:
        res.reasons.append(f"{len(late)} entries are after the end of the {window}; "
                           f"first at line {late[0].line_no} ({fmt(late[0].timestamp)}).")
    res.passed = not res.reasons
    return res


def check_integrity(parsed: parser.ParseResult) -> CheckResult:
    """Check 3. A minimum share of lines must parse as valid entries."""
    res = CheckResult(CHECK_NAMES[2])
    if parsed.header_error:
        res.reasons.append(parsed.header_error)
        return res
    if parsed.total_lines == 0:
        res.reasons.append("File contains no log entries.")
        return res
    share = len(parsed.records) / parsed.total_lines
    if share < settings.MIN_VALID_LINE_SHARE:
        res.reasons.append(
            f"File appears corrupted: only {len(parsed.records)} of {parsed.total_lines} lines "
            f"({share:.0%}) are valid entries; at least {settings.MIN_VALID_LINE_SHARE:.0%} required "
            f"({parsed.malformed_count} malformed).")
    res.passed = not res.reasons
    return res


def validate_upload(filename: str, data: bytes, shift_code: str, shift_date, now=None) -> ValidationResult:
    c1, text = check_format_and_size(filename, data)
    if not c1.passed:
        skipped = [CheckResult(n, skipped=True) for n in CHECK_NAMES[1:]]
        return ValidationResult([c1] + skipped)
    parsed = parser.parse_text(text, parser.format_for_filename(filename))
    return ValidationResult([c1, check_timestamps(parsed, shift_code, shift_date, now),
                             check_integrity(parsed)], parse=parsed)
