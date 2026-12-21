"""
Rule-based detection engine (no machine learning).

`analyze()` is a pure function: parsed log + Rule rows + shift window -> list of Hits.
Rules, patterns and thresholds come from the Rule table; this module only knows HOW
each rule_id is evaluated.

Precedence for 401/403 (see README): a response on an authentication endpoint is evaluated
only under A07; any other 403 only under A01-FORBIDDEN-403.
"""
import itertools
import logging
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Optional

from logs.parser import clean_text

from .defaults import AUTH_ENDPOINT_PATTERN

log = logging.getLogger(__name__)
MAX_FINDINGS_PER_RULE = 200      # protects the database from floods of identical findings
EVIDENCE_LIMIT = 300


@dataclass
class Hit:
    rule_id: str
    line_number: int
    timestamp: Optional[datetime]
    ip: Optional[str]
    evidence: str


@lru_cache(maxsize=256)
def _rx(pattern: str):
    """Compile a rule pattern (case-insensitive). A bad admin-edited pattern disables the rule."""
    if not pattern:
        return None
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        log.warning("Invalid rule pattern ignored: %r", pattern)
        return None


def _evidence(rec, summary=""):
    text = f"{summary} | {rec.raw}" if summary else rec.raw
    return clean_text(text, EVIDENCE_LIMIT)


def _hit(rule, rec, summary=""):
    return Hit(rule.rule_id, rec.line_no, rec.timestamp, rec.ip, _evidence(rec, summary))


def _path(rec):
    """Decoded request path without the query string, lower-case."""
    return rec.uri.split("?", 1)[0].lower()


def _uri_texts(rec):
    """Raw and decoded URI (and '+' as space) so rules match both forms."""
    return {rec.uri_raw, rec.uri, rec.uri.replace("+", " "), rec.uri_raw.replace("+", " ")}


def _uri_matches(rx, rec):
    return any(rx.search(t) for t in _uri_texts(rec))


class Context:
    def __init__(self, parsed, rules, window, now):
        self.parsed = parsed
        self.rules = rules
        self.window_start, self.window_end = window
        self.now = now
        # Chronological order (stable by line number) for time-window rules.
        self.records = sorted(parsed.records, key=lambda r: (r.timestamp, r.line_no))
        auth_rule = rules.get("A07-AUTH-FAILURES")
        self.auth_rx = _rx(auth_rule.pattern if auth_rule and auth_rule.pattern else AUTH_ENDPOINT_PATTERN)

    def is_auth_path(self, rec):
        return bool(self.auth_rx and self.auth_rx.search(_path(rec)))


def _bursts(events, threshold, window):
    """Sliding window. events: [(timestamp, distinct_key, record)] in time order.
    Yields (trigger_record, events_in_window, distinct_count) whenever `threshold` distinct keys
    fall within `window`, then resets so one burst yields one finding."""
    dq = deque()
    for ev in events:
        dq.append(ev)
        while dq and ev[0] - dq[0][0] > window:
            dq.popleft()
        distinct = len({e[1] for e in dq})
        if distinct >= threshold:
            yield ev[2], list(dq), distinct
            dq.clear()


def _window(rule, default=5):
    return timedelta(minutes=rule.window_minutes or default)


# ---------------------------------------------------------------------------- pattern rules

def _pattern_on_uri(ctx, rule):
    rx = _rx(rule.pattern)
    if rx:
        for rec in ctx.records:
            if _uri_matches(rx, rec):
                yield _hit(rule, rec)


def _forced_browsing(ctx, rule):
    rx = _rx(rule.pattern)
    if rx:
        for rec in ctx.records:
            if rx.search(_path(rec)) and not ctx.is_auth_path(rec):   # /admin/login is an auth endpoint
                yield _hit(rule, rec)


def _forbidden_403(ctx, rule):
    # Precedence: 403 on authentication endpoints belongs to A07, not here.
    for rec in ctx.records:
        if rec.status == 403 and not ctx.is_auth_path(rec):
            yield _hit(rule, rec, "403 Forbidden")


def _exposed_files(ctx, rule):
    rx = _rx(rule.pattern)
    if rx:
        for rec in ctx.records:
            if rx.search(_path(rec)):
                yield _hit(rule, rec)


def _scanner_ua(ctx, rule):
    rx = _rx(rule.pattern)
    if rx:
        for rec in ctx.records:
            if rx.search(rec.user_agent or ""):
                yield _hit(rule, rec)


# ---------------------------------------------------------------------------- threshold rules

_ID_RE = re.compile(r"(?:/(\d+)(?=[/?]|$))|(?:[?&](?:id|uid|user_id|userid|account|order|doc)=(\d+))", re.I)


def _id_enumeration(ctx, rule):
    groups = defaultdict(list)
    for rec in ctx.records:
        m = _ID_RE.search(rec.uri)
        if m:
            template = _ID_RE.sub("{id}", rec.uri)
            groups[(rec.ip, template)].append((rec.timestamp, m.group(1) or m.group(2), rec))
    for (ip, template), events in groups.items():
        for trig, _evs, n in _bursts(events, rule.threshold or 20, _window(rule)):
            yield _hit(rule, trig, f"{n} distinct IDs from {ip} in {rule.window_minutes or 5} min")


def _auth_failed(rec):
    """Failure = 401/403 on any method, or a POST answered with 200/400 (login form re-shown/rejected)."""
    return rec.status in (401, 403) or (rec.method.upper() == "POST" and rec.status in (200, 400))


def _auth_failures(ctx, rule):
    groups = defaultdict(list)
    for rec in ctx.records:
        if ctx.is_auth_path(rec) and _auth_failed(rec):
            groups[rec.ip].append((rec.timestamp, rec.line_no, rec))
    for ip, events in groups.items():
        for trig, _evs, n in _bursts(events, rule.threshold or 5, _window(rule)):
            yield _hit(rule, trig, f"{n} failed auth requests from {ip} in {rule.window_minutes or 5} min")


def _status_burst(ctx, rule, predicate, per_ip, label):
    groups = defaultdict(list)
    for rec in ctx.records:
        if predicate(rec):
            groups[rec.ip if per_ip else "*"].append((rec.timestamp, rec.line_no, rec))
    for key, events in groups.items():
        for trig, _evs, n in _bursts(events, rule.threshold or 10, _window(rule)):
            yield _hit(rule, trig, f"{n} {label} in {rule.window_minutes or 5} min")


def _5xx_burst(ctx, rule):
    return _status_burst(ctx, rule, lambda r: r.status >= 500, False, "5xx errors")


def _404_burst(ctx, rule):
    return _status_burst(ctx, rule, lambda r: r.status == 404, True, "404 errors from one IP")


def _long_uri(ctx, rule):
    limit = rule.threshold or 2000
    for rec in ctx.records:
        if len(rec.uri_raw) > limit:
            yield _hit(rule, rec, f"URI length {len(rec.uri_raw)} > {limit}")


def _malformed_request(ctx, rule):
    for rec in ctx.records:
        if rec.request_malformed or rec.status == 400:
            yield _hit(rule, rec, "malformed/invalid request")


# ---------------------------------------------------------------------------- A09 (file level)

def _effective_window(ctx):
    """Shift window; the end is capped at 'now' so a mid-shift upload is not penalised."""
    end = ctx.window_end
    if ctx.now and ctx.now < end:
        end = ctx.now
    return ctx.window_start, end


def _clamp(ts, lo, hi):
    return max(lo, min(hi, ts))


def _log_gap(ctx, rule):
    if not ctx.records:
        return
    start, end = _effective_window(ctx)
    limit = timedelta(minutes=rule.threshold or 30)
    points = [(start, ctx.records[0])] + [(_clamp(r.timestamp, start, end), r) for r in ctx.records] \
             + [(end, ctx.records[-1])]
    for (t1, _r1), (t2, r2) in zip(points, points[1:]):
        if t2 - t1 > limit:
            minutes = int((t2 - t1).total_seconds() // 60)
            yield Hit(rule.rule_id, r2.line_no, t1, None,
                      clean_text(f"No log entries for {minutes} min (limit {rule.threshold or 30})", EVIDENCE_LIMIT))


def _low_coverage(ctx, rule):
    if not ctx.records:
        return
    start, end = _effective_window(ctx)
    total = (end - start).total_seconds()
    if total <= 0:
        return
    first = _clamp(ctx.records[0].timestamp, start, end)
    last = _clamp(ctx.records[-1].timestamp, start, end)
    coverage = (last - first).total_seconds() / total * 100
    if coverage < (rule.threshold or 80):
        yield Hit(rule.rule_id, ctx.records[0].line_no, first, None,
                  clean_text(f"File covers {coverage:.0f}% of the shift window (minimum {rule.threshold or 80}%)",
                             EVIDENCE_LIMIT))


def _missing_fields(ctx, rule):
    bad = [(n, why) for n, why in ctx.parsed.malformed if why.startswith("missing")]
    if bad:
        lines = ", ".join(str(n) for n, _ in bad[:10])
        yield Hit(rule.rule_id, bad[0][0], None, None,
                  clean_text(f"{len(bad)} entries missing timestamp, IP or status (lines: {lines})", EVIDENCE_LIMIT))


DETECTORS = {
    "A01-PATH-TRAVERSAL": _pattern_on_uri,
    "A01-FORCED-BROWSING": _forced_browsing,
    "A01-FORBIDDEN-403": _forbidden_403,
    "A01-ID-ENUMERATION": _id_enumeration,
    "A02-EXPOSED-FILES": _exposed_files,
    "A02-DIR-LISTING": _pattern_on_uri,
    "A02-SCANNER-UA": _scanner_ua,
    "A05-SQLI": _pattern_on_uri,
    "A05-XSS": _pattern_on_uri,
    "A05-CMD-INJECTION": _pattern_on_uri,
    "A05-LFI-RFI": _pattern_on_uri,
    "A07-AUTH-FAILURES": _auth_failures,
    "A09-LOG-GAP": _log_gap,
    "A09-LOW-COVERAGE": _low_coverage,
    "A09-MISSING-FIELDS": _missing_fields,
    "A10-5XX-BURST": _5xx_burst,
    "A10-404-BURST": _404_burst,
    "A10-LONG-URI": _long_uri,
    "A10-MALFORMED-REQUEST": _malformed_request,
}


def analyze(parsed, rules, window, now=None, max_per_rule=MAX_FINDINGS_PER_RULE):
    """rules: dict rule_id -> Rule. window: (shift_start, shift_end). Returns a list of Hit."""
    ctx = Context(parsed, rules, window, now)
    hits = []
    for rule_id, detector in DETECTORS.items():
        rule = rules.get(rule_id)
        if rule is None or not rule.enabled:
            continue
        hits.extend(itertools.islice(detector(ctx, rule), max_per_rule))
    hits.sort(key=lambda h: (h.line_number, h.rule_id))
    return hits
