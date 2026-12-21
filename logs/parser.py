"""
Log parser: converts web-server access log content into structured records.

Supported inputs
  * Apache Combined Log Format (.txt / .log)
  * CSV with header: ip,timestamp,method,uri,protocol,status,bytes,referrer,user_agent

All log content is hostile. This module only ever treats it as inert text:
it never evaluates, executes or renders anything. The URI is URL-decoded
(twice, to catch double encoding) so that rules can match both forms.
"""
import csv
import io
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from urllib.parse import unquote

from django.utils import timezone

CSV_HEADER = ["ip", "timestamp", "method", "uri", "protocol", "status", "bytes", "referrer", "user_agent"]
MAX_LINE_LENGTH = 65536       # longer lines are treated as malformed
MAX_RAW_LENGTH = 4000         # raw text kept on a record (evidence is truncated further on output)

_Q = r'"((?:[^"\\]|\\.)*)"'   # quoted field that may contain escaped quotes
COMBINED_RE = re.compile(
    r'^(\S+) (\S+) (\S+) \[([^\]]+)\] ' + _Q + r' (\d{3}) (\d+|-) ' + _Q + ' ' + _Q + r'\s*$')
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def clean_text(value: str, limit: int = 200) -> str:
    """Replace control characters and truncate. Output escaping is done by templates."""
    value = _CONTROL_RE.sub("?", value or "")
    return value if len(value) <= limit else value[:limit] + "…"


def decode_uri(uri: str) -> str:
    """URL-decode twice so %252e%252e is also seen as '..'."""
    return unquote(unquote(uri, errors="replace"), errors="replace")


@dataclass(frozen=True)
class LogRecord:
    line_no: int
    ip: str
    timestamp: datetime
    method: str
    uri_raw: str
    uri: str                      # URL-decoded
    protocol: str
    status: int
    bytes_sent: int
    referrer: str
    user_agent: str
    raw: str
    request_malformed: bool = False   # request line not "METHOD URI PROTOCOL"


@dataclass
class ParseResult:
    fmt: str
    records: list = field(default_factory=list)
    malformed: list = field(default_factory=list)   # [(line_no, reason)]
    total_lines: int = 0                            # non-blank data lines examined
    header_error: Optional[str] = None

    @property
    def malformed_count(self):
        return len(self.malformed)


def parse_timestamp(value: str) -> datetime:
    """Apache '10/Mar/2026:07:00:00 +0000' or ISO-8601. Naive values use the current timezone."""
    value = value.strip()
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        pass
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))   # ValueError if invalid
    return timezone.make_aware(dt) if timezone.is_naive(dt) else dt


def _split_request(request: str):
    parts = request.split(" ")
    if len(parts) >= 3:
        method, protocol, uri = parts[0], parts[-1], " ".join(parts[1:-1])
    elif len(parts) == 2:
        method, uri, protocol = parts[0], parts[1], ""
    else:
        method, uri, protocol = "", parts[0], ""
    ok = len(parts) >= 3 and method.isalpha() and protocol.upper().startswith("HTTP/")
    return method, uri, protocol, not ok


def build_record(line_no, ip, ts, method, uri, protocol, status, nbytes, referrer, ua, raw,
                 request_malformed=False) -> LogRecord:
    """Validate fields and build a record. Raises ValueError(reason) when a field is invalid."""
    # "missing ..." reasons feed the A09 rule (entries missing timestamp, IP or status).
    if ip.strip() in ("", "-"):
        raise ValueError("missing IP address")
    if ts.strip() in ("", "-"):
        raise ValueError("missing timestamp")
    if str(status).strip() in ("", "-"):
        raise ValueError("missing status")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("invalid IP address")
    try:
        timestamp = parse_timestamp(ts)
    except ValueError:
        raise ValueError("invalid timestamp")
    if not str(status).isdigit() or not 100 <= int(status) <= 599:
        raise ValueError("invalid status code")
    nbytes = str(nbytes).strip()
    if nbytes not in ("-", "") and not nbytes.isdigit():
        raise ValueError("invalid byte count")
    return LogRecord(
        line_no=line_no, ip=ip, timestamp=timestamp, method=method, uri_raw=uri, uri=decode_uri(uri),
        protocol=protocol, status=int(status), bytes_sent=int(nbytes) if nbytes.isdigit() else 0,
        referrer=referrer, user_agent=ua, raw=raw[:MAX_RAW_LENGTH], request_malformed=request_malformed)


_LOOSE_RE = re.compile(r'^(\S*) \S* \S* \[([^\]]*)\] "(?:[^"\\]|\\.)*" (\S*)')


def _diagnose_combined(line: str):
    """For a line that fails the strict regex, say whether a key field is missing."""
    m = _LOOSE_RE.match(line)
    if not m:
        return None
    ip, ts, status = m.groups()
    if ip in ("", "-"):
        return "missing IP address"
    if ts.strip() in ("", "-"):
        return "missing timestamp"
    if status in ("", "-"):
        return "missing status"
    return None


def parse_combined_line(line_no: int, line: str) -> LogRecord:
    if len(line) > MAX_LINE_LENGTH:
        raise ValueError("line too long")
    m = COMBINED_RE.match(line)
    if not m:
        raise ValueError(_diagnose_combined(line) or "not in Apache Combined format")
    ip, _ident, _user, ts, request, status, nbytes, referrer, ua = m.groups()
    method, uri, protocol, bad = _split_request(request)
    return build_record(line_no, ip, ts, method, uri, protocol, status, nbytes, referrer, ua, line, bad)


def _parse_combined(text: str) -> ParseResult:
    result = ParseResult(fmt="combined")
    for line_no, line in enumerate(text.split("\n"), start=1):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        result.total_lines += 1
        try:
            result.records.append(parse_combined_line(line_no, line))
        except ValueError as exc:
            result.malformed.append((line_no, str(exc)))
    return result


def _parse_csv(text: str) -> ParseResult:
    result = ParseResult(fmt="csv")
    reader = csv.reader(io.StringIO(text, newline=""))
    header_seen = False
    try:
        for row in reader:
            line_no = reader.line_num
            if not row or not any(c.strip() for c in row):
                continue
            if not header_seen:
                header_seen = True
                if [c.strip().lower() for c in row] != CSV_HEADER:
                    result.header_error = "CSV header must be exactly: " + ",".join(CSV_HEADER)
                    return result
                continue
            result.total_lines += 1
            if len(row) != len(CSV_HEADER):
                result.malformed.append((line_no, f"expected {len(CSV_HEADER)} columns, found {len(row)}"))
                continue
            ip, ts, method, uri, protocol, status, nbytes, referrer, ua = row
            raw = ",".join(row)
            try:
                if len(raw) > MAX_LINE_LENGTH:
                    raise ValueError("line too long")
                bad = not (method.isalpha() and protocol.upper().startswith("HTTP/"))
                result.records.append(build_record(line_no, ip.strip(), ts, method, uri, protocol,
                                                   status.strip(), nbytes, referrer, ua, raw, bad))
            except ValueError as exc:
                result.malformed.append((line_no, str(exc)))
    except csv.Error as exc:
        result.malformed.append((reader.line_num, f"CSV error: {exc}"))
        result.total_lines += 1
    if not header_seen:
        result.header_error = "CSV file has no header row."
    return result


def parse_text(text: str, fmt: str) -> ParseResult:
    """fmt is 'csv' or 'combined'."""
    return _parse_csv(text) if fmt == "csv" else _parse_combined(text)


def format_for_filename(filename: str) -> str:
    return "csv" if filename.lower().endswith(".csv") else "combined"
