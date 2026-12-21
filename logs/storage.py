"""Secure file storage (outside any web root, random names) and hash-based integrity verification.

NOTE: the SHA-256 value is hash-based integrity verification. It is NOT a digital
signature: it proves the stored bytes still match what was recorded, not who made them.
"""
import hashlib
import hmac
import re
import secrets
from datetime import timezone as dt_timezone

from django.conf import settings

_NAME_RE = re.compile(r"^[0-9a-f]{32}\.dat$")


def _path(stored_name: str):
    if not _NAME_RE.match(stored_name or ""):          # blocks path traversal
        raise ValueError("invalid stored file name")
    return settings.PROTECTED_UPLOAD_DIR / stored_name


def save_bytes(data: bytes) -> str:
    """Write under a random name; the original file name is never used on disk."""
    settings.PROTECTED_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    name = secrets.token_hex(16) + ".dat"
    with open(_path(name), "xb") as fh:
        fh.write(data)
    return name


def read_bytes(stored_name: str) -> bytes:
    with open(_path(stored_name), "rb") as fh:
        return fh.read()


def delete_file(stored_name: str):
    try:
        _path(stored_name).unlink()
    except (FileNotFoundError, ValueError):
        pass


def timestamp_text(submitted_at) -> str:
    """Canonical text of the submission time used inside the hash (UTC ISO-8601)."""
    return submitted_at.astimezone(dt_timezone.utc).isoformat()


def compute_hash(employee_id: str, content: bytes, submitted_at) -> str:
    """SHA-256 over: employee_id + file content + submission timestamp."""
    h = hashlib.sha256()
    h.update(employee_id.encode("utf-8"))
    h.update(content)
    h.update(timestamp_text(submitted_at).encode("utf-8"))
    return h.hexdigest()


def verify_submission(sub):
    """Recompute the hash from stored data. Returns (ok, message)."""
    try:
        content = read_bytes(sub.stored_name)
    except (FileNotFoundError, ValueError):
        return False, "stored file is missing"
    recomputed = compute_hash(sub.employee_id, content, sub.submitted_at)
    if hmac.compare_digest(recomputed, sub.sha256):
        return True, "hash matches"
    return False, "hash does not match the stored value"
