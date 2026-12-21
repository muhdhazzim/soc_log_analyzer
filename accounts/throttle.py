"""Rate limiting: lock an account or source IP after repeated failures."""
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from audit import service as audit
from audit.models import AuditLog

from .models import Throttle


def locked_until(scope, key):
    """Return the lock expiry (datetime) if (scope, key) is locked, else None."""
    if not key:
        return None
    t = Throttle.objects.filter(scope=scope, key=key.lower()).first()
    if t and t.locked_until:
        if t.locked_until > timezone.now():
            return t.locked_until
        # Lock expired: start from a clean slate.
        t.failures, t.locked_until = 0, None
        t.save(update_fields=["failures", "locked_until"])
    return None


def register_failure(scope, key, request=None, reason=""):
    """Count one failure. Returns True when this failure caused a lockout."""
    if not key:
        return False
    with transaction.atomic():
        t, _ = Throttle.objects.select_for_update().get_or_create(scope=scope, key=key.lower())
        t.failures += 1
        newly_locked = False
        if t.failures >= settings.LOGIN_MAX_FAILURES and not t.locked_until:
            t.locked_until = timezone.now() + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
            newly_locked = True
        t.save()
    if newly_locked:
        audit.record(AuditLog.LOCKOUT, request=request, username=key if scope == Throttle.Scope.USER else "",
                     detail=f"{scope} '{key}' locked for {settings.LOGIN_LOCKOUT_MINUTES} min ({reason})")
    return newly_locked


def reset(scope, key):
    Throttle.objects.filter(scope=scope, key=(key or "").lower()).update(failures=0, locked_until=None)
