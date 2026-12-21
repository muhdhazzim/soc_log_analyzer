"""Helpers for writing audit rows and finding the client IP."""
from django.conf import settings

from .models import AuditLog


def get_client_ip(request):
    """Return the client IP. X-Forwarded-For is only trusted behind our Nginx."""
    if request is None:
        return None
    if settings.TRUST_PROXY_HEADERS:
        xff = request.META.get("HTTP_X_FORWARDED_FOR")
        if xff:
            return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


def record(action, request=None, user=None, username="", detail="", ip=None):
    """Append one audit row. NEVER pass passwords or PINs in `detail`."""
    if user is None and request is not None and getattr(request, "user", None) is not None \
            and request.user.is_authenticated:
        user = request.user
    if user is not None and not username:
        username = user.get_username()
    return AuditLog.objects.create(
        user=user,
        username=username[:150],
        ip_address=ip or get_client_ip(request),
        action=action,
        detail=detail[:500],
    )
