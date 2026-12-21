"""Banner + notification badge for approaching upload deadlines (analysts only)."""
from . import services


def deadline_alerts(request):
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated or not user.is_analyst:
        return {}
    warnings = [s for s in services.relevant_shifts(user) if s.warning_level]
    return {"deadline_warnings": warnings, "deadline_badge_count": len(warnings)}
