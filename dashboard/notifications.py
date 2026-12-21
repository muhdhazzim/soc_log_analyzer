"""Create in-app alerts when findings at or above the configured minimum severity are found."""
from accounts.models import User
from detection.models import SEVERITY_RANK

from .models import AlertConfig, Notification


def notify_for_submission(sub):
    """Notify the submitting analyst and every active administrator. Returns findings counted."""
    minimum = AlertConfig.get().min_severity
    floor = SEVERITY_RANK[minimum]
    severities = [f.severity for f in sub.findings.all()]
    matching = [s for s in severities if SEVERITY_RANK.get(s, 0) >= floor]
    if not matching:
        return 0
    top = max(matching, key=lambda s: SEVERITY_RANK[s])
    message = (f"{len(matching)} finding(s) at {minimum} or above in submission #{sub.pk} "
               f"({sub.shift_code} shift {sub.shift_date:%Y-%m-%d}); highest severity: {top}.")
    recipients = {sub.user_id}
    recipients.update(User.objects.filter(role=User.Role.ADMIN, is_active=True).values_list("pk", flat=True))
    Notification.objects.bulk_create([
        Notification(user_id=uid, submission=sub, highest_severity=top, message=message)
        for uid in recipients])
    return len(matching)
