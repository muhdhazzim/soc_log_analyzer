"""
Shift logic (pure functions, easy to unit test).

Fixed 3-shift model:  day 06-14, swing 14-22, night 22-06 (crosses midnight).
A shift occurrence is identified by (code, shift_date) where shift_date is the
calendar date on which the shift STARTED, so the night shift that runs from
22:00 on the 5th to 06:00 on the 6th has shift_date = the 5th.
"""
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from typing import Optional

from django.utils import timezone

from .models import ExtensionRequest, ShiftConfig

DAY, SWING, NIGHT = "day", "swing", "night"
# code -> (display name, start hour, end hour)
SHIFT_DEFS = {
    DAY: ("Day", 6, 14),
    SWING: ("Swing/Evening", 14, 22),
    NIGHT: ("Night", 22, 6),
}
SHIFT_CODES = list(SHIFT_DEFS)


def get_config(code: str) -> ShiftConfig:
    cfg, _ = ShiftConfig.objects.get_or_create(code=code)
    return cfg


def shift_window(code: str, shift_date: date):
    """Return aware (start, end) datetimes of a shift occurrence."""
    _, start_h, end_h = SHIFT_DEFS[code]
    tz = timezone.get_current_timezone()
    start = datetime.combine(shift_date, time(start_h), tzinfo=tz)
    end_date = shift_date + timedelta(days=1) if end_h <= start_h else shift_date  # midnight crossing
    end = datetime.combine(end_date, time(end_h), tzinfo=tz)
    return start, end


def occurrence_at(moment: datetime):
    """Which shift (code, shift_date) does this moment belong to?"""
    local = timezone.localtime(moment)
    h = local.hour
    if 6 <= h < 14:
        return DAY, local.date()
    if 14 <= h < 22:
        return SWING, local.date()
    # 22:00-23:59 belongs to today's night shift; 00:00-05:59 to yesterday's.
    return NIGHT, local.date() if h >= 22 else local.date() - timedelta(days=1)


def base_deadline(code: str, shift_date: date) -> datetime:
    _, end = shift_window(code, shift_date)
    return end + timedelta(minutes=get_config(code).deadline_window_minutes)


def already_submitted(user, code, shift_date) -> bool:
    """Phase 3 replaces this with a real Submission lookup (warnings stop once uploaded)."""
    try:
        from logs.models import Submission
    except ImportError:
        return False
    return Submission.objects.filter(user=user, shift_code=code, shift_date=shift_date,
                                     accepted=True).exists()


@dataclass
class ShiftStatus:
    code: str
    name: str
    shift_date: date
    start: datetime
    end: datetime
    deadline: datetime                     # base deadline (shift end + window)
    effective_deadline: datetime           # includes an approved extension
    state: str                             # "open" or "locked"
    seconds_remaining: int
    extension: Optional[ExtensionRequest]  # approved & still active
    pending_request: Optional[ExtensionRequest]
    latest_request: Optional[ExtensionRequest]
    warning_level: Optional[str]           # None, "warning" or "urgent"

    @property
    def is_open(self):
        return self.state == "open"

    @property
    def can_request_extension(self):
        return self.state == "locked" and self.pending_request is None


def shift_status(user, code: str, shift_date: date, now: datetime = None) -> ShiftStatus:
    now = now or timezone.now()
    start, end = shift_window(code, shift_date)
    deadline = base_deadline(code, shift_date)
    requests = ExtensionRequest.objects.filter(user=user, shift_code=code, shift_date=shift_date)
    active_ext = requests.filter(status=ExtensionRequest.Status.APPROVED, expires_at__gte=now) \
                         .order_by("-expires_at").first()
    effective = max(deadline, active_ext.expires_at) if active_ext else deadline
    is_open = now <= effective
    remaining = int((effective - now).total_seconds()) if is_open else 0

    level = None
    if is_open and not already_submitted(user, code, shift_date):
        thresholds = get_config(code).warning_list           # descending, e.g. [30, 10]
        minutes_left = remaining / 60
        if minutes_left <= thresholds[-1]:
            level = "urgent"
        elif minutes_left <= thresholds[0]:
            level = "warning"

    return ShiftStatus(
        code=code, name=SHIFT_DEFS[code][0], shift_date=shift_date, start=start, end=end,
        deadline=deadline, effective_deadline=effective,
        state="open" if is_open else "locked", seconds_remaining=remaining,
        extension=active_ext,
        pending_request=requests.filter(status=ExtensionRequest.Status.PENDING).first(),
        latest_request=requests.first(),
        warning_level=level,
    )


def relevant_shifts(user, now: datetime = None):
    """Current shift and the one that just ended (still uploadable until its deadline)."""
    now = now or timezone.now()
    code, d = occurrence_at(now)
    start, _ = shift_window(code, d)
    prev_code, prev_date = occurrence_at(start - timedelta(seconds=1))
    return [shift_status(user, code, d, now), shift_status(user, prev_code, prev_date, now)]


def can_upload(user, code: str, shift_date: date, now: datetime = None) -> bool:
    """Server-side gate used by the upload view (Phase 3)."""
    return shift_status(user, code, shift_date, now).is_open
