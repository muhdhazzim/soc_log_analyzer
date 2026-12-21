"""Shift settings and extension requests."""
from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


def parse_warning_minutes(value: str) -> list[int]:
    """'30, 10' -> [30, 10]. Raises ValidationError on bad input."""
    try:
        parts = [int(p) for p in value.replace(" ", "").split(",") if p != ""]
    except ValueError:
        raise ValidationError("Warning times must be whole numbers separated by commas, e.g. 30,10.")
    if not parts or any(p <= 0 or p > 1440 for p in parts):
        raise ValidationError("Enter at least one warning time between 1 and 1440 minutes.")
    return sorted(set(parts), reverse=True)


class ShiftConfig(models.Model):
    """Administrator-editable settings for one of the three fixed shifts.
    Shift hours themselves are fixed (see shifts.services.SHIFT_DEFS)."""
    code = models.CharField(max_length=5, unique=True)
    deadline_window_minutes = models.PositiveIntegerField(
        default=120, validators=[MaxValueValidator(1440)],
        help_text="Minutes after shift end during which the log may still be uploaded.")
    warning_minutes = models.CharField(
        max_length=50, default="30,10", validators=[parse_warning_minutes],
        help_text="Minutes before the deadline at which warnings appear, e.g. 30,10.")
    extension_minutes = models.PositiveIntegerField(
        default=120, validators=[MinValueValidator(1), MaxValueValidator(1440)],
        help_text="How long uploading reopens after an extension is approved.")

    @property
    def warning_list(self):
        return parse_warning_minutes(self.warning_minutes)


class ExtensionRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="extension_requests")
    shift_code = models.CharField(max_length=5)
    shift_date = models.DateField(help_text="Date on which the shift STARTED.")
    reason = models.TextField(max_length=1000)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    created_at = models.DateTimeField(auto_now_add=True)
    decided_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    decided_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True, help_text="Set on approval.")

    class Meta:
        ordering = ["-created_at"]
