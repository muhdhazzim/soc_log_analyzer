"""Submission records (accepted uploads and rejected attempts)."""
from django.conf import settings
from django.db import models


class SubmissionQuerySet(models.QuerySet):
    def visible_to(self, user):
        """Visibility rule: analysts see only their own submissions, admins see everything."""
        if user.is_authenticated and user.is_system_admin:
            return self
        return self.filter(user=user) if user.is_authenticated else self.none()


class Submission(models.Model):
    class Integrity(models.TextChoices):
        NOT_CHECKED = "not_checked", "Not checked"
        VERIFIED = "verified", "Verified"
        MISMATCH = "mismatch", "MISMATCH"

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="submissions")
    employee_id = models.CharField(max_length=32)          # snapshot used in the hash
    shift_code = models.CharField(max_length=5)
    shift_date = models.DateField()
    original_filename = models.CharField(max_length=120)   # display only; never used on disk
    submitted_at = models.DateTimeField()                  # set explicitly: it is part of the hash
    file_size = models.PositiveBigIntegerField(default=0)

    accepted = models.BooleanField(default=False)
    rejection_reason = models.TextField(blank=True)
    stored_name = models.CharField(max_length=40, blank=True)   # random file name in protected dir
    sha256 = models.CharField(max_length=64, blank=True)

    total_lines = models.PositiveIntegerField(default=0)
    entry_count = models.PositiveIntegerField(default=0)
    malformed_count = models.PositiveIntegerField(default=0)

    integrity_status = models.CharField(max_length=12, choices=Integrity.choices, default=Integrity.NOT_CHECKED)
    last_verified_at = models.DateTimeField(null=True, blank=True)
    analyzed_at = models.DateTimeField(null=True, blank=True)   # set when detection has run

    objects = SubmissionQuerySet.as_manager()

    class Meta:
        ordering = ["-submitted_at"]
