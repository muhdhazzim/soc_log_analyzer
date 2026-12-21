"""Alert configuration and in-app notifications."""
from django.conf import settings
from django.db import models

from detection.models import SEVERITY_CHOICES


class AlertConfig(models.Model):
    """Singleton row (pk=1): minimum severity that triggers an in-app notification."""
    min_severity = models.CharField(max_length=8, choices=SEVERITY_CHOICES, default="High")

    @classmethod
    def get(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj


class Notification(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="notifications")
    submission = models.ForeignKey("logs.Submission", on_delete=models.CASCADE, related_name="+")
    highest_severity = models.CharField(max_length=8, choices=SEVERITY_CHOICES)
    message = models.CharField(max_length=300)     # built by us; never contains log content
    created_at = models.DateTimeField(auto_now_add=True)
    read = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at", "-id"]
