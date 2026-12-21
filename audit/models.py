"""
Append-only audit trail.

AuditLog rows can be created but never changed or deleted:
  * Model.save() refuses to update an existing row.
  * Model.delete() and QuerySet.update()/delete() raise.
  * On PostgreSQL a trigger (see migration 0002) also blocks UPDATE/DELETE
    at database level.
"""
from django.conf import settings
from django.db import models


class AppendOnlyError(Exception):
    """Raised on any attempt to modify or delete an audit row."""


class AuditQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise AppendOnlyError("Audit rows cannot be updated.")

    def delete(self):
        raise AppendOnlyError("Audit rows cannot be deleted.")

    def bulk_update(self, *args, **kwargs):
        raise AppendOnlyError("Audit rows cannot be updated.")


class AuditLog(models.Model):
    # Action codes (kept as constants so tests and views never use bare strings).
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    LOGIN_BLOCKED = "login_blocked"
    PIN_SENT = "pin_sent"
    PIN_FAILURE = "pin_failure"
    LOCKOUT = "lockout"
    LOGOUT = "logout"
    DASHBOARD_ACCESS = "dashboard_access"
    UPLOAD_ACCEPTED = "upload_accepted"
    UPLOAD_REJECTED = "upload_rejected"
    HASH_VERIFIED = "hash_verified"
    HASH_MISMATCH = "hash_mismatch"
    EXTENSION_REQUESTED = "extension_requested"
    EXTENSION_DECISION = "extension_decision"
    USER_CHANGE = "user_change"
    CONFIG_CHANGE = "config_change"
    ACCESS_DENIED = "access_denied"

    ACTION_CHOICES = [(v, v.replace("_", " ").title()) for k, v in sorted(vars().items())
                      if k.isupper() and isinstance(v, str)]

    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.DO_NOTHING, db_constraint=False, related_name="+")
    username = models.CharField(max_length=150, blank=True)  # snapshot, also for unknown users
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    action = models.CharField(max_length=40, choices=ACTION_CHOICES, db_index=True)
    detail = models.CharField(max_length=500, blank=True)

    objects = AuditQuerySet.as_manager()

    class Meta:
        ordering = ["-timestamp", "-id"]

    def save(self, *args, **kwargs):
        if self.pk is not None and not self._state.adding:
            raise AppendOnlyError("Audit rows cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AppendOnlyError("Audit rows cannot be deleted.")

    def __str__(self):
        return f"{self.timestamp:%Y-%m-%d %H:%M:%S} {self.action} {self.username}"
