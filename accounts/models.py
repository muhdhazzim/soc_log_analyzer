"""User model with employee_id and role (RBAC)."""
from django.conf import settings
from django.contrib.auth.models import AbstractUser, UserManager
from django.db import models
from django.utils import timezone


class AppUserManager(UserManager):
    def create_superuser(self, username, email=None, password=None, **extra):
        extra.setdefault("role", User.Role.ADMIN)
        return super().create_superuser(username, email, password, **extra)


class User(AbstractUser):
    class Role(models.TextChoices):
        ANALYST = "analyst", "Security Analyst"
        ADMIN = "admin", "System Administrator"

    employee_id = models.CharField(max_length=32, unique=True)
    role = models.CharField(max_length=10, choices=Role.choices, default=Role.ANALYST)
    email = models.EmailField(blank=False)

    REQUIRED_FIELDS = ["email", "employee_id"]
    objects = AppUserManager()

    @property
    def is_system_admin(self):
        return self.is_active and self.role == self.Role.ADMIN

    @property
    def is_analyst(self):
        return self.is_active and self.role == self.Role.ANALYST


class LoginPIN(models.Model):
    """One-time PIN for the second login step. Only a keyed hash is stored."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="pins")
    pin_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    attempts = models.PositiveSmallIntegerField(default=0)
    used = models.BooleanField(default=False)

    def is_expired(self):
        return timezone.now() >= self.expires_at

    def is_usable(self):
        return (not self.used and not self.is_expired()
                and self.attempts < settings.PIN_MAX_ATTEMPTS)


class Throttle(models.Model):
    """Consecutive-failure counter and lockout state for an account or an IP."""
    class Scope(models.TextChoices):
        USER = "user", "Account"
        IP = "ip", "IP address"

    scope = models.CharField(max_length=4, choices=Scope.choices)
    key = models.CharField(max_length=150)       # lower-cased username or IP
    failures = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["scope", "key"], name="uniq_throttle_scope_key")]
