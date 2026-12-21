"""Create one administrator, two analysts and the default detection rules (idempotent)."""
import secrets

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from accounts.models import User
from audit import service as audit
from audit.models import AuditLog
from detection.service import ensure_default_rules
from shifts import services as shift_services

USERS = [
    ("admin", "EMP-0001", User.Role.ADMIN, "admin@example.local"),
    ("analyst1", "EMP-1001", User.Role.ANALYST, "analyst1@example.local"),
    ("analyst2", "EMP-1002", User.Role.ANALYST, "analyst2@example.local"),
]


class Command(BaseCommand):
    help = ("Create 1 administrator + 2 analysts and seed the default rules. "
            "Existing users are left untouched. Passwords are printed once and never stored in plain text.")

    def add_arguments(self, parser):
        parser.add_argument("--password", help="Use this password for all new users "
                                               "(default: a random one per user, printed once).")
        parser.add_argument("--email-domain", default=None, help="Email domain for the demo users.")

    def handle(self, *args, **opts):
        shared = opts["password"]
        if shared:
            try:
                validate_password(shared)
            except ValidationError as exc:
                raise CommandError("; ".join(exc.messages))
        created = []
        for username, emp_id, role, email in USERS:
            if opts["email_domain"]:
                email = f"{username}@{opts['email_domain']}"
            if User.objects.filter(username=username).exists() or User.objects.filter(employee_id=emp_id).exists():
                self.stdout.write(f"User {username} already exists - skipped.")
                continue
            password = shared or secrets.token_urlsafe(12)
            user = User(username=username, employee_id=emp_id, role=role, email=email)
            user.set_password(password)                       # bcrypt
            user.save()
            audit.record(AuditLog.USER_CHANGE, username="seed_demo", detail=f"seeded user '{username}' role={role}")
            created.append((username, role, password))
        rules = ensure_default_rules()
        for code in shift_services.SHIFT_CODES:
            shift_services.get_config(code)                    # make sure the three shift rows exist
        self.stdout.write(self.style.SUCCESS(f"Rules created: {rules}. Users created: {len(created)}."))
        for username, role, password in created:
            self.stdout.write(f"  {username} ({role}) password: {password}")
        if created and not shared:
            self.stdout.write("Store these passwords now; they cannot be shown again.")
