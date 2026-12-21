"""Phase 1 tests: login + PIN flow, rate limiting, sessions, RBAC, audit trail."""
import re
from datetime import timedelta

from django.conf import settings
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from audit.models import AppendOnlyError, AuditLog

from .models import LoginPIN, Throttle, User

PW = "S3cure-Passw0rd!"


def make_user(username="alice", role=User.Role.ANALYST, **kw):
    return User.objects.create_user(username=username, password=PW, role=role,
                                    email=f"{username}@x.test", employee_id=f"E-{username}", **kw)


def sent_pin():
    """Extract the PIN from the last email (never stored in plain text)."""
    return re.search(r"PIN is (\d{6})", mail.outbox[-1].body).group(1)


class LoginFlowTests(TestCase):
    def setUp(self):
        self.user = make_user()

    def password_step(self, pw=PW, username="alice"):
        return self.client.post(reverse("accounts:login"), {"username": username, "password": pw})

    def test_bcrypt_hasher_used(self):
        self.assertTrue(self.user.password.startswith("bcrypt_sha256$"))

    def test_full_login_with_pin(self):
        r = self.password_step()
        self.assertRedirects(r, reverse("accounts:pin"))
        self.assertNotIn("_auth_user_id", self.client.session)  # not logged in yet
        r = self.client.post(reverse("accounts:pin"), {"pin": sent_pin()})
        self.assertRedirects(r, reverse("dashboard:overview"))
        self.assertIn("_auth_user_id", self.client.session)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.LOGIN_SUCCESS, user=self.user).exists())

    def test_wrong_password_audited_and_generic(self):
        r = self.password_step(pw="nope")
        self.assertContains(r, "Invalid username or password.")
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.LOGIN_FAILURE, username="alice").exists())

    def test_disabled_user_cannot_login(self):
        self.user.is_active = False
        self.user.save()
        self.assertContains(self.password_step(), "Invalid username or password.")

    def test_pin_single_use(self):
        self.password_step()
        pin = sent_pin()
        self.client.post(reverse("accounts:pin"), {"pin": pin})
        self.client.post(reverse("accounts:logout"))
        # Reusing the same PIN on a new login attempt must fail (new PIN was issued).
        self.password_step()
        r = self.client.post(reverse("accounts:pin"), {"pin": pin})
        if pin != sent_pin():
            self.assertNotIn("_auth_user_id", self.client.session)
        self.assertTrue(LoginPIN.objects.filter(used=True).exists())

    def test_pin_expires_after_five_minutes(self):
        self.password_step()
        pin = sent_pin()
        LoginPIN.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        r = self.client.post(reverse("accounts:pin"), {"pin": pin})
        self.assertRedirects(r, reverse("accounts:login"))
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_pin_valid_window_is_five_minutes(self):
        self.password_step()
        p = LoginPIN.objects.get()
        self.assertAlmostEqual((p.expires_at - p.created_at).total_seconds(), 300, delta=5)
        self.assertEqual(len(sent_pin()), 6)

    def test_pin_max_three_attempts_then_invalid_even_if_correct(self):
        self.password_step()
        good = sent_pin()
        bad = "000000" if good != "000000" else "111111"
        for _ in range(3):
            self.client.post(reverse("accounts:pin"), {"pin": bad})
        self.assertEqual(AuditLog.objects.filter(action=AuditLog.PIN_FAILURE).count(), 3)
        r = self.client.post(reverse("accounts:pin"), {"pin": good})
        self.assertRedirects(r, reverse("accounts:login"))
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_pin_page_needs_password_step(self):
        self.assertRedirects(self.client.get(reverse("accounts:pin")), reverse("accounts:login"))

    def test_no_secrets_in_audit(self):
        self.password_step(pw="TopSecretGuess1")
        self.password_step()
        self.client.post(reverse("accounts:pin"), {"pin": "123456"})
        for row in AuditLog.objects.all():
            self.assertNotIn("TopSecretGuess1", row.detail)
            self.assertNotIn("123456", row.detail)

    def test_logout_audited_and_post_only(self):
        self.password_step()
        self.client.post(reverse("accounts:pin"), {"pin": sent_pin()})
        self.assertEqual(self.client.get(reverse("accounts:logout")).status_code, 405)
        self.client.post(reverse("accounts:logout"))
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.LOGOUT).exists())


class RateLimitTests(TestCase):
    def setUp(self):
        self.user = make_user()

    def test_account_locked_after_five_failed_logins(self):
        for _ in range(5):
            self.client.post(reverse("accounts:login"), {"username": "alice", "password": "bad"},
                             REMOTE_ADDR="10.0.0.1")
        # Even the right password from a different IP is refused: the account is locked.
        r = self.client.post(reverse("accounts:login"), {"username": "alice", "password": PW},
                             REMOTE_ADDR="10.0.0.2")
        self.assertContains(r, "Too many failed attempts")
        self.assertEqual(len(mail.outbox), 0)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.LOCKOUT).exists())

    def test_ip_locked_across_usernames(self):
        for i in range(5):
            self.client.post(reverse("accounts:login"), {"username": f"ghost{i}", "password": "bad"},
                             REMOTE_ADDR="10.0.0.9")
        r = self.client.post(reverse("accounts:login"), {"username": "alice", "password": PW},
                             REMOTE_ADDR="10.0.0.9")
        self.assertContains(r, "Too many failed attempts")

    def test_lock_lasts_fifteen_minutes_then_expires(self):
        for _ in range(5):
            self.client.post(reverse("accounts:login"), {"username": "alice", "password": "bad"})
        t = Throttle.objects.get(scope="user", key="alice")
        self.assertAlmostEqual((t.locked_until - timezone.now()).total_seconds(), 900, delta=10)
        Throttle.objects.update(locked_until=timezone.now() - timedelta(seconds=1))
        r = self.client.post(reverse("accounts:login"), {"username": "alice", "password": PW})
        self.assertRedirects(r, reverse("accounts:pin"))

    def test_pin_failures_count_toward_lockout(self):
        for _ in range(2):  # two logins x 3 bad PINs = 6 failures >= 5
            self.client.post(reverse("accounts:login"), {"username": "alice", "password": PW})
            for _ in range(3):
                self.client.post(reverse("accounts:pin"), {"pin": "999999"})
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.LOCKOUT).exists())


class SessionAndRbacTests(TestCase):
    def login(self, user):
        self.client.post(reverse("accounts:login"), {"username": user.username, "password": PW})
        self.client.post(reverse("accounts:pin"), {"pin": sent_pin()})

    def test_session_settings(self):
        self.assertEqual(settings.SESSION_COOKIE_AGE, 900)
        self.assertTrue(settings.SESSION_SAVE_EVERY_REQUEST)
        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY)

    def test_login_required(self):
        self.assertEqual(self.client.get(reverse("dashboard:overview")).status_code, 302)

    def test_analyst_blocked_from_admin_page_and_audited(self):
        a = make_user("analyst1")
        self.login(a)
        self.assertEqual(self.client.get(reverse("dashboard:users")).status_code, 403)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.ACCESS_DENIED).exists())

    def test_admin_allowed(self):
        self.login(make_user("boss", role=User.Role.ADMIN))
        self.assertEqual(self.client.get(reverse("dashboard:users")).status_code, 200)

    def test_dashboard_access_audited(self):
        self.login(make_user("bob"))
        self.client.get(reverse("dashboard:overview"))
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.DASHBOARD_ACCESS).exists())

    def test_csrf_enforced(self):
        from django.test import Client
        c = Client(enforce_csrf_checks=True)
        self.assertEqual(c.post(reverse("accounts:login"), {"username": "x", "password": "y"}).status_code, 403)

    def test_employee_id_unique(self):
        make_user("u1")
        from django.db import IntegrityError, transaction
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.objects.create_user("u2", "u2@x.test", PW, employee_id="E-u1")


class AuditAppendOnlyTests(TestCase):
    def setUp(self):
        self.row = AuditLog.objects.create(action=AuditLog.LOGOUT, username="x")

    def test_cannot_modify(self):
        self.row.detail = "tampered"
        with self.assertRaises(AppendOnlyError):
            self.row.save()

    def test_cannot_delete_instance(self):
        with self.assertRaises(AppendOnlyError):
            self.row.delete()

    def test_cannot_bulk_update_or_delete(self):
        with self.assertRaises(AppendOnlyError):
            AuditLog.objects.all().update(detail="x")
        with self.assertRaises(AppendOnlyError):
            AuditLog.objects.all().delete()
        self.assertEqual(AuditLog.objects.count(), 1)
