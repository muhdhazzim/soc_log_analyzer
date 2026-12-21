"""Phase 2 tests: shift model, deadlines, warnings, lockout, extension workflow."""
from datetime import date, datetime, timedelta, timezone as dt_tz
from unittest import mock

from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import User
from audit.models import AuditLog

from . import services
from .models import ExtensionRequest, ShiftConfig

UTC = dt_tz.utc


def at(y, mo, d, h, mi=0):
    return datetime(y, mo, d, h, mi, tzinfo=UTC)


def mk(username, role=User.Role.ANALYST):
    return User.objects.create(username=username, role=role, email=f"{username}@x.test",
                               employee_id=f"E-{username}")


@override_settings(TIME_ZONE="UTC")
class ShiftModelTests(TestCase):
    def test_windows(self):
        d = date(2026, 3, 10)
        self.assertEqual(services.shift_window("day", d), (at(2026, 3, 10, 6), at(2026, 3, 10, 14)))
        self.assertEqual(services.shift_window("swing", d), (at(2026, 3, 10, 14), at(2026, 3, 10, 22)))

    def test_night_shift_crosses_midnight(self):
        self.assertEqual(services.shift_window("night", date(2026, 3, 10)),
                         (at(2026, 3, 10, 22), at(2026, 3, 11, 6)))

    def test_occurrence_at_boundaries(self):
        occ = services.occurrence_at
        self.assertEqual(occ(at(2026, 3, 10, 6)), ("day", date(2026, 3, 10)))
        self.assertEqual(occ(at(2026, 3, 10, 13, 59)), ("day", date(2026, 3, 10)))
        self.assertEqual(occ(at(2026, 3, 10, 14)), ("swing", date(2026, 3, 10)))
        self.assertEqual(occ(at(2026, 3, 10, 22)), ("night", date(2026, 3, 10)))
        self.assertEqual(occ(at(2026, 3, 10, 23, 30)), ("night", date(2026, 3, 10)))
        # After midnight the night shift still belongs to the previous date.
        self.assertEqual(occ(at(2026, 3, 11, 2)), ("night", date(2026, 3, 10)))
        self.assertEqual(occ(at(2026, 3, 11, 5, 59)), ("night", date(2026, 3, 10)))

    def test_default_deadline_is_end_plus_two_hours(self):
        self.assertEqual(services.base_deadline("day", date(2026, 3, 10)), at(2026, 3, 10, 16))
        self.assertEqual(services.base_deadline("night", date(2026, 3, 10)), at(2026, 3, 11, 8))

    def test_deadline_window_configurable(self):
        ShiftConfig.objects.update_or_create(code="day", defaults={"deadline_window_minutes": 60})
        self.assertEqual(services.base_deadline("day", date(2026, 3, 10)), at(2026, 3, 10, 15))

    def test_defaults(self):
        c = services.get_config("swing")
        self.assertEqual((c.deadline_window_minutes, c.warning_list, c.extension_minutes), (120, [30, 10], 120))


@override_settings(TIME_ZONE="UTC")
class DeadlineAndWarningTests(TestCase):
    def setUp(self):
        self.u = mk("a1")
        self.d = date(2026, 3, 10)

    def st(self, now):
        return services.shift_status(self.u, "day", self.d, now)

    def test_open_before_deadline_locked_after(self):
        self.assertTrue(self.st(at(2026, 3, 10, 15, 59)).is_open)
        self.assertTrue(self.st(at(2026, 3, 10, 16, 0)).is_open)
        s = self.st(at(2026, 3, 10, 16, 1))
        self.assertEqual(s.state, "locked")
        self.assertFalse(services.can_upload(self.u, "day", self.d, at(2026, 3, 10, 16, 1)))

    def test_warning_levels(self):
        self.assertIsNone(self.st(at(2026, 3, 10, 15, 0)).warning_level)       # 60 min left
        self.assertEqual(self.st(at(2026, 3, 10, 15, 30)).warning_level, "warning")  # 30 left
        self.assertEqual(self.st(at(2026, 3, 10, 15, 45)).warning_level, "warning")  # 15 left
        self.assertEqual(self.st(at(2026, 3, 10, 15, 50)).warning_level, "urgent")   # 10 left
        self.assertIsNone(self.st(at(2026, 3, 10, 16, 5)).warning_level)       # locked

    def test_warning_times_configurable(self):
        ShiftConfig.objects.update_or_create(code="day", defaults={"warning_minutes": "60,20"})
        self.assertEqual(self.st(at(2026, 3, 10, 15, 0)).warning_level, "warning")
        self.assertEqual(self.st(at(2026, 3, 10, 15, 41)).warning_level, "urgent")

    def test_banner_and_badge_rendered(self):
        self.client.force_login(self.u)
        with mock.patch("django.utils.timezone.now", return_value=at(2026, 3, 10, 15, 45)):
            r = self.client.get(reverse("shifts:status"))
        self.assertContains(r, "Deadline approaching")
        self.assertContains(r, 'class="badge"')

    def test_relevant_shifts_include_previous(self):
        ss = services.relevant_shifts(self.u, at(2026, 3, 10, 15, 0))
        self.assertEqual([(s.code, s.shift_date) for s in ss], [("swing", self.d), ("day", self.d)])
        self.assertTrue(ss[1].is_open)   # day shift still within deadline


@override_settings(TIME_ZONE="UTC")
class ExtensionWorkflowTests(TestCase):
    def setUp(self):
        self.a, self.b = mk("a1"), mk("a2")
        self.admin = mk("boss", User.Role.ADMIN)
        self.d = date(2026, 3, 10)
        self.late = at(2026, 3, 10, 17)             # after the 16:00 deadline
        self.url = reverse("shifts:request_extension", args=["day", "2026-03-10"])

    def request(self, user=None, reason="VPN outage"):
        self.client.force_login(user or self.a)
        with mock.patch("django.utils.timezone.now", return_value=self.late):
            return self.client.post(self.url, {"reason": reason})

    def test_locked_analyst_can_request_and_it_is_pending(self):
        self.request()
        er = ExtensionRequest.objects.get()
        self.assertEqual((er.status, er.user), ("pending", self.a))
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.EXTENSION_REQUESTED).exists())
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("shifts:extensions")), "VPN outage")

    def test_cannot_request_while_open(self):
        self.client.force_login(self.a)
        with mock.patch("django.utils.timezone.now", return_value=at(2026, 3, 10, 15)):
            self.client.post(self.url, {"reason": "x"})
        self.assertEqual(ExtensionRequest.objects.count(), 0)

    def test_reason_required_and_no_duplicate_pending(self):
        self.request(reason="   ")
        self.assertEqual(ExtensionRequest.objects.count(), 0)
        self.request()
        self.request()
        self.assertEqual(ExtensionRequest.objects.count(), 1)

    def test_approval_reopens_for_that_analyst_only_and_expires(self):
        self.request()
        er = ExtensionRequest.objects.get()
        self.client.force_login(self.admin)
        with mock.patch("django.utils.timezone.now", return_value=self.late):
            self.client.post(reverse("shifts:extension_decide", args=[er.pk]), {"decision": "approve"})
        er.refresh_from_db()
        self.assertEqual(er.status, "approved")
        self.assertEqual(er.expires_at, self.late + timedelta(hours=2))
        self.assertTrue(services.shift_status(self.a, "day", self.d, at(2026, 3, 10, 18, 59)).is_open)
        self.assertFalse(services.shift_status(self.a, "day", self.d, at(2026, 3, 10, 19, 1)).is_open)
        self.assertFalse(services.shift_status(self.b, "day", self.d, at(2026, 3, 10, 18)).is_open)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.EXTENSION_DECISION).exists())

    def test_extension_length_configurable(self):
        ShiftConfig.objects.update_or_create(code="day", defaults={"extension_minutes": 30})
        self.request()
        er = ExtensionRequest.objects.get()
        self.client.force_login(self.admin)
        with mock.patch("django.utils.timezone.now", return_value=self.late):
            self.client.post(reverse("shifts:extension_decide", args=[er.pk]), {"decision": "approve"})
        er.refresh_from_db()
        self.assertEqual(er.expires_at, self.late + timedelta(minutes=30))

    def test_rejection_keeps_lock_and_status_visible_to_analyst(self):
        self.request()
        er = ExtensionRequest.objects.get()
        self.client.force_login(self.admin)
        self.client.post(reverse("shifts:extension_decide", args=[er.pk]), {"decision": "reject"})
        er.refresh_from_db()
        self.assertEqual(er.status, "rejected")
        self.assertFalse(services.shift_status(self.a, "day", self.d, self.late).is_open)
        self.client.force_login(self.a)
        with mock.patch("django.utils.timezone.now", return_value=self.late):
            self.assertContains(self.client.get(reverse("shifts:status")), "Rejected")

    def test_decided_request_cannot_be_decided_again(self):
        self.request()
        er = ExtensionRequest.objects.get()
        self.client.force_login(self.admin)
        url = reverse("shifts:extension_decide", args=[er.pk])
        self.client.post(url, {"decision": "reject"})
        self.client.post(url, {"decision": "approve"})
        er.refresh_from_db()
        self.assertEqual(er.status, "rejected")

    def test_analyst_cannot_decide_or_open_admin_pages(self):
        self.request()
        er = ExtensionRequest.objects.get()
        self.client.force_login(self.a)
        r = self.client.post(reverse("shifts:extension_decide", args=[er.pk]), {"decision": "approve"})
        self.assertEqual(r.status_code, 403)
        er.refresh_from_db()
        self.assertEqual(er.status, "pending")
        for name in ("shifts:extensions", "shifts:settings"):
            self.assertEqual(self.client.get(reverse(name)).status_code, 403)

    def test_admin_cannot_use_analyst_status_page(self):
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse("shifts:status")).status_code, 403)

    def test_reason_is_escaped(self):
        self.request(reason="<script>alert(1)</script>")
        self.client.force_login(self.admin)
        r = self.client.get(reverse("shifts:extensions"))
        self.assertNotContains(r, "<script>alert(1)</script>")
        self.assertContains(r, "&lt;script&gt;")


@override_settings(TIME_ZONE="UTC")
class ShiftSettingsPageTests(TestCase):
    def setUp(self):
        self.admin = mk("boss", User.Role.ADMIN)
        self.client.force_login(self.admin)

    def post_data(self, **over):
        resp = self.client.get(reverse("shifts:settings"))
        fs = resp.context["formset"]
        data = {"form-TOTAL_FORMS": 3, "form-INITIAL_FORMS": 3, "form-MIN_NUM_FORMS": 0, "form-MAX_NUM_FORMS": 1000}
        for i, f in enumerate(fs.forms):
            data[f"form-{i}-id"] = f.instance.pk
            data[f"form-{i}-deadline_window_minutes"] = 120
            data[f"form-{i}-warning_minutes"] = "30,10"
            data[f"form-{i}-extension_minutes"] = 120
        data.update(over)
        return data

    def test_admin_changes_setting_and_it_is_audited(self):
        r = self.client.post(reverse("shifts:settings"), self.post_data(**{"form-0-deadline_window_minutes": 90}))
        self.assertEqual(r.status_code, 302)
        self.assertEqual(ShiftConfig.objects.order_by("id")[0].deadline_window_minutes, 90)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.CONFIG_CHANGE).exists())

    def test_invalid_warning_rejected(self):
        self.client.post(reverse("shifts:settings"), self.post_data(**{"form-0-warning_minutes": "abc"}))
        self.assertEqual(ShiftConfig.objects.order_by("id")[0].warning_minutes, "30,10")
