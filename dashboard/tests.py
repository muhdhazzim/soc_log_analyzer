"""Phase 5 tests: dashboard, filterable table, threat details, analysis summary, notifications,
administrator pages, RBAC and visibility rules."""
import re
import shutil
import tempfile
from datetime import date, datetime, timedelta, timezone as dt_tz
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import User
from audit.models import AuditLog
from detection.models import Finding
from detection.service import ensure_default_rules
from logs import storage
from logs.models import Submission

from .models import AlertConfig, Notification
from .notifications import notify_for_submission

UTC = dt_tz.utc
NOW = datetime(2026, 3, 10, 15, 0, tzinfo=UTC)


def mk(username, role=User.Role.ANALYST, **kw):
    return User.objects.create(username=username, role=role, email=f"{username}@x.test",
                               employee_id=f"E-{username}", **kw)


def mk_sub(user, code="day", d=date(2026, 3, 10), accepted=True, **kw):
    return Submission.objects.create(
        user=user, employee_id=user.employee_id, shift_code=code, shift_date=d,
        original_filename="s.log", submitted_at=NOW, file_size=10, accepted=accepted,
        entry_count=kw.pop("entry_count", 100), malformed_count=kw.pop("malformed_count", 0),
        total_lines=kw.pop("total_lines", 100), **kw)


def mk_finding(sub, rule_id="A05-SQLI", cat="A05", sev="Critical", line=1, ip="10.0.0.9",
               ts=None, evidence="evidence"):
    return Finding.objects.create(
        submission=sub, rule_id=rule_id, owasp_category=cat, severity=sev, line_number=line, ip=ip,
        timestamp=ts or datetime(2026, 3, 10, 8, 0, tzinfo=UTC), evidence=evidence, recommendation="Fix it")


@override_settings(TIME_ZONE="UTC")
class BaseCase(TestCase):
    def setUp(self):
        ensure_default_rules()
        self.a, self.b = mk("a1"), mk("a2")
        self.admin = mk("boss", User.Role.ADMIN)

    def login(self, user):
        self.client.force_login(user)


class OverviewTests(BaseCase):
    def test_login_required(self):
        self.assertEqual(self.client.get(reverse("dashboard:overview")).status_code, 302)

    def test_kpis_and_chart_data_for_analyst_are_scoped(self):
        s1 = mk_sub(self.a, entry_count=100, malformed_count=3)
        s2 = mk_sub(self.b, entry_count=500, malformed_count=9)
        mk_finding(s1, sev="Critical", line=1)
        mk_finding(s1, rule_id="A05-XSS", sev="High", line=1)          # same line -> one flagged entry
        mk_finding(s1, rule_id="A02-EXPOSED-FILES", cat="A02", sev="Medium", line=2, ip="10.0.0.8")
        mk_finding(s2, sev="Critical", line=7)                          # other analyst: must not appear
        self.login(self.a)
        r = self.client.get(reverse("dashboard:overview"))
        k = r.context["kpis"]
        self.assertEqual((k["total_entries"], k["flagged_entries"], k["critical"], k["high"], k["malformed"]),
                         (100, 2, 1, 1, 3))
        cd = r.context["chart_data"]
        self.assertEqual(sum(cd["severity"]["values"]), 3)
        self.assertEqual(dict(zip(cd["categories"]["labels"], cd["categories"]["values"]))["A05:2025 Injection"], 2)
        self.assertEqual(cd["ips"]["labels"], ["10.0.0.9", "10.0.0.8"])
        self.assertEqual(cd["shifts"]["values"], [1, 0, 0])
        self.assertEqual(sum(cd["time"]["values"]), 3)

    def test_admin_sees_everything(self):
        mk_finding(mk_sub(self.a))
        mk_finding(mk_sub(self.b), line=2)
        self.login(self.admin)
        k = self.client.get(reverse("dashboard:overview")).context["kpis"]
        self.assertEqual((k["total_entries"], k["critical"]), (200, 2))

    def test_current_shift_submissions_kpi(self):
        mk_sub(self.a, code="day", d=date(2026, 3, 10))
        mk_sub(self.a, code="swing", d=date(2026, 3, 10))
        self.login(self.a)
        with mock.patch("django.utils.timezone.now", return_value=NOW):          # 15:00 = swing shift
            k = self.client.get(reverse("dashboard:overview")).context["kpis"]
        self.assertEqual(k["current_shift_submissions"], 1)

    def test_chart_js_is_local_and_no_cdn(self):
        self.login(self.a)
        html = self.client.get(reverse("dashboard:overview")).content.decode()
        self.assertIn("/static/vendor/chart.umd.js", html)
        self.assertIsNone(re.search(r'<script[^>]+src="https?://', html))
        self.assertTrue((Path(settings.BASE_DIR) / "static" / "vendor" / "chart.umd.js").exists())
        for canvas in ("categories", "severity", "time", "ips", "shifts"):
            self.assertIn(f'id="chart-{canvas}"', html)

    def test_dashboard_access_is_audited(self):
        self.login(self.a)
        self.client.get(reverse("dashboard:overview"))
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.DASHBOARD_ACCESS, user=self.a).exists())

    def test_chart_data_is_escaped_json(self):
        s = mk_sub(self.a)
        mk_finding(s, ip="10.0.0.9")
        self.login(self.a)
        html = self.client.get(reverse("dashboard:overview")).content.decode()
        self.assertIn('id="chart-data"', html)
        self.assertNotIn("</script><script>", html)


class EntriesTableTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.s_day = mk_sub(self.a, code="day", d=date(2026, 3, 10))
        self.s_night = mk_sub(self.a, code="night", d=date(2026, 3, 12))
        self.other = mk_sub(self.b)
        mk_finding(self.s_day, "A05-SQLI", "A05", "Critical", 1, "10.0.0.1", evidence="union select 1")
        mk_finding(self.s_day, "A02-EXPOSED-FILES", "A02", "Medium", 2, "10.0.0.2", evidence="GET /.env")
        mk_finding(self.s_night, "A07-AUTH-FAILURES", "A07", "High", 3, "192.168.5.5", evidence="POST /login")
        mk_finding(self.other, "A05-SQLI", "A05", "Critical", 4, "10.9.9.9", evidence="OTHER ANALYST DATA")
        self.login(self.a)

    def rows(self, **params):
        r = self.client.get(reverse("dashboard:entries"), params)
        self.assertEqual(r.status_code, 200)
        return [f.rule_id for f in r.context["page"]]

    def test_analyst_sees_only_own_findings(self):
        self.assertEqual(len(self.rows()), 3)
        self.assertNotContains(self.client.get(reverse("dashboard:entries")), "OTHER ANALYST DATA")

    def test_admin_sees_all(self):
        self.login(self.admin)
        self.assertEqual(len(self.rows()), 4)

    def test_filters(self):
        self.assertEqual(self.rows(shift="night"), ["A07-AUTH-FAILURES"])
        self.assertEqual(self.rows(category="A02"), ["A02-EXPOSED-FILES"])
        self.assertEqual(self.rows(severity="Critical"), ["A05-SQLI"])
        self.assertEqual(self.rows(ip="192.168"), ["A07-AUTH-FAILURES"])
        self.assertEqual(self.rows(date_from="2026-03-11"), ["A07-AUTH-FAILURES"])
        self.assertEqual(sorted(self.rows(date_to="2026-03-10")), ["A02-EXPOSED-FILES", "A05-SQLI"])
        self.assertEqual(self.rows(shift="day", severity="Medium"), ["A02-EXPOSED-FILES"])

    def test_search(self):
        self.assertEqual(self.rows(q="union"), ["A05-SQLI"])
        self.assertEqual(self.rows(q="/login"), ["A07-AUTH-FAILURES"])
        self.assertEqual(self.rows(q="exposed"), ["A02-EXPOSED-FILES"])
        self.assertEqual(self.rows(q="nomatch"), [])

    def test_sorting(self):
        self.assertEqual(self.rows(sort="severity", dir="desc"),
                         ["A05-SQLI", "A07-AUTH-FAILURES", "A02-EXPOSED-FILES"])
        self.assertEqual(self.rows(sort="severity", dir="asc"),
                         ["A02-EXPOSED-FILES", "A07-AUTH-FAILURES", "A05-SQLI"])
        self.assertEqual(self.rows(sort="ip", dir="asc")[0], "A05-SQLI")
        self.assertEqual(self.rows(sort="line", dir="desc")[0], "A07-AUTH-FAILURES")

    def test_bad_sort_and_filter_values_do_not_break_or_inject(self):
        self.assertEqual(len(self.rows(sort="id; DROP TABLE x", dir="sideways")), 3)
        r = self.client.get(reverse("dashboard:entries"), {"severity": "bogus", "date_from": "nope"})
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "invalid")

    def test_pagination(self):
        for i in range(30):
            mk_finding(self.s_day, "A10-LONG-URI", "A10", "Medium", 100 + i)
        r = self.client.get(reverse("dashboard:entries"))
        self.assertEqual(len(r.context["page"]), 25)
        self.assertEqual(r.context["page"].paginator.num_pages, 2)
        r2 = self.client.get(reverse("dashboard:entries"), {"page": 2, "category": "A10"})
        self.assertEqual(len(r2.context["page"]), 5)

    def test_evidence_is_escaped(self):
        mk_finding(self.s_day, evidence='<script>alert("x")</script><img src=x onerror=alert(1)>', line=50)
        r = self.client.get(reverse("dashboard:entries"))
        self.assertNotContains(r, "<script>alert")
        self.assertNotContains(r, "<img src=x")
        self.assertContains(r, "&lt;script&gt;")


class FindingDetailTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        self._ov = override_settings(PROTECTED_UPLOAD_DIR=Path(self.tmp))
        self._ov.enable()
        self.addCleanup(self._ov.disable)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.hostile = '10.0.0.1 - - [10/Mar/2026:08:00:00 +0000] "GET /<script>alert(1)</script> HTTP/1.1" 200 5 "-" "UA"'
        name = storage.save_bytes(("ok line\n" + self.hostile + "\n").encode())
        self.sub = mk_sub(self.a, stored_name=name)
        self.f = mk_finding(self.sub, "A05-XSS", "A05", "High", line=2, evidence="short <b>evidence</b>")

    def test_owner_sees_details_escaped(self):
        self.login(self.a)
        r = self.client.get(reverse("dashboard:finding_detail", args=[self.f.pk]))
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "A05-XSS")
        self.assertContains(r, "A05:2025 Injection")
        self.assertContains(r, "Fix it")                       # recommended fix
        self.assertContains(r, "XSS lets attackers")           # why it matters (from the Rule)
        self.assertNotContains(r, "<script>alert(1)</script>")
        self.assertNotContains(r, "<b>evidence</b>")
        self.assertContains(r, "&lt;script&gt;alert(1)&lt;/script&gt;")   # raw line, escaped

    def test_other_analyst_gets_404_admin_allowed(self):
        self.login(self.b)
        self.assertEqual(self.client.get(reverse("dashboard:finding_detail", args=[self.f.pk])).status_code, 404)
        self.login(self.admin)
        self.assertEqual(self.client.get(reverse("dashboard:finding_detail", args=[self.f.pk])).status_code, 200)

    def test_falls_back_to_evidence_when_file_missing(self):
        (Path(self.tmp) / self.sub.stored_name).unlink()
        self.login(self.a)
        self.assertContains(self.client.get(reverse("dashboard:finding_detail", args=[self.f.pk])), "short")


class AnalysisSummaryTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.sub = mk_sub(self.a, sha256="ab" * 32, entry_count=90, total_lines=100, malformed_count=10,
                          integrity_status="mismatch", stored_name="0" * 32 + ".dat")
        mk_finding(self.sub, line=1)
        mk_finding(self.sub, "A05-XSS", "A05", "High", line=1)
        mk_finding(self.sub, "A02-EXPOSED-FILES", "A02", "Medium", line=2)
        self.rejected = mk_sub(self.a, accepted=False, rejection_reason="Format and size: File is empty.")

    def test_report_contents(self):
        self.login(self.a)
        r = self.client.get(reverse("dashboard:analysis_detail", args=[self.sub.pk]))
        self.assertContains(r, "Accepted")
        self.assertContains(r, "3 on 2 flagged line")
        self.assertContains(r, "MISMATCH")
        self.assertContains(r, "ab" * 32)
        self.assertContains(r, "A05:2025 Injection")
        self.assertContains(r, "hash-based")
        self.assertEqual(r.context["total_findings"], 3)

    def test_rejected_report_shows_reason(self):
        self.login(self.a)
        r = self.client.get(reverse("dashboard:analysis_detail", args=[self.rejected.pk]))
        self.assertContains(r, "Rejected")
        self.assertContains(r, "File is empty.")

    def test_list_and_visibility(self):
        other = mk_sub(self.b)
        self.login(self.a)
        r = self.client.get(reverse("dashboard:analysis_list"))
        self.assertEqual({s.pk for s in r.context["page"]}, {self.sub.pk, self.rejected.pk})
        self.assertEqual(self.client.get(reverse("dashboard:analysis_detail", args=[other.pk])).status_code, 404)
        self.login(self.admin)
        self.assertEqual(len(self.client.get(reverse("dashboard:analysis_list")).context["page"]), 3)
        self.assertEqual(self.client.get(reverse("dashboard:analysis_detail", args=[other.pk])).status_code, 200)

    def test_admin_verify_redirects_to_report_not_forbidden_page(self):
        self.login(self.admin)
        r = self.client.post(reverse("logs:verify", args=[self.sub.pk]))
        self.assertRedirects(r, reverse("dashboard:analysis_detail", args=[self.sub.pk]))

    def test_verify_next_parameter_is_same_site_only(self):
        self.login(self.admin)
        r = self.client.post(reverse("logs:verify", args=[self.sub.pk]), {"next": "https://evil.example/x"})
        self.assertRedirects(r, reverse("dashboard:analysis_detail", args=[self.sub.pk]))

    def test_print_report_button_and_detailed_findings_escaped(self):
        mk_finding(self.sub, "A05-XSS", "A05", "High", line=9, evidence="<script>alert(9)</script>")
        self.login(self.a)
        r = self.client.get(reverse("dashboard:analysis_detail", args=[self.sub.pk]))
        self.assertContains(r, 'onclick="window.print()"')
        self.assertContains(r, "Print Report")
        self.assertContains(r, "Detailed findings summary (4)")
        self.assertNotContains(r, "<script>alert(9)</script>")
        self.assertContains(r, "&lt;script&gt;alert(9)&lt;/script&gt;")


class NotificationTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.sub = mk_sub(self.a)

    def test_default_minimum_is_high(self):
        self.assertEqual(AlertConfig.get().min_severity, "High")

    def test_below_minimum_creates_no_alert(self):
        mk_finding(self.sub, sev="Medium")
        self.assertEqual(notify_for_submission(self.sub), 0)
        self.assertEqual(Notification.objects.count(), 0)

    def test_at_or_above_minimum_alerts_analyst_and_admins_only(self):
        mk_finding(self.sub, sev="High", line=1)
        mk_finding(self.sub, sev="Critical", line=2)
        mk_finding(self.sub, sev="Low", line=3)
        mk_user_other_admin = mk("boss2", User.Role.ADMIN)
        inactive = mk("oldadmin", User.Role.ADMIN, is_active=False)
        self.assertEqual(notify_for_submission(self.sub), 2)
        recipients = set(Notification.objects.values_list("user__username", flat=True))
        self.assertEqual(recipients, {"a1", "boss", "boss2"})           # not a2, not disabled admin
        n = Notification.objects.get(user=self.a)
        self.assertEqual(n.highest_severity, "Critical")
        self.assertNotIn("script", n.message)

    def test_changing_minimum_severity_changes_behaviour(self):
        mk_finding(self.sub, sev="Medium")
        AlertConfig.objects.update_or_create(pk=1, defaults={"min_severity": "Medium"})
        self.assertEqual(notify_for_submission(self.sub), 1)
        Notification.objects.all().delete()
        AlertConfig.objects.update(min_severity="Critical")
        self.assertEqual(notify_for_submission(self.sub), 0)

    def test_badge_page_and_mark_read(self):
        mk_finding(self.sub, sev="Critical")
        notify_for_submission(self.sub)
        self.login(self.a)
        r = self.client.get(reverse("dashboard:overview"))
        self.assertEqual(r.context["unread_notifications"], 1)
        self.assertContains(r, 'class="badge"')
        self.assertContains(self.client.get(reverse("dashboard:notifications")), "finding(s)")
        self.client.post(reverse("dashboard:notifications_read"))
        self.assertEqual(self.client.get(reverse("dashboard:overview")).context["unread_notifications"], 0)

    def test_notifications_are_private_to_each_user(self):
        mk_finding(self.sub, sev="Critical")
        notify_for_submission(self.sub)
        self.login(self.b)
        self.assertNotContains(self.client.get(reverse("dashboard:notifications")), "submission #")

    def test_end_to_end_upload_triggers_alert(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        with override_settings(PROTECTED_UPLOAD_DIR=Path(tmp)):
            lines = []
            for i in range(49):
                ts = datetime(2026, 3, 10, 6, 0, tzinfo=UTC) + timedelta(minutes=10 * i)
                lines.append(f'10.0.0.1 - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET /index.html HTTP/1.1" 200 5 "-" "UA"')
            lines.append('10.9.0.1 - - [10/Mar/2026:09:00:00 +0000] "GET /p?id=1+union+select+1 HTTP/1.1" 200 5 "-" "UA"')
            self.login(self.a)
            with mock.patch("django.utils.timezone.now", return_value=NOW):
                r = self.client.post(reverse("logs:submit", args=["day", "2026-03-10"]),
                                     {"logfile": SimpleUploadedFile("s.log", "\n".join(lines).encode())},
                                     follow=True)
        self.assertContains(r, "Alert:")
        self.assertTrue(Notification.objects.filter(user=self.admin, highest_severity="Critical").exists())


class AdminPagesTests(BaseCase):
    ADMIN_URLS = ["dashboard:users", "dashboard:user_create", "dashboard:audit", "dashboard:alerts",
                  "shifts:settings", "shifts:extensions"]

    def test_analyst_cannot_open_any_admin_page(self):
        self.login(self.a)
        for name in self.ADMIN_URLS:
            with self.subTest(name):
                self.assertEqual(self.client.get(reverse(name)).status_code, 403)
        self.assertEqual(self.client.get(reverse("dashboard:user_edit", args=[self.b.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse("dashboard:alerts"), {"min_severity": "Low"}).status_code, 403)
        self.assertEqual(AlertConfig.get().min_severity, "High")

    def test_anonymous_redirected_to_login(self):
        for name in self.ADMIN_URLS:
            r = self.client.get(reverse(name))
            self.assertEqual(r.status_code, 302)
            self.assertIn("/accounts/login/", r["Location"])

    def test_admin_pages_open(self):
        self.login(self.admin)
        for name in self.ADMIN_URLS:
            with self.subTest(name):
                self.assertEqual(self.client.get(reverse(name)).status_code, 200)

    def test_sidebar_differs_by_role(self):
        self.login(self.a)
        html = self.client.get(reverse("dashboard:overview")).content.decode()
        for item in ("Dashboard", "Upload", "Log Entries", "Analysis Summary"):
            self.assertIn(item, html)
        for item in ("User Accounts", "Audit Trail", "Alert Configuration", "Shift Settings"):
            self.assertNotIn(item, html)
        self.login(self.admin)
        html = self.client.get(reverse("dashboard:overview")).content.decode()
        for item in ("User Accounts", "Shift Settings", "Extension Requests", "Audit Trail", "Alert Configuration"):
            self.assertIn(item, html)

    # ---- user management --------------------------------------------------------------
    def test_create_user_hashed_with_bcrypt_and_audited(self):
        self.login(self.admin)
        r = self.client.post(reverse("dashboard:user_create"), {
            "username": "newbie", "employee_id": "E-900", "email": "n@x.test", "role": "analyst",
            "password1": "Str0ng-Passw0rd!", "password2": "Str0ng-Passw0rd!"})
        self.assertRedirects(r, reverse("dashboard:users"))
        u = User.objects.get(username="newbie")
        self.assertTrue(u.password.startswith("bcrypt_sha256$"))
        self.assertTrue(u.check_password("Str0ng-Passw0rd!"))
        log = AuditLog.objects.get(action=AuditLog.USER_CHANGE)
        self.assertNotIn("Str0ng", log.detail)

    def test_create_user_validation(self):
        self.login(self.admin)
        base = {"username": "x1", "employee_id": "E-901", "email": "x@x.test", "role": "analyst"}
        r = self.client.post(reverse("dashboard:user_create"), {**base, "password1": "short", "password2": "short"})
        self.assertEqual(r.status_code, 200)
        r = self.client.post(reverse("dashboard:user_create"),
                             {**base, "password1": "Str0ng-Passw0rd!", "password2": "different"})
        self.assertContains(r, "do not match")
        r = self.client.post(reverse("dashboard:user_create"), {
            **base, "employee_id": "E-a1", "password1": "Str0ng-Passw0rd!", "password2": "Str0ng-Passw0rd!"})
        self.assertContains(r, "already exists")
        self.assertFalse(User.objects.filter(username="x1").exists())

    def test_edit_role_and_disable(self):
        self.login(self.admin)
        r = self.client.post(reverse("dashboard:user_edit", args=[self.b.pk]), {
            "employee_id": "E-a2", "email": "a2@x.test", "role": "admin", "is_active": "on"})
        self.assertRedirects(r, reverse("dashboard:users"))
        self.b.refresh_from_db()
        self.assertEqual(self.b.role, "admin")
        self.client.post(reverse("dashboard:user_edit", args=[self.b.pk]),
                         {"employee_id": "E-a2", "email": "a2@x.test", "role": "admin"})   # is_active omitted
        self.b.refresh_from_db()
        self.assertFalse(self.b.is_active)
        self.assertEqual(AuditLog.objects.filter(action=AuditLog.USER_CHANGE).count(), 2)

    def test_disabled_user_is_kept_but_cannot_sign_in(self):
        self.b.set_password("Str0ng-Passw0rd!")
        self.b.is_active = False
        self.b.save()
        self.assertTrue(User.objects.filter(pk=self.b.pk).exists())          # disabled, not deleted
        r = self.client.post(reverse("accounts:login"), {"username": "a2", "password": "Str0ng-Passw0rd!"})
        self.assertContains(r, "Invalid username or password.")
    def test_admin_cannot_demote_or_disable_self(self):
        self.login(self.admin)
        r = self.client.post(reverse("dashboard:user_edit", args=[self.admin.pk]), {
            "employee_id": "E-boss", "email": "b@x.test", "role": "analyst", "is_active": "on"})
        self.assertContains(r, "cannot demote or disable")
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.role, "admin")

    # ---- alert configuration -----------------------------------------------------------
    def test_alert_config_saved_and_audited(self):
        self.login(self.admin)
        r = self.client.post(reverse("dashboard:alerts"), {"min_severity": "Medium"})
        self.assertRedirects(r, reverse("dashboard:alerts"))
        self.assertEqual(AlertConfig.get().min_severity, "Medium")
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.CONFIG_CHANGE, detail__contains="High -> Medium").exists())

    def test_alert_config_rejects_invalid(self):
        self.login(self.admin)
        self.client.post(reverse("dashboard:alerts"), {"min_severity": "Banana"})
        self.assertEqual(AlertConfig.get().min_severity, "High")

    # ---- audit trail ---------------------------------------------------------------------
    def test_audit_page_lists_filters_and_is_read_only(self):
        AuditLog.objects.create(action=AuditLog.LOGIN_FAILURE, username="mallory", detail="<b>x</b>")
        AuditLog.objects.create(action=AuditLog.LOGOUT, username="alice")
        self.login(self.admin)
        r = self.client.get(reverse("dashboard:audit"))
        self.assertContains(r, "mallory")
        self.assertNotContains(r, "<b>x</b>")
        self.assertContains(r, "&lt;b&gt;x&lt;/b&gt;")
        r = self.client.get(reverse("dashboard:audit"), {"action": "logout"})
        self.assertNotContains(r, "mallory")
        r = self.client.get(reverse("dashboard:audit"), {"user": "mall"})
        self.assertContains(r, "mallory")
        for method in ("post", "put", "delete", "patch"):
            self.assertEqual(getattr(self.client, method)(reverse("dashboard:audit")).status_code, 405)
        self.assertEqual(AuditLog.objects.count(), 2 + AuditLog.objects.filter(
            action__in=[AuditLog.ACCESS_DENIED, AuditLog.DASHBOARD_ACCESS]).count())

    def test_no_url_edits_or_deletes_audit_rows(self):
        self.login(self.admin)
        row = AuditLog.objects.create(action=AuditLog.LOGOUT, username="x")
        for path in (f"/audit/{row.pk}/delete/", f"/audit/{row.pk}/edit/", f"/audit/{row.pk}/"):
            self.assertEqual(self.client.post(path).status_code, 404)
        self.assertTrue(AuditLog.objects.filter(pk=row.pk).exists())