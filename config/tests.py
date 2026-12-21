"""Phase 6 tests: sample generator, seed_demo, deployment configuration and the acceptance criteria
from the specification, exercised end to end with the generated sample files."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone as dt_tz
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import User
from audit.models import AuditLog
from detection.models import Finding, Rule
from detection.service import ensure_default_rules
from logs import samples, storage
from logs.models import Submission
from shifts.models import ExtensionRequest

UTC = dt_tz.utc
D = date(2026, 3, 10)                                   # day shift 06:00-14:00, deadline 16:00
NOW = datetime(2026, 3, 10, 15, 0, tzinfo=UTC)
PW = "Str0ng-Passw0rd!"
BASE = Path(settings.BASE_DIR)


def mk(username, role=User.Role.ANALYST, password=None):
    u = User(username=username, role=role, email=f"{username}@x.test", employee_id=f"E-{username}")
    if password:
        u.set_password(password)
    u.save()
    return u


class SampleFilesMixin:
    """Generate the sample files once per test class (the 10 MB file is slow to build)."""
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.sample_dir = Path(tempfile.mkdtemp())
        with override_settings(TIME_ZONE="UTC"):
            cls.files = samples.write_samples(cls.sample_dir, "day", D)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.sample_dir, ignore_errors=True)
        super().tearDownClass()


@override_settings(TIME_ZONE="UTC")
class SampleGeneratorTests(SampleFilesMixin, TestCase):
    def test_all_expected_files_are_written(self):
        self.assertEqual(set(self.files), {
            "normal_traffic.log", "normal_traffic.csv", "attack_traffic.log", "attack_traffic.csv",
            "attack_low_coverage.log", "bad/empty.log", "bad/wrong_extension.pdf", "bad/over_10mb.log",
            "bad/outdated_timestamps.log", "bad/corrupted.log", "bad/not_utf8.log"})

    def test_bad_file_properties(self):
        self.assertEqual(self.files["bad/empty.log"].stat().st_size, 0)
        self.assertGreater(self.files["bad/over_10mb.log"].stat().st_size, 10 * 1024 * 1024)
        self.assertTrue(self.files["bad/wrong_extension.pdf"].name.endswith(".pdf"))

    def test_csv_has_required_header(self):
        first = self.files["attack_traffic.csv"].read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first, "ip,timestamp,method,uri,protocol,status,bytes,referrer,user_agent")

    def test_output_is_deterministic(self):
        other = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other, ignore_errors=True)
        again = samples.write_samples(other, "day", D)
        for name in ("normal_traffic.log", "attack_traffic.log", "attack_traffic.csv"):
            self.assertEqual(self.files[name].read_bytes(), again[name].read_bytes())

    def test_night_shift_samples_cross_midnight_and_validate(self):
        from logs import validation
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        w = samples.write_samples(out, "night", D)
        res = validation.validate_upload("n.log", w["normal_traffic.log"].read_bytes(), "night", D,
                                         datetime(2026, 3, 11, 7, 0, tzinfo=UTC))
        self.assertTrue(res.ok, res.reasons)

    def test_last_ended_shift(self):
        self.assertEqual(samples.last_ended_shift(NOW), ("day", D))                        # 15:00 is swing
        self.assertEqual(samples.last_ended_shift(datetime(2026, 3, 11, 2, 0, tzinfo=UTC)),
                         ("swing", D))                                                      # 02:00 is night

    def test_management_command_writes_files(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        call_command("generate_samples", "--out", str(out), "--shift", "swing", "--date", "2026-03-10",
                     stdout=mock.MagicMock())
        self.assertTrue((out / "attack_traffic.log").exists())
        self.assertTrue((out / "bad" / "corrupted.log").exists())


class SeedDemoTests(TestCase):
    def test_creates_one_admin_two_analysts_and_rules(self):
        call_command("seed_demo", "--password", PW, stdout=mock.MagicMock())
        self.assertEqual(User.objects.filter(role="admin").count(), 1)
        self.assertEqual(User.objects.filter(role="analyst").count(), 2)
        self.assertGreaterEqual(Rule.objects.count(), 19)
        for u in User.objects.all():
            self.assertTrue(u.password.startswith("bcrypt_sha256$"))
            self.assertTrue(u.check_password(PW))
        self.assertEqual(len({u.employee_id for u in User.objects.all()}), 3)

    def test_is_idempotent_and_keeps_existing_passwords(self):
        call_command("seed_demo", "--password", PW, stdout=mock.MagicMock())
        call_command("seed_demo", "--password", "Another-Passw0rd!", stdout=mock.MagicMock())
        self.assertEqual(User.objects.count(), 3)
        self.assertTrue(User.objects.get(username="admin").check_password(PW))

    def test_random_passwords_are_printed_once_and_work(self):
        from io import StringIO
        out = StringIO()
        call_command("seed_demo", stdout=out)
        text = out.getvalue()
        for name in ("admin", "analyst1", "analyst2"):
            pw = re.search(rf"{name} \(\w+\) password: (\S+)", text).group(1)
            self.assertTrue(User.objects.get(username=name).check_password(pw))

    def test_weak_password_refused(self):
        from django.core.management.base import CommandError
        with self.assertRaises(CommandError):
            call_command("seed_demo", "--password", "123", stdout=mock.MagicMock())
        self.assertEqual(User.objects.count(), 0)


class DeploymentConfigTests(TestCase):
    def prod_env(self):
        env = dict(os.environ)
        env.update(DJANGO_DEBUG="false", DJANGO_SECRET_KEY="k" * 20 + "Zq9!xT" * 8, DB_ENGINE="sqlite",
                   DJANGO_ALLOWED_HOSTS="soc.example.local")
        return env

    def test_production_settings_enable_https_hardening(self):
        code = ("import os, json; os.environ['DJANGO_SETTINGS_MODULE']='config.settings';"
                "from django.conf import settings as s;"
                "print(json.dumps({k: getattr(s, k) for k in ['SECURE_SSL_REDIRECT','SECURE_HSTS_SECONDS',"
                "'SESSION_COOKIE_SECURE','CSRF_COOKIE_SECURE','SESSION_COOKIE_HTTPONLY','DEBUG']}))")
        out = subprocess.run([sys.executable, "-c", code], cwd=BASE, env=self.prod_env(),
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        cfg = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertTrue(cfg["SECURE_SSL_REDIRECT"])
        self.assertGreaterEqual(cfg["SECURE_HSTS_SECONDS"], 31536000)
        self.assertTrue(cfg["SESSION_COOKIE_SECURE"] and cfg["CSRF_COOKIE_SECURE"] and cfg["SESSION_COOKIE_HTTPONLY"])
        self.assertFalse(cfg["DEBUG"])

    def test_django_deployment_check_is_clean(self):
        out = subprocess.run([sys.executable, "manage.py", "check", "--deploy", "--fail-level", "WARNING"],
                             cwd=BASE, env=self.prod_env(), capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_secret_key_required_in_production(self):
        env = self.prod_env()
        env["DJANGO_SECRET_KEY"] = ""
        out = subprocess.run([sys.executable, "manage.py", "check"], cwd=BASE, env=env,
                             capture_output=True, text=True, timeout=120)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("DJANGO_SECRET_KEY", out.stderr)

    def test_nginx_config_terminates_tls_and_protects_uploads(self):
        conf = (BASE / "deploy" / "nginx.conf").read_text()
        for needle in ("listen 443 ssl;", "ssl_certificate ", "ssl_certificate_key", "TLSv1.2 TLSv1.3",
                       "return 301 https://", "client_max_body_size 11m", "Strict-Transport-Security",
                       "proxy_set_header X-Forwarded-Proto $scheme", "proxy_set_header X-Forwarded-For   $remote_addr",
                       "location /protected_uploads/ { deny all; }", "proxy_pass http://soc_app"):
            self.assertIn(needle, conf)
        self.assertEqual(conf.count("alias "), 1)                       # only /static/ is aliased
        self.assertNotIn("proxy_add_x_forwarded_for", conf)             # no spoofable header chaining

    def test_gunicorn_config_binds_loopback(self):
        import runpy
        ns = runpy.run_path(str(BASE / "deploy" / "gunicorn.conf.py"))
        self.assertTrue(ns["bind"].startswith("127.0.0.1"))
        self.assertGreaterEqual(ns["workers"], 1)

    def test_certificate_script_uses_openssl_x509(self):
        script = (BASE / "deploy" / "make_selfsigned_cert.sh").read_text()
        self.assertIn("openssl req -x509", script)
        self.assertIn("chmod 600", script)

    def test_env_example_lists_required_variables(self):
        text = (BASE / ".env.example").read_text()
        for var in ("DJANGO_SECRET_KEY", "DB_NAME", "DB_PASSWORD", "EMAIL_BACKEND", "UPLOAD_DIR",
                    "TRUST_PROXY_HEADERS", "LOGIN_MAX_FAILURES"):
            self.assertIn(var, text)


@override_settings(TIME_ZONE="UTC")
class AcceptanceCriteriaTests(SampleFilesMixin, TestCase):
    """One test per acceptance criterion in the specification (section 14)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._ov = override_settings(PROTECTED_UPLOAD_DIR=Path(self.tmp))
        self._ov.enable()
        self.addCleanup(self._ov.disable)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        ensure_default_rules()
        self.a, self.b = mk("a1"), mk("a2")
        self.admin = mk("boss", User.Role.ADMIN)

    def upload(self, rel, user=None, now=NOW, data=None, name=None):
        self.client.force_login(user or self.a)
        content = data if data is not None else self.files[rel].read_bytes()
        with mock.patch("django.utils.timezone.now", return_value=now):
            r = self.client.post(reverse("logs:submit", args=["day", "2026-03-10"]),
                                 {"logfile": SimpleUploadedFile(name or Path(rel).name, content)}, follow=True)
        return r, Submission.objects.order_by("-id").first()

    def rule_ids(self, sub):
        return set(sub.findings.values_list("rule_id", flat=True))

    # -- criterion 1 ---------------------------------------------------------------
    def test_normal_traffic_is_clean_in_both_formats(self):
        for rel in ("normal_traffic.log", "normal_traffic.csv"):
            with self.subTest(rel):
                _, sub = self.upload(rel)
                self.assertTrue(sub.accepted, sub.rejection_reason)
                self.assertEqual(sub.findings.count(), 0)

    def test_planted_attacks_flagged_under_correct_category_and_severity(self):
        expected = {"A05-SQLI": ("A05", "Critical"), "A05-XSS": ("A05", "High"),
                    "A07-AUTH-FAILURES": ("A07", "High"), "A01-FORCED-BROWSING": ("A01", "High"),
                    "A02-EXPOSED-FILES": ("A02", "Medium"), "A09-LOG-GAP": ("A09", "Medium"),
                    "A10-5XX-BURST": ("A10", "Medium")}
        found_by_format = {}
        for rel in ("attack_traffic.log", "attack_traffic.csv"):
            _, sub = self.upload(rel)
            self.assertTrue(sub.accepted, sub.rejection_reason)
            found_by_format[rel] = self.rule_ids(sub)
            for rule_id, (cat, sev) in expected.items():
                f = sub.findings.filter(rule_id=rule_id).first()
                self.assertIsNotNone(f, f"{rule_id} missing from {rel}")
                self.assertEqual((f.owasp_category, f.severity), (cat, sev))
        self.assertEqual(found_by_format["attack_traffic.log"], found_by_format["attack_traffic.csv"])

    def test_attack_sample_triggers_every_rule_except_low_coverage(self):
        _, sub = self.upload("attack_traffic.log")
        all_rules = set(Rule.objects.values_list("rule_id", flat=True))
        self.assertEqual(all_rules - self.rule_ids(sub), {"A09-LOW-COVERAGE"})
        self.assertEqual({f.owasp_category for f in sub.findings.all()}, {"A01", "A02", "A05", "A07", "A09", "A10"})
        self.assertEqual(sub.malformed_count, 6)                       # 3 missing-field + 3 corrupted lines

    def test_low_coverage_sample(self):
        _, sub = self.upload("attack_low_coverage.log")
        self.assertTrue(sub.accepted, sub.rejection_reason)
        self.assertIn("A09-LOW-COVERAGE", self.rule_ids(sub))

    def test_precedence_rule_in_generated_sample(self):
        _, sub = self.upload("attack_traffic.log")
        a01_403 = sub.findings.filter(rule_id="A01-FORBIDDEN-403")
        self.assertTrue(a01_403.exists())                              # /internal/reports -> A01
        self.assertFalse(any("wp-login" in f.evidence for f in a01_403))   # /wp-login.php 403s -> A07 only
        self.assertTrue(sub.findings.filter(rule_id="A07-AUTH-FAILURES", evidence__contains="wp-login").exists())

    # -- criterion 2 ---------------------------------------------------------------
    def test_bad_files_rejected_with_clear_reason(self):
        cases = {"bad/empty.log": "empty", "bad/wrong_extension.pdf": "extension",
                 "bad/over_10mb.log": "10 MB", "bad/outdated_timestamps.log": "outdated",
                 "bad/corrupted.log": "corrupted", "bad/not_utf8.log": "UTF-8"}
        for rel, needle in cases.items():
            with self.subTest(rel):
                r, sub = self.upload(rel)
                self.assertFalse(sub.accepted)
                self.assertIn(needle, sub.rejection_reason)
                self.assertContains(r, "Upload rejected")
                self.assertContains(r, needle)
        self.assertEqual(list(Path(self.tmp).iterdir()), [])           # nothing stored for rejected files

    # -- criterion 3 ---------------------------------------------------------------
    def test_one_byte_change_fails_hash_verification_and_is_audited(self):
        _, sub = self.upload("normal_traffic.log")
        self.client.force_login(self.a)                    # fresh session (upload ran under a mocked clock)
        verify = reverse("logs:verify", args=[sub.pk])
        self.assertContains(self.client.post(verify, follow=True), "hash matches")
        path = Path(self.tmp) / sub.stored_name
        raw = bytearray(path.read_bytes())
        raw[10] ^= 0x01
        path.write_bytes(bytes(raw))
        r = self.client.post(verify, follow=True)
        self.assertContains(r, "INTEGRITY MISMATCH")
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.HASH_MISMATCH, user=self.a).exists())
        sub.refresh_from_db()
        self.assertEqual(sub.integrity_status, "mismatch")

    # -- criterion 4 ---------------------------------------------------------------
    def test_analyst_cannot_open_admin_pages_or_another_analysts_results(self):
        _, sub = self.upload("attack_traffic.log", user=self.b)
        finding = sub.findings.first()
        self.client.force_login(self.a)
        for name in ("dashboard:users", "dashboard:user_create", "dashboard:audit", "dashboard:alerts",
                     "shifts:settings", "shifts:extensions"):
            self.assertEqual(self.client.get(reverse(name)).status_code, 403, name)
        self.assertEqual(self.client.get(reverse("dashboard:analysis_detail", args=[sub.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse("dashboard:finding_detail", args=[finding.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse("logs:verify", args=[sub.pk])).status_code, 404)
        self.assertEqual(len(self.client.get(reverse("dashboard:entries")).context["page"]), 0)
        self.assertEqual(self.client.get(reverse("dashboard:overview")).context["kpis"]["total_entries"], 0)
        self.client.force_login(self.admin)                              # administrators see everything
        self.assertEqual(self.client.get(reverse("dashboard:analysis_detail", args=[sub.pk])).status_code, 200)

    # -- criterion 5 ---------------------------------------------------------------
    def test_deadline_lockout_and_approved_extension_reopens_upload(self):
        late = datetime(2026, 3, 10, 17, 0, tzinfo=UTC)
        r, sub = self.upload("normal_traffic.log", now=late)
        self.assertIsNone(sub)                                           # locked: nothing was recorded
        self.assertContains(r, "locked")
        self.client.force_login(self.a)
        with mock.patch("django.utils.timezone.now", return_value=late):
            self.client.post(reverse("shifts:request_extension", args=["day", "2026-03-10"]),
                             {"reason": "Collector was down"})
        er = ExtensionRequest.objects.get()
        self.assertEqual(er.status, "pending")
        self.client.force_login(self.admin)
        with mock.patch("django.utils.timezone.now", return_value=late):
            self.client.post(reverse("shifts:extension_decide", args=[er.pk]), {"decision": "approve"})
        _, sub = self.upload("normal_traffic.log", now=late + timedelta(minutes=30))
        self.assertTrue(sub.accepted, sub.rejection_reason)
        _, other = self.upload("normal_traffic.log", user=self.b, now=late + timedelta(minutes=30))
        self.assertFalse(Submission.objects.filter(user=self.b).exists())   # other analyst still locked

    # -- criterion 6 (application side of HTTPS) ----------------------------------------------
    def test_uploaded_files_are_never_served(self):
        _, sub = self.upload("normal_traffic.log")
        for url in (f"/protected_uploads/{sub.stored_name}", f"/media/{sub.stored_name}",
                    f"/static/{sub.stored_name}", f"/logs/{sub.stored_name}", f"/uploads/{sub.stored_name}"):
            self.assertEqual(self.client.get(url).status_code, 404, url)
        upload_dir = Path(settings.PROTECTED_UPLOAD_DIR).resolve()
        for web_root in (BASE / "static", Path(settings.STATIC_ROOT)):
            self.assertNotIn(web_root.resolve(), [upload_dir, *upload_dir.parents])
        self.assertEqual(str(settings.MEDIA_ROOT), "")      # no media root is configured at all

    # -- full user journey through the real login flow -------------------------------------------
    def test_full_journey_login_with_pin_upload_and_dashboard(self):
        user = mk("journey", password=PW)
        self.client.post(reverse("accounts:login"), {"username": "journey", "password": PW})
        pin = re.search(r"PIN is (\d{6})", mail.outbox[-1].body).group(1)
        self.client.post(reverse("accounts:pin"), {"pin": pin})
        with mock.patch("django.utils.timezone.now", return_value=NOW):
            self.client.post(reverse("logs:submit", args=["day", "2026-03-10"]),
                             {"logfile": SimpleUploadedFile("attack.log", self.files["attack_traffic.log"].read_bytes())})
        sub = Submission.objects.get(user=user)
        self.assertTrue(sub.accepted)
        self.assertGreater(sub.findings.count(), 15)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.UPLOAD_ACCEPTED, user=user).exists())
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.LOGIN_SUCCESS, user=user).exists())
