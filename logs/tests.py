"""Phase 3 tests: parser basics, the three validation checks, secure storage,
SHA-256 hashing and the verify action. (Phase 4 adds rule tests.)"""
import shutil
import tempfile
from datetime import date, datetime, timedelta, timezone as dt_tz
from pathlib import Path
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import User
from audit.models import AuditLog
from shifts.models import ExtensionRequest

from . import parser, storage, validation
from .models import Submission

UTC = dt_tz.utc
D = date(2026, 3, 10)                      # day shift 06:00-14:00 UTC
NOW = datetime(2026, 3, 10, 15, 0, tzinfo=UTC)   # day shift ended, still within deadline (16:00)


def at(h, m=0, s=0, day=10):
    return datetime(2026, 3, day, h, m, s, tzinfo=UTC)


def line(ts, ip="10.0.0.1", method="GET", uri="/index.html", status=200, ua="Mozilla/5.0"):
    return (f'{ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "{method} {uri} HTTP/1.1" '
            f'{status} 512 "-" "{ua}"')


def good_log(n=10, start_h=7):
    return "\n".join(line(at(start_h, i)) for i in range(n)).encode()


def mk(username, role=User.Role.ANALYST):
    return User.objects.create(username=username, role=role, email=f"{username}@x.test",
                               employee_id=f"E-{username}")


class ParserTests(TestCase):
    def test_combined_line(self):
        r = parser.parse_combined_line(1, line(at(7), uri="/a%2Fb?x=1"))
        self.assertEqual((r.ip, r.method, r.status, r.bytes_sent), ("10.0.0.1", "GET", 200, 512))
        self.assertEqual(r.uri, "/a/b?x=1")
        self.assertEqual(r.timestamp, at(7))

    def test_double_encoding_decoded(self):
        self.assertEqual(parser.decode_uri("/%252e%252e/etc"), "/../etc")

    def test_malformed_counted(self):
        text = line(at(7)) + "\nthis is garbage\n\n" + line(at(8)) + "\n999.1.1.1 - - [x] bad"
        res = parser.parse_text(text, "combined")
        self.assertEqual((len(res.records), res.malformed_count, res.total_lines), (2, 2, 4))
        self.assertEqual([n for n, _ in res.malformed], [2, 5])

    def test_csv(self):
        text = ("ip,timestamp,method,uri,protocol,status,bytes,referrer,user_agent\n"
                "10.0.0.1,2026-03-10T07:00:00+00:00,GET,/x,HTTP/1.1,200,10,-,UA\n"
                "10.0.0.2,not-a-date,GET,/x,HTTP/1.1,200,10,-,UA\n"
                "short,row\n")
        res = parser.parse_text(text, "csv")
        self.assertEqual((len(res.records), res.malformed_count), (1, 2))

    def test_csv_bad_header(self):
        self.assertIsNotNone(parser.parse_text("a,b,c\n1,2,3\n", "csv").header_error)

    def test_clean_text_truncates_and_strips_control(self):
        out = parser.clean_text("a\x00b\x1bc" + "x" * 500, 20)
        self.assertNotIn("\x00", out)
        self.assertEqual(len(out), 21)


@override_settings(TIME_ZONE="UTC")
class ValidationTests(TestCase):
    def v(self, name, data, now=NOW):
        return validation.validate_upload(name, data, "day", D, now)

    def failed(self, res, idx):
        return [c for c in res.checks if not c.passed][0].name if idx is None else res.checks[idx]

    def test_valid_file_passes_all_three(self):
        res = self.v("shift.log", good_log())
        self.assertTrue(res.ok)
        self.assertEqual(len(res.checks), 3)

    def test_wrong_extension(self):
        res = self.v("shift.exe", good_log())
        self.assertFalse(res.checks[0].passed)
        self.assertIn("extension", res.reasons[0])

    def test_empty_and_whitespace(self):
        for data in (b"", b"  \n\n "):
            self.assertIn("empty", self.v("a.log", data).reasons[0])

    def test_too_large(self):
        res = self.v("a.log", b"x" * (10 * 1024 * 1024 + 1))
        self.assertIn("10 MB", res.reasons[0])

    def test_exactly_ten_mb_not_rejected_for_size(self):
        data = (good_log(1) + b"\n").ljust(10 * 1024 * 1024, b" ")
        self.assertTrue(all("10 MB" not in r for r in self.v("a.log", data).reasons))

    def test_invalid_utf8_and_binary(self):
        self.assertIn("UTF-8", self.v("a.log", b"\xff\xfe\xfa bad bytes").reasons[0])
        self.assertIn("binary", self.v("a.log", b"PNG-ish header\x00\x00\x00 binary").reasons[0])

    def test_checks_two_and_three_skipped_when_format_fails(self):
        res = self.v("a.txt", b"")
        self.assertTrue(res.checks[1].skipped and res.checks[2].skipped)

    def test_outdated_timestamps_rejected(self):
        old = "\n".join(line(at(7, i, day=3)) for i in range(5)).encode()
        res = self.v("a.log", old)
        self.assertFalse(res.checks[1].passed)
        self.assertIn("outdated", res.checks[1].reasons[0])

    def test_future_timestamps_rejected(self):
        fut = "\n".join(line(at(20, i, day=12)) for i in range(5)).encode()
        self.assertTrue(any("future" in r for r in self.v("a.log", fut).checks[1].reasons))

    def test_tolerance_allows_small_overrun(self):
        edge = (good_log(3) + b"\n" + line(at(14, 3)).encode())     # 3 min after shift end
        self.assertTrue(self.v("a.log", edge).checks[1].passed)
        late = (good_log(3) + b"\n" + line(at(14, 30)).encode())
        self.assertFalse(self.v("a.log", late).checks[1].passed)

    def test_night_shift_window_crosses_midnight(self):
        data = "\n".join([line(at(23, 0)), line(at(1, 0, day=11))]).encode()
        res = validation.validate_upload("n.log", data, "night", D, at(7, 0, day=11))
        self.assertTrue(res.ok, res.reasons)

    def test_corrupted_file_fails_integrity_and_counts_malformed(self):
        text = line(at(7)) + "\n" + "\n".join(f"garbage {i}" for i in range(5))
        res = self.v("a.log", text.encode())
        self.assertFalse(res.checks[2].passed)
        self.assertEqual(res.parse.malformed_count, 5)
        self.assertIn("corrupted", res.checks[2].reasons[0])

    def test_some_malformed_below_threshold_is_accepted(self):
        text = good_log(6).decode() + "\njunk\njunk"
        res = self.v("a.log", text.encode())
        self.assertTrue(res.ok)
        self.assertEqual(res.parse.malformed_count, 2)

    def test_csv_validated(self):
        csv_text = ("ip,timestamp,method,uri,protocol,status,bytes,referrer,user_agent\n"
                    "10.0.0.1,2026-03-10T07:00:00+00:00,GET,/x,HTTP/1.1,200,10,-,UA\n")
        self.assertTrue(self.v("a.csv", csv_text.encode()).ok)
        self.assertFalse(self.v("a.csv", b"foo,bar\n1,2\n").ok)


@override_settings(TIME_ZONE="UTC")
class UploadViewTests(TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._ov = override_settings(PROTECTED_UPLOAD_DIR=Path(self.tmp))
        self._ov.enable()
        self.addCleanup(self._ov.disable)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.a, self.b = mk("a1"), mk("a2")
        self.admin = mk("boss", User.Role.ADMIN)
        self.url = reverse("logs:submit", args=["day", "2026-03-10"])

    def upload(self, name="shift.log", data=None, user=None, now=NOW):
        self.client.force_login(user or self.a)
        data = good_log() if data is None else data
        with mock.patch("django.utils.timezone.now", return_value=now):
            return self.client.post(self.url, {"logfile": SimpleUploadedFile(name, data)}, follow=True)

    def test_accepted_upload_stored_hashed_and_audited(self):
        r = self.upload()
        self.assertContains(r, "Upload accepted")
        s = Submission.objects.get()
        self.assertTrue(s.accepted)
        self.assertEqual((s.entry_count, s.malformed_count), (10, 0))
        self.assertEqual(s.sha256, storage.compute_hash("E-a1", good_log(), NOW))
        self.assertEqual(len(s.sha256), 64)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.UPLOAD_ACCEPTED).exists())

    def test_stored_outside_web_root_with_random_name(self):
        self.upload(name="../../evil name.log")
        s = Submission.objects.get()
        self.assertNotIn("evil", s.stored_name)
        self.assertRegex(s.stored_name, r"^[0-9a-f]{32}\.dat$")
        self.assertTrue((Path(self.tmp) / s.stored_name).exists())
        from django.conf import settings
        self.assertNotIn(str(settings.BASE_DIR / "static"), str(Path(self.tmp)))
        self.assertEqual(storage.read_bytes(s.stored_name), good_log())

    def test_storage_rejects_path_traversal_names(self):
        with self.assertRaises(ValueError):
            storage.read_bytes("../../etc/passwd")

    def test_rejections_show_clear_reason_and_are_audited(self):
        cases = {
            "wrong extension": ("shift.exe", good_log(), "extension"),
            "empty": ("shift.log", b"", "empty"),
            "too big": ("shift.log", b"x" * (10 * 1024 * 1024 + 1), "10 MB"),
            "outdated": ("shift.log", "\n".join(line(at(7, i, day=1)) for i in range(5)).encode(), "outdated"),
            "corrupted": ("shift.log", b"junk\n" * 10, "corrupted"),
        }
        for label, (name, data, needle) in cases.items():
            with self.subTest(label):
                r = self.upload(name, data)
                self.assertContains(r, "Upload rejected")
                self.assertContains(r, needle)
        self.assertEqual(Submission.objects.filter(accepted=False).count(), 5)
        self.assertEqual(Submission.objects.filter(accepted=True).count(), 0)
        self.assertEqual(AuditLog.objects.filter(action=AuditLog.UPLOAD_REJECTED).count(), 5)
        self.assertEqual(len(list(Path(self.tmp).iterdir())), 0)   # nothing stored for rejects

    def test_malformed_lines_reported_on_accept(self):
        data = good_log(8) + b"\njunk line\nmore junk"
        r = self.upload(data=data)
        self.assertContains(r, "2 malformed")
        self.assertEqual(Submission.objects.get().malformed_count, 2)

    def test_locked_after_deadline_and_extension_reopens(self):
        late = datetime(2026, 3, 10, 17, 0, tzinfo=UTC)
        r = self.upload(now=late)
        self.assertContains(r, "locked")
        self.assertEqual(Submission.objects.count(), 0)
        ExtensionRequest.objects.create(user=self.a, shift_code="day", shift_date=D, reason="x",
                                        status="approved", expires_at=late + timedelta(hours=2))
        r = self.upload(now=late)
        self.assertEqual(Submission.objects.filter(accepted=True).count(), 1)
        # Another analyst is still locked out.
        self.upload(user=self.b, now=late)
        self.assertFalse(Submission.objects.filter(user=self.b).exists())

    def test_admin_cannot_upload(self):
        self.client.force_login(self.admin)
        r = self.client.post(self.url, {"logfile": SimpleUploadedFile("a.log", good_log())})
        self.assertEqual(r.status_code, 403)

    def test_upload_requires_post_and_csrf(self):
        self.client.force_login(self.a)
        self.assertEqual(self.client.get(self.url).status_code, 405)

    def test_log_content_is_escaped_in_history(self):
        self.upload(name="a<b>x.log")
        self.client.force_login(self.a)   # fresh session (the upload ran under a mocked clock)
        r = self.client.get(reverse("shifts:status"))
        self.assertNotContains(r, "a<b>x")
        self.assertContains(r, "a&lt;b&gt;x")

    def test_accepted_upload_stops_deadline_warning(self):
        self.upload(now=datetime(2026, 3, 10, 15, 45, tzinfo=UTC))
        from shifts import services
        s = services.shift_status(self.a, "day", D, datetime(2026, 3, 10, 15, 46, tzinfo=UTC))
        self.assertIsNone(s.warning_level)


@override_settings(TIME_ZONE="UTC")
class HashVerificationTests(TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._ov = override_settings(PROTECTED_UPLOAD_DIR=Path(self.tmp))
        self._ov.enable()
        self.addCleanup(self._ov.disable)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.a, self.b = mk("a1"), mk("a2")
        self.admin = mk("boss", User.Role.ADMIN)
        self.client.force_login(self.a)
        with mock.patch("django.utils.timezone.now", return_value=NOW):
            self.client.post(reverse("logs:submit", args=["day", "2026-03-10"]),
                             {"logfile": SimpleUploadedFile("s.log", good_log())})
        self.client.force_login(self.a)   # fresh session (upload ran under a mocked clock)
        self.sub = Submission.objects.get()
        self.verify_url = reverse("logs:verify", args=[self.sub.pk])

    def test_untouched_file_verifies(self):
        r = self.client.post(self.verify_url, follow=True)
        self.assertContains(r, "hash matches")
        self.sub.refresh_from_db()
        self.assertEqual(self.sub.integrity_status, "verified")
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.HASH_VERIFIED).exists())

    def test_one_byte_change_fails_and_is_audited(self):
        p = Path(self.tmp) / self.sub.stored_name
        raw = bytearray(p.read_bytes())
        raw[5] ^= 0x01                                   # flip a single bit/byte
        p.write_bytes(bytes(raw))
        r = self.client.post(self.verify_url, follow=True)
        self.assertContains(r, "INTEGRITY MISMATCH")
        self.sub.refresh_from_db()
        self.assertEqual(self.sub.integrity_status, "mismatch")
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.HASH_MISMATCH, user=self.a).exists())

    def test_missing_file_is_a_mismatch(self):
        (Path(self.tmp) / self.sub.stored_name).unlink()
        self.assertContains(self.client.post(self.verify_url, follow=True), "INTEGRITY MISMATCH")

    def test_tampered_stored_hash_detected(self):
        Submission.objects.update(sha256="0" * 64)
        self.assertContains(self.client.post(self.verify_url, follow=True), "INTEGRITY MISMATCH")

    def test_hash_formula(self):
        import hashlib
        expected = hashlib.sha256(b"E-a1" + good_log() + NOW.isoformat().encode()).hexdigest()
        self.assertEqual(self.sub.sha256, expected)

    def test_other_analyst_cannot_verify_but_admin_can(self):
        self.client.force_login(self.b)
        self.assertEqual(self.client.post(self.verify_url).status_code, 404)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(self.verify_url).status_code, 302)

    def test_other_analyst_does_not_see_submission(self):
        self.client.force_login(self.b)
        self.assertNotContains(self.client.get(reverse("shifts:status")), "s.log")
