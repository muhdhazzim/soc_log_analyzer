# Web-Based Security Log Analyzer Dashboard

A Django web application for a SOC team in an SME. Security Analysts upload shift logs, the system validates
them, a rule-based engine detects threats mapped to six **OWASP Top Ten 2025** categories, and the results
appear on an interactive dashboard. Final-year project: the code favours clarity and testability.

* Backend: Python 3.11+, Django 5, PostgreSQL (psycopg), Django templates
* Frontend: HTML, CSS, vanilla JavaScript, Chart.js (bundled in `static/vendor`, no CDN at runtime)
* Security: bcrypt password hashing, Python `re` rules, `hashlib` SHA-256, RBAC, audit trail
* Deployment: Gunicorn behind Nginx with TLS

Detected categories: **A01** Broken Access Control, **A02** Security Misconfiguration (partial),
**A05** Injection, **A07** Authentication Failures, **A09** Logging and Alerting Failures (partial),
**A10** Mishandling of Exceptional Conditions. A03, A04, A06 and A08 are out of scope. There is no
machine learning, real-time monitoring or automatic response.

## 1. Local setup (development)

```bash
python -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt

# PostgreSQL (once)
createuser log_analyzer --pwprompt
createdb log_analyzer --owner log_analyzer

cp .env.example .env                # Windows: copy .env.example .env  - then edit the values
python manage.py migrate
python manage.py seed_demo          # 1 administrator + 2 analysts + default rules (passwords printed once)
python manage.py runserver          # development server: LOCAL DEVELOPMENT ONLY
```

Open <http://127.0.0.1:8000/>. Sign in with the password printed by `seed_demo`. The one-time PIN is sent
through Django email; with the default console backend it is printed in the terminal running `runserver`.
Use `python manage.py seed_demo --password '<strong password>'` to choose one password for the new users.

### Try it with sample logs

```bash
python manage.py generate_samples --out samples        # defaults to the shift that most recently ended
```

This writes (deterministic, seed 42):

| File | Purpose |
|---|---|
| `normal_traffic.log` / `.csv` | Clean traffic - accepted, no findings |
| `attack_traffic.log` / `.csv` | Normal traffic plus attacks for all six categories, a 90-minute log gap, entries missing IP/timestamp/status and corrupted lines |
| `attack_low_coverage.log` | Covers only 30% of the shift (A09 low coverage) |
| `bad/empty.log`, `bad/wrong_extension.pdf`, `bad/over_10mb.log`, `bad/outdated_timestamps.log`, `bad/corrupted.log`, `bad/not_utf8.log` | Must be rejected by the gatekeeper, each with a clear reason |

Timestamps must fall inside the shift being uploaded, and uploads close at shift end + 2 hours. If the
deadline has passed, request an extension as the analyst and approve it as the administrator, or generate
files for another shift with `--shift day|swing|night --date YYYY-MM-DD`.

## 2. Running the tests

```bash
python manage.py test
```

The tests create their own database. On a machine **without PostgreSQL** you can run them on SQLite with
`DB_ENGINE=sqlite` (Windows PowerShell: `$env:DB_ENGINE="sqlite"`). That option exists only for testing;
the application targets PostgreSQL. The PostgreSQL-only audit-table trigger (see Section 6) is skipped on SQLite.

## 3. Production deployment: Gunicorn + Nginx + HTTPS (Linux)

1. **App user and code** in `/srv/soc-analyzer`; create the venv and `pip install -r requirements.txt`.
2. **`.env`** (never commit it): set `DJANGO_DEBUG=false`, a long random `DJANGO_SECRET_KEY`,
   `DJANGO_ALLOWED_HOSTS=soc.example.local`, `DJANGO_CSRF_TRUSTED_ORIGINS=https://soc.example.local`,
   the database settings, a real `EMAIL_BACKEND` for PIN delivery, and `TRUST_PROXY_HEADERS=true`.
   With `DJANGO_DEBUG=false` the app enables the HTTPS redirect, HSTS and Secure cookies.
3. **Database and static files**
   ```bash
   python manage.py migrate
   python manage.py seed_demo
   python manage.py collectstatic --noinput        # writes /srv/soc-analyzer/staticfiles
   mkdir -p protected_uploads && chmod 700 protected_uploads   # owned by the app user, never served
   ```
4. **Certificate.** For testing: `deploy/make_selfsigned_cert.sh soc.example.local` (creates `certs/soc.crt`
   and `certs/soc.key`); copy them to `/etc/nginx/certs/`. In production use a certificate from your CA.
5. **Gunicorn:** `gunicorn -c deploy/gunicorn.conf.py config.wsgi` (see `deploy/soc-analyzer.service` for a
   systemd unit). It listens only on `127.0.0.1:8000`.
6. **Nginx:** copy `deploy/nginx.conf` to `/etc/nginx/conf.d/soc-analyzer.conf`, set `server_name` and paths,
   then `nginx -t && systemctl reload nginx`. Port 80 redirects to HTTPS; only `/static/` is served by Nginx;
   uploaded logs are never exposed; `X-Forwarded-For` is overwritten with the real client IP.
7. Verify: `curl -kI https://soc.example.local/accounts/login/` and `curl -I http://soc.example.local/`
   (expect a 301 to HTTPS).

## 4. Design notes

* **Roles (RBAC)** are enforced server-side by decorators in `accounts/decorators.py` on every view.
  Data access also goes through `visible_to()` querysets, so an analyst can only reach their own submissions
  and findings (another analyst's item returns 404).
* **Login:** password, then a 6-digit one-time PIN (5 minutes, single use, 3 attempts). 5 failed logins or
  PIN attempts lock the account or the source IP for 15 minutes; each lockout is audited. Sessions end after
  15 minutes of inactivity.
* **Shifts:** Day 06:00-14:00, Swing 14:00-22:00, Night 22:00-06:00. A shift is identified by the date it
  *started*. The deadline is shift end + a per-shift window (default 2 h), warnings default to 30 and 10 minutes
  before it, and an approved extension reopens uploads for that analyst and shift for a configurable time.
* **Gatekeeper** runs exactly three checks: format and size, timestamp validity (shift window +/- 5 minutes),
  integrity (>= 50% of lines parse). Malformed lines are counted and reported.
* **Hash-based integrity verification** (not a digital signature): SHA-256 over
  `employee_id + file content + submission timestamp (UTC ISO-8601)`, stored with the submission. "Verify
  integrity" recomputes it from the stored file; a mismatch is shown and written to the audit trail.
* **Storage:** uploads are stored in `protected_uploads/` (outside static/media roots) under random names;
  no URL serves them.
* **Hostile input:** log content is parsed as inert text, URL-decoded twice before matching, control
  characters are stripped, evidence is truncated, and templates auto-escape everything (`mark_safe` is never
  used on log data).
* **401/403 precedence:** a 401/403 on an authentication endpoint (`/login`, `/signin`, `/admin/login`,
  `/wp-login.php`) is evaluated only under A07; any other 403 only under A01. Other rules may still flag the
  same line for different patterns.
* **Audit trail** is append-only: the model refuses updates and deletes, and on PostgreSQL a trigger blocks
  `UPDATE`/`DELETE` in the database. The administrator view is read-only.

### Detection rules (defaults, editable in the Django admin `Rule` table)

| Rule id | OWASP | Severity | Default |
|---|---|---|---|
| A01-PATH-TRAVERSAL | A01 | High | `../`, `%2e%2e` (raw and decoded) |
| A01-FORCED-BROWSING | A01 | High | `/admin`, `/config`, `/.git`, `/backup` (not auth endpoints) |
| A01-FORBIDDEN-403 | A01 | High | 403 on a non-authentication path |
| A01-ID-ENUMERATION | A01 | High | 20+ distinct numeric IDs from one IP in 5 min |
| A02-EXPOSED-FILES | A02 | Medium | `/.env`, `/phpinfo.php`, `/server-status`, `/.git/config`, `/web.config`, `/actuator` |
| A02-DIR-LISTING | A02 | Medium | directory-listing probes (`?C=N;O=D`) |
| A02-SCANNER-UA | A02 | Medium | sqlmap, nikto, nmap, ... user agents |
| A05-SQLI | A05 | Critical | union select, or 1=1, sleep(, information_schema |
| A05-XSS | A05 | High | script tags, onerror=, javascript: |
| A05-CMD-INJECTION | A05 | Critical | `; cat`, `\| whoami`, ... |
| A05-LFI-RFI | A05 | High | /etc/passwd, php://, `?x=http://...` |
| A07-AUTH-FAILURES | A07 | High | 5+ failures on auth endpoints from one IP in 5 min |
| A09-LOG-GAP | A09 | Medium | gap over 30 min inside the shift window |
| A09-LOW-COVERAGE | A09 | Medium | file covers under 80% of the shift |
| A09-MISSING-FIELDS | A09 | Medium | entries missing timestamp, IP or status |
| A10-5XX-BURST | A10 | Medium | 10+ 5xx in 5 min |
| A10-404-BURST | A10 | Medium | 20+ 404 from one IP in 5 min |
| A10-LONG-URI | A10 | Medium | URI over 2000 characters |
| A10-MALFORMED-REQUEST | A10 | Medium | malformed or 400 requests |

### Assumptions and limits

* A "failed POST" on an authentication endpoint means a POST answered 200 or 400 (login form re-shown or
  rejected), or any 401/403. A site that returns 200 on a successful login would count successes.
* ID enumeration counts *distinct* numeric IDs per IP and URL pattern, not strictly sequential ones.
* At most 200 findings are stored per rule per file.
* A file is rejected if any entry lies outside the shift window (plus tolerance).
* There is no password-reset function; passwords are set when an administrator creates the account.

## 5. Requirement map

Test names are `app.tests.Class` (run one with `python manage.py test <name>`). `config.tests` holds the
end-to-end acceptance tests.

| Requirement | Implemented in | Verified by |
|---|---|---|
| Roles, unique `employee_id`, server-side RBAC | `accounts/models.py`, `accounts/decorators.py` | `accounts.tests.SessionAndRbacTests`, `dashboard.tests.AdminPagesTests` |
| Login + one-time PIN (6 digits, 5 min, single use, 3 attempts) | `accounts/views.py`, `accounts/pin.py` | `accounts.tests.LoginFlowTests` |
| Rate limiting / lockout, audited | `accounts/throttle.py` | `accounts.tests.RateLimitTests` |
| Sessions: logout, 15-min timeout, CSRF, secure/HttpOnly cookies | `config/settings.py`, `accounts/views.py` | `accounts.tests.SessionAndRbacTests`, `config.tests.DeploymentConfigTests` |
| bcrypt password hashing | `config/settings.py` (`PASSWORD_HASHERS`) | `accounts.tests.LoginFlowTests.test_bcrypt_hasher_used`, `config.tests.SeedDemoTests` |
| Administrator creates / edits / disables users and roles | `dashboard/admin_views.py` | `dashboard.tests.AdminPagesTests` |
| Three-shift model, night shift across midnight | `shifts/services.py` | `shifts.tests.ShiftModelTests` |
| Deadline, configurable window, warnings and badge | `shifts/services.py`, `shifts/context_processors.py` | `shifts.tests.DeadlineAndWarningTests`, `shifts.tests.ShiftSettingsPageTests` |
| Lockout and extension request / approval | `shifts/views.py`, `logs/views.py` | `shifts.tests.ExtensionWorkflowTests`, `config.tests.AcceptanceCriteriaTests` |
| Upload gatekeeper: 3 checks with clear reasons | `logs/validation.py`, `logs/views.py` | `logs.tests.ValidationTests`, `logs.tests.UploadViewTests` |
| Secure storage, SHA-256 hash, Verify integrity, audit on mismatch | `logs/storage.py`, `logs/views.py` | `logs.tests.HashVerificationTests`, `config.tests.AcceptanceCriteriaTests` |
| Parser (Combined + CSV), URL-decode, malformed count | `logs/parser.py` | `logs.tests.ParserTests` |
| Sanitisation: escape on output, truncate, no `mark_safe` | `logs/parser.py` (`clean_text`), templates | `detection.tests.SanitisationTests`, `dashboard.tests.EntriesTableTests`, `dashboard.tests.FindingDetailTests` |
| Rules A01 | `detection/engine.py`, `detection/defaults.py` | `detection.tests.A01Tests` |
| Rules A02 | same | `detection.tests.A02Tests` |
| Rules A05 | same | `detection.tests.A05Tests` |
| Rules A07 and the 401/403 precedence rule | same | `detection.tests.A07AndPrecedenceTests` |
| Rules A09 | same | `detection.tests.A09Tests` |
| Rules A10 | same | `detection.tests.A10Tests` |
| Rules/thresholds as data, seeded by command | `detection/models.py`, `detection/service.py`, `seed_rules` | `detection.tests.BaselineAndSeedTests` |
| Findings stored with all fields | `detection/models.py`, `detection/service.py` | `detection.tests.FindingStorageTests` |
| Security Overview KPIs and charts (local Chart.js) | `dashboard/views.py`, `static/js/dashboard.js` | `dashboard.tests.OverviewTests` |
| Filterable / sortable / paginated table | `dashboard/views.py` | `dashboard.tests.EntriesTableTests` |
| Threat details, analysis summary | `dashboard/views.py` | `dashboard.tests.FindingDetailTests`, `dashboard.tests.AnalysisSummaryTests` |
| Notifications, alert configuration | `dashboard/notifications.py`, `dashboard/admin_views.py` | `dashboard.tests.NotificationTests`, `dashboard.tests.AdminPagesTests` |
| Visibility: analysts own data only, admins all | `logs/models.py`, `detection/models.py` (`visible_to`) | `dashboard.tests`, `config.tests.AcceptanceCriteriaTests.test_analyst_cannot_open_admin_pages_or_another_analysts_results` |
| Append-only audit trail, read-only admin view | `audit/models.py`, `audit/migrations/0002_append_only_trigger.py`, `dashboard/admin_views.py` | `accounts.tests.AuditAppendOnlyTests`, `dashboard.tests.AdminPagesTests` |
| Never serve uploads directly | `logs/storage.py`, `deploy/nginx.conf` | `config.tests.AcceptanceCriteriaTests.test_uploaded_files_are_never_served` |
| Production HTTPS settings (redirect, HSTS, secure cookies) | `config/settings.py` | `config.tests.DeploymentConfigTests` |
| Gunicorn, Nginx, self-signed certificate script | `deploy/` | `config.tests.DeploymentConfigTests` (static checks; see limits below) |
| Management command: 1 admin + 2 analysts + rules | `accounts/management/commands/seed_demo.py` | `config.tests.SeedDemoTests` |
| Sample log generator (normal, attack, bad files) | `logs/samples.py`, `generate_samples` | `config.tests.SampleGeneratorTests` |
| Acceptance criteria (spec section 14) | whole application | `config.tests.AcceptanceCriteriaTests` |

## 6. Known limits of the verification done so far

* The test suite was run on **SQLite**. It has not been run against a live PostgreSQL server, so the audit-table
  trigger (`audit/migrations/0002_append_only_trigger.py`) is untested. Run the suite once on PostgreSQL
  (`python manage.py test` with the PostgreSQL settings; the DB user needs permission to create a test database).
* The Nginx and Gunicorn configuration and the HTTPS behaviour were **not run end to end**: the tests check the
  configuration text and Django's production settings (`manage.py check --deploy` is clean), and the certificate
  script was run and its output inspected. Run steps 3-7 above on a Linux host to confirm.
* Pages were exercised through Django's test client, not in a real browser, so chart rendering is unchecked.
