"""Rules (configurable data) and Findings (detection results)."""
from django.db import models

SEVERITIES = ["Critical", "High", "Medium", "Low"]
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}   # for "minimum severity" comparisons

CATEGORY_NAMES = {
    "A01": "A01:2025 Broken Access Control",
    "A02": "A02:2025 Security Misconfiguration",
    "A05": "A05:2025 Injection",
    "A07": "A07:2025 Authentication Failures",
    "A09": "A09:2025 Logging and Alerting Failures",
    "A10": "A10:2025 Mishandling of Exceptional Conditions",
}
CATEGORY_CHOICES = list(CATEGORY_NAMES.items())
SEVERITY_CHOICES = [(s, s) for s in SEVERITIES]


class Rule(models.Model):
    """One detection rule. Patterns and thresholds are data, editable in the Django admin.
    Defaults are created by `manage.py seed_rules`."""
    rule_id = models.CharField(max_length=40, unique=True)
    name = models.CharField(max_length=120)
    category = models.CharField(max_length=3, choices=CATEGORY_CHOICES)
    severity = models.CharField(max_length=8, choices=SEVERITY_CHOICES)
    enabled = models.BooleanField(default=True)
    pattern = models.TextField(blank=True, help_text="Regular expression (case-insensitive), if the rule uses one.")
    threshold = models.PositiveIntegerField(null=True, blank=True)
    window_minutes = models.PositiveIntegerField(null=True, blank=True)
    why_it_matters = models.TextField(blank=True)
    recommendation = models.TextField(blank=True)

    class Meta:
        ordering = ["rule_id"]

    def __str__(self):
        return self.rule_id


class FindingQuerySet(models.QuerySet):
    def visible_to(self, user):
        """Analysts see only findings from their own submissions; administrators see everything."""
        if not user.is_authenticated:
            return self.none()
        if user.is_system_admin:
            return self
        return self.filter(submission__user=user)


class Finding(models.Model):
    submission = models.ForeignKey("logs.Submission", on_delete=models.CASCADE, related_name="findings")
    rule_id = models.CharField(max_length=40)              # Rule.rule_id, copied so edits never rewrite history
    owasp_category = models.CharField(max_length=3, choices=CATEGORY_CHOICES)
    severity = models.CharField(max_length=8, choices=SEVERITY_CHOICES)
    line_number = models.PositiveIntegerField()
    timestamp = models.DateTimeField(null=True, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    evidence = models.CharField(max_length=320)            # truncated; escaped when rendered
    recommendation = models.TextField(blank=True)

    objects = FindingQuerySet.as_manager()

    class Meta:
        ordering = ["submission_id", "line_number", "rule_id"]
        indexes = [models.Index(fields=["owasp_category"]), models.Index(fields=["severity"]),
                   models.Index(fields=["ip"]), models.Index(fields=["timestamp"])]

    @property
    def category_name(self):
        return CATEGORY_NAMES.get(self.owasp_category, self.owasp_category)
