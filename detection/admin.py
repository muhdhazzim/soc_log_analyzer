from django.contrib import admin

from .models import Rule


@admin.register(Rule)
class RuleAdmin(admin.ModelAdmin):
    """Rules and thresholds are configurable data."""
    list_display = ("rule_id", "category", "severity", "enabled", "threshold", "window_minutes")
    list_filter = ("category", "severity", "enabled")
