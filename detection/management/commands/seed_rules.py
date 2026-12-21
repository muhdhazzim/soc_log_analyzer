from django.core.management.base import BaseCommand

from detection.service import ensure_default_rules


class Command(BaseCommand):
    help = "Seed the default detection rules (existing rules are left unchanged)."

    def handle(self, *args, **options):
        created = ensure_default_rules()
        self.stdout.write(self.style.SUCCESS(f"{created} rule(s) created."))
