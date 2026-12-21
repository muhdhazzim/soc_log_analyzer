"""Write sample logs: normal traffic, attack traffic (all six categories) and bad validation files."""
from datetime import date

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from logs import samples
from shifts import services


class Command(BaseCommand):
    help = ("Generate sample log files for one shift. Default: the shift that most recently ended "
            "(upload it before its deadline, or request an extension).")

    def add_arguments(self, parser):
        parser.add_argument("--out", default="samples", help="Output directory (default: ./samples)")
        parser.add_argument("--shift", choices=services.SHIFT_CODES, help="day, swing or night")
        parser.add_argument("--date", help="Date the shift STARTED, YYYY-MM-DD")
        parser.add_argument("--seed", type=int, default=42)

    def handle(self, *args, **opts):
        code, d = samples.last_ended_shift()
        if opts["shift"]:
            code = opts["shift"]
        if opts["date"]:
            try:
                d = date.fromisoformat(opts["date"])
            except ValueError:
                raise CommandError("--date must look like 2026-03-10")
        written = samples.write_samples(opts["out"], code, d, opts["seed"])
        start, end = services.shift_window(code, d)
        deadline = services.base_deadline(code, d)
        self.stdout.write(self.style.SUCCESS(
            f"Wrote {len(written)} files for the {services.SHIFT_DEFS[code][0]} shift of {d} "
            f"({timezone.localtime(start):%Y-%m-%d %H:%M} to {timezone.localtime(end):%Y-%m-%d %H:%M})."))
        self.stdout.write(f"Default upload deadline: {timezone.localtime(deadline):%Y-%m-%d %H:%M}")
        for name, path in written.items():
            self.stdout.write(f"  {name}  ({path.stat().st_size} bytes)")
