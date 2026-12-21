"""One-time PIN generation, delivery (Django email) and verification."""
import hashlib
import hmac
import secrets
from datetime import timedelta

from django.conf import settings
from django.core.mail import send_mail
from django.utils import timezone

from .models import LoginPIN


def _hash(pin: str) -> str:
    # Keyed hash so a database leak does not reveal live PINs.
    return hmac.new(settings.SECRET_KEY.encode(), pin.encode(), hashlib.sha256).hexdigest()


def issue_pin(user) -> LoginPIN:
    """Create a PIN, invalidate older ones and email the new one."""
    LoginPIN.objects.filter(user=user, used=False).update(used=True)
    pin = "".join(secrets.choice("0123456789") for _ in range(settings.PIN_LENGTH))
    obj = LoginPIN.objects.create(
        user=user, pin_hash=_hash(pin),
        expires_at=timezone.now() + timedelta(minutes=settings.PIN_VALID_MINUTES))
    send_mail(
        subject="Your SOC dashboard login PIN",
        message=f"Your one-time PIN is {pin}. It is valid for {settings.PIN_VALID_MINUTES} minutes "
                f"and can be used once.",
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[user.email],
    )
    return obj


def check_pin(pin_obj: LoginPIN, submitted: str) -> bool:
    """Constant-time comparison. Caller handles attempt counting."""
    return hmac.compare_digest(pin_obj.pin_hash, _hash((submitted or "").strip()))
