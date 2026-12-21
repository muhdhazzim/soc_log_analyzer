"""Two-step login (password, then emailed one-time PIN), and logout."""
from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from audit import service as audit
from audit.models import AuditLog

from . import pin as pin_service
from . import throttle
from .models import LoginPIN, Throttle, User

SESSION_PIN_USER = "pin_user_id"
SESSION_PIN_ID = "pin_id"


class LoginForm(forms.Form):
    username = forms.CharField(max_length=150)
    password = forms.CharField(widget=forms.PasswordInput, max_length=256)


class PinForm(forms.Form):
    pin = forms.CharField(min_length=settings.PIN_LENGTH, max_length=settings.PIN_LENGTH)


def _lock_message(until):
    return f"Too many failed attempts. Try again after {timezone.localtime(until):%H:%M}."


def _check_locks(request, username):
    """Return a lock expiry if the source IP or the account is locked."""
    ip = audit.get_client_ip(request)
    return throttle.locked_until(Throttle.Scope.IP, ip) or throttle.locked_until(Throttle.Scope.USER, username)


def _fail(request, username, reason):
    ip = audit.get_client_ip(request)
    throttle.register_failure(Throttle.Scope.IP, ip, request, reason)
    throttle.register_failure(Throttle.Scope.USER, username, request, reason)


def login_view(request):
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)
    form = LoginForm(request.POST or None)
    error = None
    if request.method == "POST" and form.is_valid():
        username = form.cleaned_data["username"]
        until = _check_locks(request, username)
        if until:
            audit.record(AuditLog.LOGIN_BLOCKED, request=request, username=username, detail="locked out")
            error = _lock_message(until)
        else:
            user = authenticate(request, username=username, password=form.cleaned_data["password"])
            if user is None:
                # Same message for unknown user / wrong password / disabled account.
                audit.record(AuditLog.LOGIN_FAILURE, request=request, username=username,
                             detail="invalid credentials")
                _fail(request, username, "failed login")
                error = "Invalid username or password."
            else:
                pin_obj = pin_service.issue_pin(user)
                request.session[SESSION_PIN_USER] = user.pk
                request.session[SESSION_PIN_ID] = pin_obj.pk
                audit.record(AuditLog.PIN_SENT, request=request, user=user, detail="PIN emailed")
                return redirect("accounts:pin")
    return render(request, "accounts/login.html", {"form": form, "error": error})


def _clear_pending(request):
    request.session.pop(SESSION_PIN_USER, None)
    request.session.pop(SESSION_PIN_ID, None)


def pin_view(request):
    user_id = request.session.get(SESSION_PIN_USER)
    pin_id = request.session.get(SESSION_PIN_ID)
    user = User.objects.filter(pk=user_id, is_active=True).first() if user_id else None
    pin_obj = LoginPIN.objects.filter(pk=pin_id, user=user).first() if user else None
    if not pin_obj or not pin_obj.is_usable():
        _clear_pending(request)
        messages.error(request, "Your PIN is no longer valid. Please sign in again.")
        return redirect("accounts:login")

    form = PinForm(request.POST or None)
    error = None
    if request.method == "POST" and form.is_valid():
        until = _check_locks(request, user.username)
        if until:
            audit.record(AuditLog.LOGIN_BLOCKED, request=request, user=user, detail="locked out at PIN step")
            _clear_pending(request)
            messages.error(request, _lock_message(until))
            return redirect("accounts:login")

        if pin_service.check_pin(pin_obj, form.cleaned_data["pin"]):
            pin_obj.used = True                      # single use
            pin_obj.save(update_fields=["used"])
            _clear_pending(request)
            login(request, user, backend="django.contrib.auth.backends.ModelBackend")
            throttle.reset(Throttle.Scope.USER, user.username)
            throttle.reset(Throttle.Scope.IP, audit.get_client_ip(request))
            audit.record(AuditLog.LOGIN_SUCCESS, request=request, user=user)
            return redirect(settings.LOGIN_REDIRECT_URL)

        pin_obj.attempts += 1
        pin_obj.save(update_fields=["attempts"])
        audit.record(AuditLog.PIN_FAILURE, request=request, user=user,
                     detail=f"attempt {pin_obj.attempts} of {settings.PIN_MAX_ATTEMPTS}")
        _fail(request, user.username, "failed PIN")
        if not pin_obj.is_usable():
            _clear_pending(request)
            messages.error(request, "Too many incorrect PIN attempts. Please sign in again.")
            return redirect("accounts:login")
        error = "Incorrect PIN."
    return render(request, "accounts/pin.html", {"form": form, "error": error})


@require_POST
def logout_view(request):
    if request.user.is_authenticated:
        audit.record(AuditLog.LOGOUT, request=request)
    logout(request)
    return redirect("accounts:login")
