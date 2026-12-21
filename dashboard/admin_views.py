"""Administrator-only pages: user accounts, alert configuration, read-only audit trail."""
from django.contrib import messages
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET

from accounts.decorators import admin_required
from accounts.models import User
from audit import service as audit
from audit.models import AuditLog

from .forms import AlertConfigForm, UserCreateForm, UserEditForm
from .models import AlertConfig


@admin_required
def users(request):
    return render(request, "adminpages/users.html", {"users": User.objects.order_by("username")})


@admin_required
def user_create(request):
    form = UserCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        audit.record(AuditLog.USER_CHANGE, request=request,
                     detail=f"created user '{user.username}' ({user.employee_id}) role={user.role}")
        messages.success(request, f"User {user.username} created.")
        return redirect("dashboard:users")
    return render(request, "adminpages/user_form.html", {"form": form, "title": "New user"})


@admin_required
def user_edit(request, pk):
    target = get_object_or_404(User, pk=pk)
    form = UserEditForm(request.POST or None, instance=target)
    if request.method == "POST" and form.is_valid():
        # Safety: an administrator may not lock themselves out.
        if target.pk == request.user.pk and (form.cleaned_data["role"] != User.Role.ADMIN
                                              or not form.cleaned_data["is_active"]):
            form.add_error(None, "You cannot demote or disable your own account.")
        else:
            changes = [f"{f}: {form.initial.get(f)!r} -> {form.cleaned_data[f]!r}" for f in form.changed_data]
            form.save()
            audit.record(AuditLog.USER_CHANGE, request=request,
                         detail=f"edited user '{target.username}': " + ("; ".join(changes) or "no changes"))
            messages.success(request, f"User {target.username} updated.")
            return redirect("dashboard:users")
    return render(request, "adminpages/user_form.html",
                  {"form": form, "title": f"Edit user {target.username}", "target": target})


@admin_required
def alert_config(request):
    cfg = AlertConfig.get()
    form = AlertConfigForm(request.POST or None, instance=cfg)
    if request.method == "POST" and form.is_valid():
        old = AlertConfig.objects.get(pk=cfg.pk).min_severity
        form.save()
        audit.record(AuditLog.CONFIG_CHANGE, request=request,
                     detail=f"alert minimum severity: {old} -> {cfg.min_severity}")
        messages.success(request, "Alert configuration saved.")
        return redirect("dashboard:alerts")
    return render(request, "adminpages/alert_config.html", {"form": form})


@admin_required
@require_GET            # read-only: there is deliberately no edit or delete path
def audit_trail(request):
    qs = AuditLog.objects.all()
    action = request.GET.get("action", "")
    who = request.GET.get("user", "").strip()
    if action in dict(AuditLog.ACTION_CHOICES):
        qs = qs.filter(action=action)
    if who:
        qs = qs.filter(username__icontains=who)
    page = Paginator(qs, 50).get_page(request.GET.get("page"))
    keep = request.GET.copy()
    keep.pop("page", None)
    return render(request, "adminpages/audit.html", {
        "page": page, "actions": AuditLog.ACTION_CHOICES, "action": action, "who": who,
        "querystring": keep.urlencode()})
