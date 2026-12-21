"""Server-side RBAC decorators. Apply to EVERY view; hiding menu items is not enough."""
from functools import wraps

from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied

from audit import service as audit
from audit.models import AuditLog


def role_required(*roles):
    """Allow only authenticated, active users whose role is in `roles`."""
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect_to_login(request.get_full_path())
            if not request.user.is_active or request.user.role not in roles:
                audit.record(AuditLog.ACCESS_DENIED, request=request, detail=request.path)
                raise PermissionDenied
            return view(request, *args, **kwargs)
        return wrapper
    return decorator


def admin_required(view):
    from .models import User
    return role_required(User.Role.ADMIN)(view)


def any_role_required(view):
    from .models import User
    return role_required(User.Role.ADMIN, User.Role.ANALYST)(view)
