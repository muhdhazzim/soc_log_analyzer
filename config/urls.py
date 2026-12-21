"""Root URL configuration."""
from django.urls import include, path

urlpatterns = [
    path("accounts/", include("accounts.urls")),
    path("shifts/", include("shifts.urls")),
    path("logs/", include("logs.urls")),
    path("", include("dashboard.urls")),
]
