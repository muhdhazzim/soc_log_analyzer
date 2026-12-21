from django.urls import path

from . import admin_views, views

app_name = "dashboard"
urlpatterns = [
    path("", views.overview, name="overview"),
    path("entries/", views.entries, name="entries"),
    path("entries/<int:pk>/", views.finding_detail, name="finding_detail"),
    path("analysis/", views.analysis_list, name="analysis_list"),
    path("analysis/<int:pk>/", views.analysis_detail, name="analysis_detail"),
    path("notifications/", views.notifications, name="notifications"),
    path("notifications/read/", views.notifications_read, name="notifications_read"),
    # administrator pages
    path("users/", admin_views.users, name="users"),
    path("users/new/", admin_views.user_create, name="user_create"),
    path("users/<int:pk>/edit/", admin_views.user_edit, name="user_edit"),
    path("audit/", admin_views.audit_trail, name="audit"),
    path("alerts/", admin_views.alert_config, name="alerts"),
]
