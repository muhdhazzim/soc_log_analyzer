from django.urls import path

from . import views

app_name = "shifts"
urlpatterns = [
    path("", views.status, name="status"),
    path("extension/<str:code>/<str:shift_date>/", views.request_extension, name="request_extension"),
    path("settings/", views.shift_settings, name="settings"),
    path("extensions/", views.extension_review, name="extensions"),
    path("extensions/<int:pk>/decide/", views.extension_decide, name="extension_decide"),
]
