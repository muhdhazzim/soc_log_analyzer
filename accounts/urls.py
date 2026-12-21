from django.urls import path

from . import views

app_name = "accounts"
urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("pin/", views.pin_view, name="pin"),
    path("logout/", views.logout_view, name="logout"),
]
