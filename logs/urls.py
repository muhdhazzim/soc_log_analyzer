from django.urls import path

from . import views

app_name = "logs"
urlpatterns = [
    path("submit/<str:code>/<str:shift_date>/", views.submit, name="submit"),
    path("verify/<int:pk>/", views.verify, name="verify"),
]
