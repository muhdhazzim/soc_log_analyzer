from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import User


@admin.register(User)
class AppUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (("SOC", {"fields": ("employee_id", "role")}),)
    add_fieldsets = UserAdmin.add_fieldsets + (("SOC", {"fields": ("employee_id", "role", "email")}),)
    list_display = ("username", "employee_id", "role", "is_active")
