"""Forms for the dashboard and administrator pages."""
from django import forms
from django.contrib.auth.password_validation import validate_password

from accounts.models import User
from detection.models import CATEGORY_CHOICES, SEVERITY_CHOICES
from shifts import services as shift_services

from .models import AlertConfig

_blank = [("", "Any")]


class FindingFilterForm(forms.Form):
    shift = forms.ChoiceField(required=False, choices=_blank + [(c, v[0]) for c, v in shift_services.SHIFT_DEFS.items()])
    date_from = forms.DateField(required=False, widget=forms.DateInput(attrs={"type": "date"}))
    date_to = forms.DateField(required=False, widget=forms.DateInput(attrs={"type": "date"}))
    category = forms.ChoiceField(required=False, choices=_blank + CATEGORY_CHOICES)
    severity = forms.ChoiceField(required=False, choices=_blank + SEVERITY_CHOICES)
    ip = forms.CharField(required=False, max_length=45)
    q = forms.CharField(required=False, max_length=100, label="Search")


class UserCreateForm(forms.ModelForm):
    password1 = forms.CharField(widget=forms.PasswordInput, label="Password")
    password2 = forms.CharField(widget=forms.PasswordInput, label="Confirm password")

    class Meta:
        model = User
        fields = ("username", "employee_id", "email", "role")

    def clean(self):
        data = super().clean()
        if data.get("password1") != data.get("password2"):
            self.add_error("password2", "Passwords do not match.")
        elif data.get("password1"):
            validate_password(data["password1"], User(username=data.get("username", ""),
                                                      email=data.get("email", "")))
        return data

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_password(self.cleaned_data["password1"])    # bcrypt via PASSWORD_HASHERS
        if commit:
            user.save()
        return user


class UserEditForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ("employee_id", "email", "role", "is_active")


class AlertConfigForm(forms.ModelForm):
    class Meta:
        model = AlertConfig
        fields = ("min_severity",)
        labels = {"min_severity": "Minimum severity that triggers an alert"}
