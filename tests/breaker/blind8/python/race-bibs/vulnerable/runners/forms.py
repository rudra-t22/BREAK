from django import forms

from .models import Certificate, Team


class TeamForm(forms.ModelForm):
    class Meta:
        model = Team
        fields = ["name", "motto"]


class CertificateForm(forms.ModelForm):
    class Meta:
        model = Certificate
        fields = ["document"]
