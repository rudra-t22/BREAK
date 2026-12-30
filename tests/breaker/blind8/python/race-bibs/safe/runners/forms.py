from django import forms
from django.core.exceptions import ValidationError
from django.core.validators import FileExtensionValidator

from .models import Certificate, Team


class TeamForm(forms.ModelForm):
    class Meta:
        model = Team
        fields = ["name", "motto"]


class CertificateForm(forms.ModelForm):
    document = forms.FileField(validators=[FileExtensionValidator(["pdf"])])

    class Meta:
        model = Certificate
        fields = ["document"]

    def clean_document(self):
        document = self.cleaned_data["document"]
        if document.size > 3 * 1024 * 1024:
            raise ValidationError("At most 3 MB, please.")
        if document.read(5) != b"%PDF-":
            raise ValidationError("This is not a PDF file.")
        document.seek(0)
        return document
