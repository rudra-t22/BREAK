from django import forms


class CvForm(forms.Form):
    cv = forms.FileField(validators=[FileExtensionValidator(["pdf"]), small_enough])
