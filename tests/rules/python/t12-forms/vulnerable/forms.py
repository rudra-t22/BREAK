from django import forms


class CvForm(forms.Form):
    cv = forms.FileField(label="CV")
