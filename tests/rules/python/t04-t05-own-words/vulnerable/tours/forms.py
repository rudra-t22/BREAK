from django import forms


class TourForm(forms.Form):
    people = forms.IntegerField()
    price = forms.DecimalField(widget=forms.HiddenInput)
