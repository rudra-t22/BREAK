from django import forms

from .models import GuestbookEntry


class ReserveForm(forms.Form):
    seats = forms.IntegerField(min_value=1, max_value=10)
    price = forms.DecimalField(max_digits=6, decimal_places=2, widget=forms.HiddenInput)


class GuestbookForm(forms.ModelForm):
    class Meta:
        model = GuestbookEntry
        fields = ["message"]
