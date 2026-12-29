from django import forms


class TourForm(forms.Form):
    people = forms.IntegerField(min_value=1, max_value=8)
