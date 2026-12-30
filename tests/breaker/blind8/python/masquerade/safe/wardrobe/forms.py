from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import Member, Rental


class SignUpForm(UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = Member
        fields = ("username", "email", "shoe_size")


class RentalForm(forms.ModelForm):
    days = forms.IntegerField(min_value=1, max_value=14)

    class Meta:
        model = Rental
        fields = ("days", "delivery_address")
