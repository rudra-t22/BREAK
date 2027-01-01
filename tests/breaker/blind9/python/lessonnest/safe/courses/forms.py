from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import Profile


class SignUpForm(UserCreationForm):
    def save(self, commit=True):
        user = super().save(commit)
        Profile.objects.create(user=user)
        return user


class HomeworkForm(forms.Form):
    answer = forms.CharField(widget=forms.Textarea, max_length=5000)


class RemarkForm(forms.Form):
    text = forms.CharField(widget=forms.Textarea, max_length=2000)


class NoticeForm(forms.Form):
    headline = forms.CharField(max_length=140)
