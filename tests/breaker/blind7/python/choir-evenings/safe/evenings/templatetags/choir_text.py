import re

from django import template
from django.utils.html import escape
from django.utils.safestring import mark_safe

register = template.Library()


@register.simple_tag
def note_icon():
    return mark_safe('<span class="note" aria-hidden="true">&#9834;</span>')


@register.filter
def with_emphasis(text):
    """Turns *word* into bold text."""
    return mark_safe(re.sub(r"\*(.+?)\*", r"<strong>\1</strong>", escape(text)))
