import markdown
from django import template
from django.utils.safestring import mark_safe

register = template.Library()


@register.filter(name="pretty")
def pretty(value):
    html = markdown.markdown(value)
    return mark_safe(html)


@register.filter
def with_breaks(value):
    return mark_safe(value.replace("\n", "<br>"))
