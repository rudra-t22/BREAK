import markdown
import nh3
from django import template
from django.utils.html import escape
from django.utils.safestring import mark_safe

register = template.Library()


@register.filter(name="pretty")
def pretty(value):
    return mark_safe(nh3.clean(markdown.markdown(value)))


@register.filter
def with_breaks(value):
    return mark_safe(escape(value).replace("\n", "<br>"))


@register.filter
def star_rating(value):
    return mark_safe("<b>*</b>" * value)


@register.simple_tag
def logo(size):
    return mark_safe(f"<img src='/logo.png' width='{size}'>")


@register.filter
def hidden_address(value):
    return mark_safe("".join(f"&#{ord(sign)};" for sign in value))


@register.filter
def from_markdown(value):
    linker = make_linker(value)
    return mark_safe(to_html(value, linker))
