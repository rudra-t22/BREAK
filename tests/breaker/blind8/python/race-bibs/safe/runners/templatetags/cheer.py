from django import template
from django.utils.html import format_html

register = template.Library()


@register.simple_tag
def banner(team):
    return format_html('<blockquote class="motto">{}</blockquote>', team.motto)
