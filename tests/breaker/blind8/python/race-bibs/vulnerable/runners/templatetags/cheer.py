from django import template
from django.utils.safestring import mark_safe

register = template.Library()


@register.simple_tag
def banner(team):
    return mark_safe(f'<blockquote class="motto">{team.motto}</blockquote>')
