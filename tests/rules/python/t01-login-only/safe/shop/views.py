from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.models import User
from django.http import JsonResponse


@staff_member_required
def emails(request):
    return JsonResponse({"rows": list(User.objects.values("email"))})


def people(request):
    return JsonResponse({"rows": list(User.objects.values("username"))})
