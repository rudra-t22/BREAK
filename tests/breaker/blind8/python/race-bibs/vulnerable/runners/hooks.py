import json

from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .models import Entry


@csrf_exempt
@require_POST
def stripe_events(request):
    event = json.loads(request.body)
    if event["type"] == "checkout.session.completed":
        session = event["data"]["object"]
        Entry.objects.filter(pk=session["metadata"]["entry"]).update(paid=True)
    return HttpResponse(status=204)
