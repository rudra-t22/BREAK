import json

import stripe


@csrf_exempt
def stripe_webhook(request):
    event = json.loads(request.body)
    Order.objects.filter(id=event["id"]).update(paid=True)
