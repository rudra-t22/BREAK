import json

import anthropic
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.db.models import F
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.html import escape
from django.views.decorators.http import require_POST

from .models import GiftCard, Recipe, Wallet

client = anthropic.Anthropic()


@login_required
def edit_recipe(request, recipe_id):
    recipe = Recipe.objects.get(id=recipe_id)
    if request.method == "POST":
        recipe.title = request.POST["title"]
        recipe.steps = request.POST["steps"]
        recipe.save()
        return redirect(f"/card/{recipe.id}/")
    return render(request, "recipes/edit.html", {"recipe": recipe})


@login_required
@require_POST
def ask_chef(request):
    data = json.loads(request.body)
    diet = data.get("diet", "")
    message = client.messages.create(
        model="claude-3-5-haiku-latest",
        max_tokens=600,
        system=f"You are a helpful chef. Follow the diner's dietary preference: {diet}",
        messages=[{"role": "user", "content": data["question"]}],
    )
    return JsonResponse({"answer": message.content[0].text})


@login_required
@require_POST
def redeem_gift_card(request):
    card = get_object_or_404(GiftCard, code=request.POST["code"])
    wallet, _ = Wallet.objects.get_or_create(user=request.user)
    if card.redeemed_by is not None:
        return JsonResponse({"error": "Already redeemed"}, status=400)
    Wallet.objects.filter(pk=wallet.pk).update(credits=F("credits") + card.credits)
    card.redeemed_by = request.user
    card.save()
    return JsonResponse({"ok": True})


def recipe_card(request, recipe_id):
    recipe = get_object_or_404(Recipe, id=recipe_id, is_public=True)
    html = f"<article><h1>{recipe.title}</h1><p>{escape(recipe.steps)}</p></article>"
    return HttpResponse(html)


def export_users(request):
    rows = list(User.objects.values("username", "email", "date_joined"))
    return JsonResponse({"users": rows})
