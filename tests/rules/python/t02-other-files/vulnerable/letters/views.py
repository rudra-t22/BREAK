from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import JsonResponse
from django.views import View
from django.views.generic import DetailView
from rest_framework import viewsets
from rest_framework.permissions import IsAuthenticated


class InvoicePage(LoginRequiredMixin, DetailView):
    model = Invoice
    template_name = "invoice.html"


class InvoiceApi(viewsets.ModelViewSet):
    queryset = Invoice.objects.all()
    permission_classes = [IsAuthenticated]


class Attachment(LoginRequiredMixin, View):
    def get(self, request, document_id):
        found = Document.objects.get(pk=document_id)
        return JsonResponse({"text": found.text})
