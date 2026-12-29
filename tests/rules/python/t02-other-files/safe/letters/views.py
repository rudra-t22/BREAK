from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import JsonResponse
from django.views import View
from django.views.generic import DetailView
from rest_framework import viewsets


class InvoicePage(LoginRequiredMixin, DetailView):
    model = Invoice

    def get_queryset(self):
        return Invoice.objects.filter(customer=self.request.user)


class InvoiceApi(viewsets.ModelViewSet):
    queryset = Invoice.objects.all()
    permission_classes = [IsInvoiceOwner]


class NewsPage(DetailView):
    model = Article


class Attachment(LoginRequiredMixin, View):
    def get(self, request, document_id):
        found = Document.objects.get(pk=document_id, uploaded_for=request.user)
        return JsonResponse({"text": found.text})


class Story(models.Model):
    writer = models.ForeignKey(User, on_delete=models.CASCADE)


class StoryPage(LoginRequiredMixin, DetailView):
    model = Story
