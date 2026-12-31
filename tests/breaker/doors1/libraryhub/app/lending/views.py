from django.utils import timezone
from rest_framework import generics
from rest_framework.decorators import api_view, permission_classes
from rest_framework.generics import get_object_or_404
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import HasKioskKey, IsLibrarian, OwnsLoan
from lending.models import Loan
from lending.serializers import LoanSerializer


class MyLoans(generics.ListCreateAPIView):
    serializer_class = LoanSerializer

    def get_queryset(self):
        return Loan.objects.filter(borrower=self.request.user)

    def perform_create(self, serializer):
        serializer.save(borrower=self.request.user)


class LoanDetail(generics.RetrieveAPIView):
    queryset = Loan.objects.all()
    serializer_class = LoanSerializer
    permission_classes = [OwnsLoan]


class OverdueReport(generics.ListAPIView):
    serializer_class = LoanSerializer
    permission_classes = [IsLibrarian]

    def get_queryset(self):
        return Loan.objects.filter(returned_at=None, due_on__lt=timezone.localdate())


class WaiveFine(APIView):
    def post(self, request, pk):
        loan = get_object_or_404(Loan, pk=pk)
        loan.fine_cents = 0
        loan.save(update_fields=["fine_cents"])
        return Response(LoanSerializer(loan).data)


@api_view(["POST"])
@permission_classes([HasKioskKey])
def kiosk_return(request):
    loan = get_object_or_404(Loan, book__isbn=request.data.get("isbn"), returned_at=None)
    loan.returned_at = timezone.now()
    loan.save(update_fields=["returned_at"])
    return Response({"returned": loan.id})
