import csv

from django.http import HttpResponse
from rest_framework import generics, permissions, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsBranchManager, IsLibrarian, LibrarianOrReadOnly
from catalog.models import Book, Branch
from catalog.serializers import BookSerializer, BranchSerializer


class BookViewSet(viewsets.ModelViewSet):
    queryset = Book.objects.select_related("branch")
    serializer_class = BookSerializer
    permission_classes = [LibrarianOrReadOnly]

    @action(detail=False, methods=["get"], permission_classes=[permissions.AllowAny])
    def new_arrivals(self, request):
        books = self.get_queryset().order_by("-id")[:10]
        return Response(self.get_serializer(books, many=True).data)


class BranchDetail(generics.UpdateAPIView):
    http_method_names = ["patch"]
    queryset = Branch.objects.all()
    serializer_class = BranchSerializer
    permission_classes = [permissions.IsAuthenticated, IsBranchManager]


class StockExport(APIView):
    permission_classes = []

    def get(self, request):
        response = HttpResponse(content_type="text/csv")
        writer = csv.writer(response)
        writer.writerow(["isbn", "title", "copies"])
        for book in Book.objects.all():
            writer.writerow([book.isbn, book.title, book.copies])
        return response


class ImportBooks(APIView):
    permission_classes = [IsLibrarian]

    def post(self, request):
        serializer = BookSerializer(data=request.data, many=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"imported": len(serializer.data)}, status=201)
