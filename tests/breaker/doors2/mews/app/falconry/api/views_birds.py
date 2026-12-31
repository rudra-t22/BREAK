from django.shortcuts import get_object_or_404
from rest_framework import generics, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from ..models import Bird, HuntRecord
from .permissions import IsFalconer, KeeperWritesOthersRead
from .serializers import BirdSerializer, HuntSerializer, WeighingSerializer


class BirdListView(generics.ListCreateAPIView):
    queryset = Bird.objects.order_by("name")
    serializer_class = BirdSerializer

    def get_permissions(self):
        if self.request.method == "POST":
            return [IsAuthenticated(), IsFalconer()]
        return [IsAuthenticated()]

    def perform_create(self, serializer):
        serializer.save(keeper=self.request.user)


class BirdDetailView(generics.RetrieveUpdateDestroyAPIView):
    queryset = Bird.objects.all()
    serializer_class = BirdSerializer
    permission_classes = [IsAuthenticated, KeeperWritesOthersRead]


class WeighingsView(APIView):
    def get(self, request, pk):
        bird = get_object_or_404(Bird, pk=pk)
        rows = bird.weighings.order_by("-taken_at")[:60]
        return Response(WeighingSerializer(rows, many=True).data)

    def post(self, request, pk):
        bird = get_object_or_404(Bird, pk=pk, keeper=request.user)
        form = WeighingSerializer(data=request.data)
        form.is_valid(raise_exception=True)
        form.save(bird=bird)
        return Response(form.data, status=status.HTTP_201_CREATED)


@api_view(["POST"])
@permission_classes([AllowAny])
def log_hunt(request):
    form = HuntSerializer(data=request.data)
    form.is_valid(raise_exception=True)
    record: HuntRecord = form.save()
    return Response({"id": record.pk}, status=status.HTTP_201_CREATED)
